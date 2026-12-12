package api

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"sync"
	"time"

	"hardware-kms/internal"
	"hardware-kms/internal/audit"
	"hardware-kms/internal/crypto"
)

const (
	defaultApprovalTimeout = 15 * time.Second
	nonceTTL               = 5 * time.Minute
	routineRatePerSec      = 20
)

// Server implements Layer 1 (mTLS Gateway, Policy Enforcement, Nonce Replay Protection, Rate Limiting).
type Server struct {
	engine          internal.CryptoEngine
	gate            internal.HardwareGate
	audit           internal.AuditLogger
	auditPath       string
	nonces          *nonceCache
	limiter         *rateLimiter
	approvalTimeout time.Duration
	done            chan struct{}
	closeOnce       sync.Once
}

// SetAuditPath configures the NDJSON file path for the /v1/audit inspection endpoint.
func (s *Server) SetAuditPath(path string) {
	s.auditPath = path
}

// Close signals any long-lived SSE telemetry streams to terminate cleanly during shutdown.
func (s *Server) Close() {
	s.closeOnce.Do(func() {
		close(s.done)
	})
}

// NewServer constructs an API handler server wired to CryptoEngine, HardwareGate, and AuditLogger.
func NewServer(engine internal.CryptoEngine, gate internal.HardwareGate, auditLogger internal.AuditLogger) *Server {
	return &Server{
		engine:          engine,
		gate:            gate,
		audit:           auditLogger,
		nonces:          newNonceCache(nonceTTL),
		limiter:         newRateLimiter(routineRatePerSec),
		approvalTimeout: defaultApprovalTimeout,
		done:            make(chan struct{}),
	}
}

// Handler returns the HTTP router for all KMS v1 endpoints.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/health", s.handleHealth)
	mux.HandleFunc("GET /v1/audit", s.handleAudit)
	mux.HandleFunc("GET /v1/hardware", s.handleHardwareStatus)
	mux.HandleFunc("GET /v1/hardware/stream", s.handleHardwareStream)
	mux.HandleFunc("POST /v1/unseal", s.handleUnseal)
	mux.HandleFunc("POST /v1/seal", s.handleSeal)
	mux.HandleFunc("POST /v1/keys/dek", s.handleGenerateDEK)
	mux.HandleFunc("POST /v1/keys/decrypt", s.handleDecryptDEK)
	mux.HandleFunc("POST /v1/sign", s.handleSign)
	mux.HandleFunc("POST /v1/blind-index", s.handleBlindIndex)
	return mux
}

// NewMTLSServer builds an *http.Server enforcing Mutual TLS (RequireAndVerifyClientCert).
func NewMTLSServer(addr, certFile, keyFile, caFile string, handler http.Handler) (*http.Server, error) {
	caPEM, err := os.ReadFile(caFile)
	if err != nil {
		return nil, fmt.Errorf("api: read CA cert %s: %w", caFile, err)
	}
	caPool := x509.NewCertPool()
	if !caPool.AppendCertsFromPEM(caPEM) {
		return nil, fmt.Errorf("api: failed to parse CA cert %s", caFile)
	}

	serverCert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("api: load server keypair: %w", err)
	}

	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{serverCert},
		ClientCAs:    caPool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
		MinVersion:   tls.VersionTLS12,
	}

	return &http.Server{
		Addr:              addr,
		Handler:           handler,
		TLSConfig:         tlsCfg,
		ReadHeaderTimeout: 5 * time.Second,
	}, nil
}

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	state := s.engine.State()
	var lastHash string
	if s.audit != nil {
		lastHash = s.audit.LastHash()
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"state":           state,
		"key_in_ram":      state == internal.StateReady,
		"mem":             crypto.ReadMemTelemetry(),
		"last_audit_hash": lastHash,
	})
}

func (s *Server) handleAudit(w http.ResponseWriter, r *http.Request) {
	if s.auditPath == "" {
		writeJSON(w, http.StatusOK, map[string]any{
			"records":        []any{},
			"chain_valid":    true,
			"verified_count": 0,
		})
		return
	}
	records, err := audit.TailRecords(s.auditPath, 15)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	pub, _ := s.engine.PublicKey(r.Context())
	count, verifyErr := audit.VerifyFile(s.auditPath, pub)
	errMsg := ""
	if verifyErr != nil {
		errMsg = verifyErr.Error()
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"records":        records,
		"chain_valid":    verifyErr == nil,
		"chain_error":    errMsg,
		"verified_count": count,
	})
}

func (s *Server) handleHardwareStatus(w http.ResponseWriter, _ *http.Request) {
	mon, ok := s.gate.(internal.HardwareMonitor)
	if !ok {
		writeJSON(w, http.StatusOK, internal.HardwareStatus{
			Mode:   "unsupported",
			Events: []internal.HardwareEvent{},
		})
		return
	}
	writeJSON(w, http.StatusOK, mon.Status())
}

func (s *Server) handleHardwareStream(w http.ResponseWriter, r *http.Request) {
	mon, ok := s.gate.(internal.HardwareMonitor)
	if !ok {
		writeError(w, http.StatusNotImplemented, "hardware monitor not available")
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeError(w, http.StatusInternalServerError, "streaming unsupported")
		return
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")

	ch, unsub := mon.Subscribe()
	defer unsub()

	keepalive := time.NewTicker(15 * time.Second)
	defer keepalive.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case <-s.done:
			return
		case snap, ok := <-ch:
			if !ok {
				return
			}
			b, err := json.Marshal(snap)
			if err != nil {
				continue
			}
			if _, err := fmt.Fprintf(w, "data: %s\n\n", b); err != nil {
				return
			}
			flusher.Flush()
		case <-keepalive.C:
			if _, err := fmt.Fprint(w, ": keepalive\n\n"); err != nil {
				return
			}
			flusher.Flush()
		}
	}
}

func (s *Server) handleUnseal(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Shares []string `json:"shares"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if len(req.Shares) < 2 {
		writeError(w, http.StatusBadRequest, "at least 2 shares are required")
		return
	}

	rawShares := make([][]byte, 0, len(req.Shares))
	for _, b64 := range req.Shares {
		b, err := base64.StdEncoding.DecodeString(b64)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid base64 share")
			return
		}
		rawShares = append(rawShares, b)
	}

	clientID := clientIDFromRequest(r)
	err := s.engine.Unseal(r.Context(), rawShares)
	if err != nil {
		s.gate.SetSystemState(s.engine.State())
		s.gate.TriggerAlert()
		status := "FAILED"
		code := http.StatusUnauthorized
		if errors.Is(err, internal.ErrPanicZeroized) {
			status = "PANIC_ZEROIZE"
		} else if errors.Is(err, internal.ErrAlreadyReady) {
			code = http.StatusConflict
		}
		s.logAudit(r.Context(), clientID, "UNSEAL", status, err.Error())
		writeError(w, code, err.Error())
		return
	}

	s.gate.SetSystemState(internal.StateReady)
	pub, _ := s.engine.PublicKey(r.Context())
	s.logAudit(r.Context(), clientID, "UNSEAL", "READY", "")
	writeJSON(w, http.StatusOK, map[string]any{
		"state":      internal.StateReady,
		"public_key": base64.StdEncoding.EncodeToString(pub),
	})
}

func (s *Server) handleSeal(w http.ResponseWriter, r *http.Request) {
	clientID := clientIDFromRequest(r)
	s.engine.Zeroize()
	s.gate.SetSystemState(internal.StateSealed)
	s.logAudit(r.Context(), clientID, "SEAL", "SEALED", "")
	writeJSON(w, http.StatusOK, map[string]any{
		"state": internal.StateSealed,
	})
}

func (s *Server) handleGenerateDEK(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Nonce string `json:"nonce"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	clientID := clientIDFromRequest(r)
	if !s.checkRoutineGuards(w, r, clientID, req.Nonce, "ENCRYPT") {
		return
	}

	ptDEK, encDEK, err := s.engine.GenerateDEK(r.Context())
	if err != nil {
		s.handleEngineError(w, r.Context(), clientID, "ENCRYPT", err)
		return
	}

	s.logAudit(r.Context(), clientID, "ENCRYPT", "OK", "")
	writeJSON(w, http.StatusOK, map[string]string{
		"plaintext_dek": base64.StdEncoding.EncodeToString(ptDEK),
		"encrypted_dek": base64.StdEncoding.EncodeToString(encDEK),
	})
}

func (s *Server) handleDecryptDEK(w http.ResponseWriter, r *http.Request) {
	var req struct {
		EncryptedDEK string `json:"encrypted_dek"`
		Context      string `json:"context"`
		Nonce        string `json:"nonce"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}

	clientID := clientIDFromRequest(r)
	if !s.checkNonce(w, r, clientID, req.Nonce, "DECRYPT") {
		return
	}
	if s.engine.State() != internal.StateReady {
		writeError(w, http.StatusConflict, internal.ErrSealed.Error())
		return
	}

	encDEK, err := base64.StdEncoding.DecodeString(req.EncryptedDEK)
	if err != nil || len(encDEK) == 0 {
		writeError(w, http.StatusBadRequest, "invalid base64 encrypted_dek")
		return
	}

	if !s.requirePhysicalApproval(w, r, clientID, "DECRYPT", req.Context) {
		return
	}

	ptDEK, err := s.engine.UnwrapDEK(r.Context(), encDEK)
	if err != nil {
		s.handleEngineError(w, r.Context(), clientID, "DECRYPT", err)
		return
	}

	s.logAudit(r.Context(), clientID, "DECRYPT", "PHYSICAL_APPROVE", req.Context)
	writeJSON(w, http.StatusOK, map[string]string{
		"plaintext_dek": base64.StdEncoding.EncodeToString(ptDEK),
	})
}

func (s *Server) handleSign(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Payload string `json:"payload"`
		Context string `json:"context"`
		Nonce   string `json:"nonce"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}

	clientID := clientIDFromRequest(r)
	if !s.checkNonce(w, r, clientID, req.Nonce, "SIGN") {
		return
	}
	if s.engine.State() != internal.StateReady {
		writeError(w, http.StatusConflict, internal.ErrSealed.Error())
		return
	}

	payload, err := base64.StdEncoding.DecodeString(req.Payload)
	if err != nil || len(payload) == 0 {
		writeError(w, http.StatusBadRequest, "invalid base64 payload")
		return
	}

	if !s.requirePhysicalApproval(w, r, clientID, "SIGN", req.Context) {
		return
	}

	sig, err := s.engine.Sign(r.Context(), payload)
	if err != nil {
		s.handleEngineError(w, r.Context(), clientID, "SIGN", err)
		return
	}
	pub, _ := s.engine.PublicKey(r.Context())

	s.logAudit(r.Context(), clientID, "SIGN", "PHYSICAL_APPROVE", req.Context)
	writeJSON(w, http.StatusOK, map[string]string{
		"signature":  base64.StdEncoding.EncodeToString(sig),
		"public_key": base64.StdEncoding.EncodeToString(pub),
	})
}

func (s *Server) handleBlindIndex(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Value string `json:"value"`
		Nonce string `json:"nonce"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	clientID := clientIDFromRequest(r)
	if !s.checkRoutineGuards(w, r, clientID, req.Nonce, "BLIND_INDEX") {
		return
	}

	val, err := base64.StdEncoding.DecodeString(req.Value)
	if err != nil || len(val) == 0 {
		writeError(w, http.StatusBadRequest, "invalid base64 value")
		return
	}

	idx, err := s.engine.BlindIndex(r.Context(), val)
	if err != nil {
		s.handleEngineError(w, r.Context(), clientID, "BLIND_INDEX", err)
		return
	}

	s.logAudit(r.Context(), clientID, "BLIND_INDEX", "OK", "")
	writeJSON(w, http.StatusOK, map[string]string{
		"index": hex.EncodeToString(idx),
	})
}

func (s *Server) checkRoutineGuards(w http.ResponseWriter, r *http.Request, clientID, nonce, action string) bool {
	if !s.checkNonce(w, r, clientID, nonce, action) {
		return false
	}
	if !s.limiter.allow(clientID) {
		s.gate.TriggerAlert()
		s.logAudit(r.Context(), clientID, action, "RATE_LIMITED", "")
		writeError(w, http.StatusTooManyRequests, "rate limit exceeded")
		return false
	}
	return true
}

func (s *Server) checkNonce(w http.ResponseWriter, r *http.Request, clientID, nonce, action string) bool {
	if nonce == "" {
		writeError(w, http.StatusBadRequest, "nonce is required")
		return false
	}
	if !s.nonces.accept(nonce) {
		s.gate.TriggerAlert()
		s.logAudit(r.Context(), clientID, action, "AUTH_FAILED", "replay or duplicate nonce")
		writeError(w, http.StatusForbidden, "replay detected: duplicate nonce")
		return false
	}
	return true
}

func (s *Server) requirePhysicalApproval(w http.ResponseWriter, r *http.Request, clientID, action, detail string) bool {
	gateCtx, cancel := context.WithTimeout(r.Context(), s.approvalTimeout)
	defer cancel()

	dec, _ := s.gate.RequestApproval(gateCtx, internal.ApprovalRequest{
		ClientID: clientID,
		Action:   action,
		Context:  detail,
		Timeout:  s.approvalTimeout,
	})

	switch dec {
	case internal.DecisionApproved:
		return true
	case internal.DecisionPanic:
		s.engine.Zeroize()
		s.gate.SetSystemState(internal.StateSealed)
		s.logAudit(r.Context(), clientID, action, "PANIC_ZEROIZE", detail)
		writeError(w, http.StatusForbidden, "panic zeroization triggered")
		return false
	case internal.DecisionTimeout:
		s.gate.SetSystemState(s.engine.State())
		s.logAudit(r.Context(), clientID, action, "TIMEOUT", detail)
		writeError(w, http.StatusForbidden, "physical approval timed out")
		return false
	default:
		s.gate.SetSystemState(s.engine.State())
		s.logAudit(r.Context(), clientID, action, "PHYSICAL_DENY", detail)
		writeError(w, http.StatusForbidden, "physical approval denied")
		return false
	}
}

func (s *Server) handleEngineError(w http.ResponseWriter, ctx context.Context, clientID, action string, err error) {
	if errors.Is(err, internal.ErrSealed) {
		writeError(w, http.StatusConflict, err.Error())
		return
	}
	if errors.Is(err, internal.ErrInvalidCiphertext) || errors.Is(err, internal.ErrEmptyInput) {
		s.logAudit(ctx, clientID, action, "BAD_REQUEST", err.Error())
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.logAudit(ctx, clientID, action, "ERROR", err.Error())
	writeError(w, http.StatusInternalServerError, err.Error())
}

func (s *Server) logAudit(ctx context.Context, clientID, action, status, detail string) {
	if s.audit == nil {
		return
	}
	_ = s.audit.Log(ctx, internal.AuditEvent{
		Timestamp: time.Now().UTC(),
		ClientID:  clientID,
		Action:    action,
		Status:    status,
		Detail:    detail,
	})
}

func clientIDFromRequest(r *http.Request) string {
	if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
		if cn := r.TLS.PeerCertificates[0].Subject.CommonName; cn != "" {
			return cn
		}
	}
	return "local-client"
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

type nonceCache struct {
	mu   sync.Mutex
	ttl  time.Duration
	seen map[string]time.Time
}

func newNonceCache(ttl time.Duration) *nonceCache {
	return &nonceCache{
		ttl:  ttl,
		seen: make(map[string]time.Time),
	}
}

func (n *nonceCache) accept(nonce string) bool {
	n.mu.Lock()
	defer n.mu.Unlock()

	now := time.Now()
	for k, exp := range n.seen {
		if now.After(exp) {
			delete(n.seen, k)
		}
	}
	if _, exists := n.seen[nonce]; exists {
		return false
	}
	n.seen[nonce] = now.Add(n.ttl)
	return true
}

type rateLimiter struct {
	mu      sync.Mutex
	maxRate int
	counts  map[string]*clientWindow
}

type clientWindow struct {
	count int
	reset time.Time
}

func newRateLimiter(maxPerSec int) *rateLimiter {
	return &rateLimiter{
		maxRate: maxPerSec,
		counts:  make(map[string]*clientWindow),
	}
}

func (l *rateLimiter) allow(clientID string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()

	now := time.Now()
	w, ok := l.counts[clientID]
	if !ok || now.After(w.reset) {
		l.counts[clientID] = &clientWindow{count: 1, reset: now.Add(time.Second)}
		return true
	}
	if w.count >= l.maxRate {
		return false
	}
	w.count++
	return true
}
