package api

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"hardware-kms/internal"
	"hardware-kms/internal/audit"
	"hardware-kms/internal/crypto"
	"hardware-kms/internal/gpio"
)

func TestAPIEndToEndWithMockGate(t *testing.T) {
	masterKey := make([]byte, crypto.MasterKeySize)
	if _, err := io.ReadFull(rand.Reader, masterKey); err != nil {
		t.Fatalf("rand: %v", err)
	}
	shares, err := crypto.SplitMasterKey(masterKey)
	if err != nil {
		t.Fatalf("SplitMasterKey: %v", err)
	}

	eng := crypto.NewEngine(crypto.KeyCommitment(masterKey))
	gate := gpio.NewMockHardwareGate(bytes.NewBufferString("a\nd\n"), io.Discard)
	defer gate.Close()

	auditPath := filepath.Join(t.TempDir(), "audit.ndjson")
	auditLog, err := audit.NewLogger(auditPath, eng)
	if err != nil {
		t.Fatalf("NewLogger: %v", err)
	}
	defer auditLog.Close()

	srv := NewServer(eng, gate, auditLog)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// 1. Sealed-on-Boot must reject /v1/keys/dek with 409.
	resp := postJSON(t, ts.URL+"/v1/keys/dek", map[string]any{"nonce": "n1"})
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 when sealed, got %d", resp.StatusCode)
	}
	resp.Body.Close()

	// 2. Unseal with 2-of-3 shares.
	resp = postJSON(t, ts.URL+"/v1/unseal", map[string]any{
		"shares": []string{
			base64.StdEncoding.EncodeToString(shares[0]),
			base64.StdEncoding.EncodeToString(shares[2]),
		},
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on unseal, got %d", resp.StatusCode)
	}
	resp.Body.Close()

	// 3. Routine GenerateDEK succeeds.
	resp = postJSON(t, ts.URL+"/v1/keys/dek", map[string]any{"nonce": "n2"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on generate DEK, got %d", resp.StatusCode)
	}
	var dekBody struct {
		PlaintextDEK string `json:"plaintext_dek"`
		EncryptedDEK string `json:"encrypted_dek"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&dekBody)
	resp.Body.Close()

	// 4. Replay nonce must be rejected with 403.
	resp = postJSON(t, ts.URL+"/v1/keys/dek", map[string]any{"nonce": "n2"})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on replay nonce, got %d", resp.StatusCode)
	}
	resp.Body.Close()

	// 5. Critical Decrypt approved ("a" in mock buffer).
	resp = postJSON(t, ts.URL+"/v1/keys/decrypt", map[string]any{
		"encrypted_dek": dekBody.EncryptedDEK,
		"context":       "tx=1",
		"nonce":         "n3",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on approved decrypt, got %d", resp.StatusCode)
	}
	resp.Body.Close()

	// 6. Critical Decrypt denied ("d" in mock buffer).
	resp = postJSON(t, ts.URL+"/v1/keys/decrypt", map[string]any{
		"encrypted_dek": dekBody.EncryptedDEK,
		"context":       "tx=2",
		"nonce":         "n4",
	})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on denied decrypt, got %d", resp.StatusCode)
	}
	resp.Body.Close()

	// Verify audit chain integrity.
	if _, err := audit.VerifyFile(auditPath, nil); err != nil {
		t.Fatalf("VerifyFile failed: %v", err)
	}
}

func TestHardwareEndpointAndSSEStream(t *testing.T) {
	pr, pw := io.Pipe()
	defer pw.Close()

	eng := crypto.NewEngine(nil)
	gate := gpio.NewMockHardwareGate(pr, io.Discard)
	gate.SetInteractive(true)
	defer gate.Close()

	srv := NewServer(eng, gate, nil)
	ts := httptest.NewServer(srv.Handler())
	defer func() {
		srv.Close()
		ts.Close()
	}()

	// 1. Snapshot endpoint GET /v1/hardware.
	resp, err := http.Get(ts.URL + "/v1/hardware")
	if err != nil {
		t.Fatalf("GET /v1/hardware: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}
	var snap internal.HardwareStatus
	if err := json.NewDecoder(resp.Body).Decode(&snap); err != nil {
		t.Fatalf("decode hardware snapshot: %v", err)
	}
	resp.Body.Close()
	if snap.Mode != "mock-terminal" {
		t.Fatalf("expected mode mock-terminal, got %q", snap.Mode)
	}

	// 2. Real-time SSE endpoint GET /v1/hardware/stream.
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/v1/hardware/stream", nil)
	sseResp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET /v1/hardware/stream: %v", err)
	}
	defer sseResp.Body.Close()

	if ct := sseResp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/event-stream") {
		t.Fatalf("expected text/event-stream, got %q", ct)
	}

	reader := bufio.NewReader(sseResp.Body)
	readSSEData := func() internal.HardwareStatus {
		t.Helper()
		for {
			line, err := reader.ReadString('\n')
			if err != nil {
				t.Fatalf("read SSE line: %v", err)
			}
			if strings.HasPrefix(line, "data: ") {
				var st internal.HardwareStatus
				if err := json.Unmarshal([]byte(strings.TrimPrefix(line, "data: ")), &st); err != nil {
					t.Fatalf("unmarshal SSE payload: %v", err)
				}
				return st
			}
		}
	}

	// Initial SSE frame.
	_ = readSSEData()

	// Trigger external idle Approve button press and verify real-time SSE update.
	_, _ = io.WriteString(pw, "a\n")
	for {
		st := readSSEData()
		if st.LastEvent != nil && st.LastEvent.Button == "APPROVE" && st.LastEvent.Action == "IDLE_TEST" && st.ApproveCount == 1 {
			break
		}
	}
}

func postJSON(t *testing.T, url string, body any) *http.Response {
	t.Helper()
	raw, _ := json.Marshal(body)
	resp, err := http.Post(url, "application/json", bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("POST %s: %v", url, err)
	}
	return resp
}
