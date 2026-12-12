package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

//go:embed clinic.html
var clinicFS embed.FS

type patientVisitPayload struct {
	HN         string `json:"hn"`
	Name       string `json:"patient_name"`
	Age        string `json:"age"`
	Gender     string `json:"gender"`
	Department string `json:"department"`
	Doctor     string `json:"doctor"`
	Symptoms   string `json:"symptoms"`
	Diagnosis  string `json:"diagnosis"`
	Allergy    string `json:"allergy"`
	Medication string `json:"medication"`
	RecordedAt string `json:"recorded_at"`
}

func main() {
	addr := flag.String("addr", "https://kms.local:8443", "KMS Hardware Vault base URL")
	listenAddr := flag.String("listen", ":8090", "Clinic EMR web server listen address")
	dbPath := flag.String("db", defaultClinicDBPath, "Path to Clinic SQLite database file")
	caFile := flag.String("ca", "certs/ca.crt", "Path to Internal CA certificate")
	certFile := flag.String("cert", "certs/client.crt", "Path to App Server mTLS client certificate")
	keyFile := flag.String("key", "certs/client.key", "Path to App Server mTLS client private key")
	flag.Parse()

	kmsClient, err := newMTLSClient(*caFile, *certFile, *keyFile)
	if err != nil {
		log.Fatalf("init mTLS client: %v", err)
	}

	store, err := openClinicDB(*dbPath)
	if err != nil {
		log.Fatalf("open clinic sqlite db %s: %v", *dbPath, err)
	}
	defer store.Close()

	absDB := store.Path()
	if absDB != ":memory:" {
		if p, err := filepath.Abs(absDB); err == nil {
			absDB = p
		}
	}

	kmsBase := strings.TrimRight(*addr, "/")
	mux := newClinicHandler(kmsClient, kmsBase, store)

	fmt.Printf("\n[Clinic EMR] Web UI:     http://localhost%s\n", *listenAddr)
	fmt.Printf("[Clinic EMR] SQLite DB:  %s\n", absDB)
	fmt.Printf("[Clinic EMR] KMS Vault:  %s (mTLS)\n", kmsBase)
	log.Fatal(http.ListenAndServe(*listenAddr, mux))
}

func newClinicHandler(kmsClient *http.Client, kmsBase string, store *clinicDBStore) http.Handler {
	mux := http.NewServeMux()
	kmsBase = strings.TrimRight(kmsBase, "/")

	mux.HandleFunc("GET /", func(w http.ResponseWriter, _ *http.Request) {
		data, err := clinicFS.ReadFile("clinic.html")
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write(data)
	})

	mux.HandleFunc("GET /api/clinic/status", func(w http.ResponseWriter, _ *http.Request) {
		hostname, err := os.Hostname()
		if err != nil || hostname == "" {
			hostname = "clinic-app-server"
		}
		dbLoc := store.Path()
		if dbLoc != ":memory:" {
			if p, err := filepath.Abs(dbLoc); err == nil {
				dbLoc = p
			}
		}

		kmsReachable := false
		kmsState := "OFFLINE"
		resp, err := kmsClient.Get(kmsBase + "/v1/health")
		if err == nil {
			defer resp.Body.Close()
			var health struct {
				State string `json:"state"`
			}
			if decErr := json.NewDecoder(resp.Body).Decode(&health); decErr == nil && health.State != "" {
				kmsReachable = true
				kmsState = health.State
			}
		}

		writeJSON(w, http.StatusOK, map[string]any{
			"app_host":      hostname,
			"app_os":        runtime.GOOS + "/" + runtime.GOARCH,
			"kms_target":    kmsBase,
			"db_path":       dbLoc,
			"kms_reachable": kmsReachable,
			"kms_state":     kmsState,
		})
	})

	mux.HandleFunc("POST /api/clinic/records", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			HN         string `json:"hn"`
			Name       string `json:"patient_name"`
			Age        string `json:"age"`
			Gender     string `json:"gender"`
			Department string `json:"department"`
			Doctor     string `json:"doctor"`
			Symptoms   string `json:"symptoms"`
			Diagnosis  string `json:"diagnosis"`
			Allergy    string `json:"allergy"`
			Medication string `json:"medication"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
			return
		}
		req.HN = strings.TrimSpace(req.HN)
		req.Name = strings.TrimSpace(req.Name)
		req.Diagnosis = strings.TrimSpace(req.Diagnosis)
		if req.HN == "" || req.Name == "" || req.Diagnosis == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "hn, patient_name, and diagnosis are required"})
			return
		}

		blindIndex, status, rawErr := fetchBlindIndex(kmsClient, kmsBase, req.HN)
		if status != http.StatusOK {
			forwardKMSError(w, status, rawErr)
			return
		}

		plaintextDEK, encryptedDEK, status, rawErr := requestDEK(kmsClient, kmsBase)
		if status != http.StatusOK {
			forwardKMSError(w, status, rawErr)
			return
		}

		visit := patientVisitPayload{
			HN:         req.HN,
			Name:       req.Name,
			Age:        strings.TrimSpace(req.Age),
			Gender:     strings.TrimSpace(req.Gender),
			Department: strings.TrimSpace(req.Department),
			Doctor:     strings.TrimSpace(req.Doctor),
			Symptoms:   strings.TrimSpace(req.Symptoms),
			Diagnosis:  req.Diagnosis,
			Allergy:    strings.TrimSpace(req.Allergy),
			Medication: strings.TrimSpace(req.Medication),
			RecordedAt: time.Now().UTC().Format(time.RFC3339),
		}
		rawVisit, _ := json.Marshal(visit)
		ct, err := encryptLocalAESGCM(plaintextDEK, rawVisit)
		zeroBytes(plaintextDEK)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}

		row, total, err := store.InsertRecord(blindIndex, encryptedDEK, base64.StdEncoding.EncodeToString(ct))
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"row":        row,
			"total_rows": total,
		})
	})

	mux.HandleFunc("GET /api/clinic/records", func(w http.ResponseWriter, _ *http.Request) {
		rows, err := store.ListRecords()
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"db_path":    store.Path(),
			"total_rows": len(rows),
			"rows":       rows,
		})
	})

	mux.HandleFunc("POST /api/clinic/records/search", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			HN string `json:"hn"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || strings.TrimSpace(req.HN) == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "hn is required"})
			return
		}
		blindIndex, status, rawErr := fetchBlindIndex(kmsClient, kmsBase, strings.TrimSpace(req.HN))
		if status != http.StatusOK {
			forwardKMSError(w, status, rawErr)
			return
		}
		matches, total, err := store.SearchRecordsByBlindIndex(blindIndex)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"found":        len(matches) > 0,
			"search_index": blindIndex,
			"matches":      matches,
			"total_rows":   total,
		})
	})

	mux.HandleFunc("POST /api/clinic/records/{id}/decrypt", func(w http.ResponseWriter, r *http.Request) {
		id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
		if err != nil || id <= 0 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid record id"})
			return
		}
		row, ok, err := store.GetRecordByID(id)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		if !ok {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "record not found"})
			return
		}

		status, body, err := postJSONRaw(kmsClient, kmsBase+"/v1/keys/decrypt", map[string]any{
			"encrypted_dek": row.EncryptedDEK,
			"context":       fmt.Sprintf("clinic-read-record-%d", row.ID),
			"nonce":         newNonce(),
		})
		if err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
			return
		}
		if status != http.StatusOK {
			forwardKMSError(w, status, body)
			return
		}

		var decResp struct {
			PlaintextDEK string `json:"plaintext_dek"`
		}
		_ = json.Unmarshal(body, &decResp)
		dekBytes, err := base64.StdEncoding.DecodeString(decResp.PlaintextDEK)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "invalid dek from kms"})
			return
		}
		ctBytes, err := base64.StdEncoding.DecodeString(row.Ciphertext)
		if err != nil {
			zeroBytes(dekBytes)
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "invalid ciphertext in db"})
			return
		}
		pt, err := decryptLocalAESGCM(dekBytes, ctBytes)
		zeroBytes(dekBytes)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "decrypt failed: " + err.Error()})
			return
		}

		var visit patientVisitPayload
		var recordObj any
		if json.Unmarshal(pt, &visit) == nil && (visit.HN != "" || visit.Name != "") {
			recordObj = visit
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"id":         row.ID,
			"created_at": row.CreatedAt,
			"record":     recordObj,
			"plaintext":  string(pt),
		})
	})

	mux.HandleFunc("DELETE /api/clinic/records/{id}", func(w http.ResponseWriter, r *http.Request) {
		id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
		if err != nil || id <= 0 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid record id"})
			return
		}
		deleted, total, err := store.DeleteRecord(id)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		if !deleted {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "record not found"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"deleted":    true,
			"id":         id,
			"total_rows": total,
		})
	})

	mux.HandleFunc("POST /api/clinic/certificates", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			HN         string `json:"hn"`
			Name       string `json:"patient_name"`
			Doctor     string `json:"doctor"`
			Department string `json:"department"`
			Diagnosis  string `json:"diagnosis"`
			RestDays   string `json:"rest_days"`
			VisitDate  string `json:"visit_date"`
			Note       string `json:"note"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
			return
		}
		req.HN = strings.TrimSpace(req.HN)
		req.Name = strings.TrimSpace(req.Name)
		req.Diagnosis = strings.TrimSpace(req.Diagnosis)
		req.Doctor = strings.TrimSpace(req.Doctor)
		if req.HN == "" || req.Name == "" || req.Diagnosis == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "hn, patient_name, and diagnosis are required"})
			return
		}
		if req.RestDays == "" {
			req.RestDays = "1"
		}
		if req.VisitDate == "" {
			req.VisitDate = time.Now().Format("2006-01-02")
		}
		if req.Doctor == "" {
			req.Doctor = "พญ.สมหญิง รักษาดี"
		}

		certNo, err := store.NextCertNo()
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}

		blindIndex, status, rawErr := fetchBlindIndex(kmsClient, kmsBase, req.HN)
		if status != http.StatusOK {
			forwardKMSError(w, status, rawErr)
			return
		}

		canonical := fmt.Sprintf(
			"cert_no=%s|hn=%s|patient=%s|dept=%s|diagnosis=%s|rest_days=%s|doctor=%s|visit_date=%s|note=%s",
			certNo,
			req.HN,
			req.Name,
			strings.TrimSpace(req.Department),
			req.Diagnosis,
			strings.TrimSpace(req.RestDays),
			req.Doctor,
			strings.TrimSpace(req.VisitDate),
			strings.TrimSpace(req.Note),
		)

		status, body, err := postJSONRaw(kmsClient, kmsBase+"/v1/sign", map[string]any{
			"payload": base64.StdEncoding.EncodeToString([]byte(canonical)),
			"context": "clinic-cert-" + certNo,
			"nonce":   newNonce(),
		})
		if err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
			return
		}
		if status != http.StatusOK {
			forwardKMSError(w, status, body)
			return
		}

		var signResp struct {
			Signature string `json:"signature"`
			PublicKey string `json:"public_key"`
		}
		_ = json.Unmarshal(body, &signResp)

		row, total, err := store.InsertCertificate(certNo, blindIndex, canonical, signResp.Signature, signResp.PublicKey)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"certificate": row,
			"total_certs": total,
		})
	})

	mux.HandleFunc("GET /api/clinic/certificates", func(w http.ResponseWriter, _ *http.Request) {
		certs, err := store.ListCertificates()
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"total_certs":  len(certs),
			"certificates": certs,
		})
	})

	mux.HandleFunc("POST /api/clinic/certificates/verify", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Payload   string `json:"payload"`
			Signature string `json:"signature"`
			PublicKey string `json:"public_key"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
			return
		}
		pub, err1 := base64.StdEncoding.DecodeString(strings.TrimSpace(req.PublicKey))
		sig, err2 := base64.StdEncoding.DecodeString(strings.TrimSpace(req.Signature))
		if err1 != nil || err2 != nil || len(pub) != ed25519.PublicKeySize {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid base64 public_key or signature"})
			return
		}
		valid := ed25519.Verify(ed25519.PublicKey(pub), []byte(req.Payload), sig)
		writeJSON(w, http.StatusOK, map[string]any{"valid": valid})
	})

	mux.HandleFunc("DELETE /api/clinic/certificates/{id}", func(w http.ResponseWriter, r *http.Request) {
		id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
		if err != nil || id <= 0 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid certificate id"})
			return
		}
		deleted, total, err := store.DeleteCertificate(id)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		if !deleted {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "certificate not found"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"deleted":     true,
			"id":          id,
			"total_certs": total,
		})
	})

	return mux
}

func fetchBlindIndex(kmsClient *http.Client, kmsBase, value string) (string, int, []byte) {
	status, body, err := postJSONRaw(kmsClient, kmsBase+"/v1/blind-index", map[string]any{
		"value": base64.StdEncoding.EncodeToString([]byte(value)),
		"nonce": newNonce(),
	})
	if err != nil {
		return "", http.StatusBadGateway, mustJSON(map[string]string{"error": err.Error()})
	}
	if status != http.StatusOK {
		return "", status, body
	}
	var out struct {
		Index string `json:"index"`
	}
	_ = json.Unmarshal(body, &out)
	return out.Index, http.StatusOK, nil
}

func requestDEK(kmsClient *http.Client, kmsBase string) ([]byte, string, int, []byte) {
	status, body, err := postJSONRaw(kmsClient, kmsBase+"/v1/keys/dek", map[string]any{"nonce": newNonce()})
	if err != nil {
		return nil, "", http.StatusBadGateway, mustJSON(map[string]string{"error": err.Error()})
	}
	if status != http.StatusOK {
		return nil, "", status, body
	}
	var dekResp struct {
		PlaintextDEK string `json:"plaintext_dek"`
		EncryptedDEK string `json:"encrypted_dek"`
	}
	_ = json.Unmarshal(body, &dekResp)
	dekBytes, err := base64.StdEncoding.DecodeString(dekResp.PlaintextDEK)
	if err != nil {
		return nil, "", http.StatusInternalServerError, mustJSON(map[string]string{"error": err.Error()})
	}
	return dekBytes, dekResp.EncryptedDEK, http.StatusOK, nil
}

func forwardKMSError(w http.ResponseWriter, status int, raw []byte) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(raw)
}

func mustJSON(v any) []byte {
	b, _ := json.Marshal(v)
	return b
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func zeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

func encryptLocalAESGCM(key, plaintext []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	return gcm.Seal(nonce, nonce, plaintext, nil), nil
}

func decryptLocalAESGCM(key, ciphertext []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(ciphertext) < gcm.NonceSize() {
		return nil, fmt.Errorf("ciphertext too short")
	}
	nonce, ct := ciphertext[:gcm.NonceSize()], ciphertext[gcm.NonceSize():]
	return gcm.Open(nil, nonce, ct, nil)
}

func newMTLSClient(caFile, certFile, keyFile string) (*http.Client, error) {
	caPEM, err := os.ReadFile(caFile)
	if err != nil {
		return nil, fmt.Errorf("read CA: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, fmt.Errorf("parse CA cert")
	}
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("load client cert/key: %w", err)
	}
	return &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				RootCAs:      pool,
				Certificates: []tls.Certificate{cert},
				MinVersion:   tls.VersionTLS12,
			},
		},
	}, nil
}

func postJSONRaw(client *http.Client, url string, body any) (int, []byte, error) {
	raw, _ := json.Marshal(body)
	resp, err := client.Post(url, "application/json", bytes.NewReader(raw))
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, data, nil
}

func newNonce() string {
	b := make([]byte, 16)
	_, _ = io.ReadFull(rand.Reader, b)
	return hex.EncodeToString(b)
}
