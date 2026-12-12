package main

import (
	"bufio"
	"crypto/ed25519"
	"crypto/tls"
	"embed"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

//go:embed web.html
var webFS embed.FS

func runWebUI(kmsClient *http.Client, kmsBase, listenAddr, dbPath string) {
	store, err := openEncryptedDB(dbPath)
	if err != nil {
		log.Fatalf("open sqlite db %s: %v", dbPath, err)
	}
	defer store.Close()

	absDB := store.Path()
	if absDB != ":memory:" {
		if p, err := filepath.Abs(absDB); err == nil {
			absDB = p
		}
	}

	mux := newWebHandlerWithDB(kmsClient, kmsBase, store)
	fmt.Printf("\n[App Server] Web UI:     http://localhost%s\n", listenAddr)
	fmt.Printf("[App Server] SQLite DB:  %s\n", absDB)
	fmt.Printf("[App Server] KMS Vault:  %s (mTLS)\n", kmsBase)
	log.Fatal(http.ListenAndServe(listenAddr, mux))
}

func newWebHandler(kmsClient *http.Client, kmsBase string) http.Handler {
	store, err := openEncryptedDB(":memory:")
	if err != nil {
		log.Fatalf("open in-memory sqlite db: %v", err)
	}
	return newWebHandlerWithDB(kmsClient, kmsBase, store)
}

func newWebHandlerWithDB(kmsClient *http.Client, kmsBase string, store *encryptedDBStore) http.Handler {
	mux := http.NewServeMux()
	sseClient := &http.Client{
		Transport: kmsClient.Transport,
		Timeout:   0, // SSE stream stays open until client disconnects or server shuts down
	}

	mux.HandleFunc("GET /", func(w http.ResponseWriter, _ *http.Request) {
		data, err := webFS.ReadFile("web.html")
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write(data)
	})

	mux.HandleFunc("GET /api/info", func(w http.ResponseWriter, _ *http.Request) {
		hostname, err := os.Hostname()
		if err != nil || hostname == "" {
			hostname = "app-server"
		}
		splitMode := false
		if u, err := url.Parse(kmsBase); err == nil {
			h := strings.ToLower(u.Hostname())
			splitMode = h != "" && h != "localhost" && h != "127.0.0.1" && h != "::1"
		}
		dbLoc := store.Path()
		if dbLoc != ":memory:" {
			if p, err := filepath.Abs(dbLoc); err == nil {
				dbLoc = p
			}
		}
		writeWebJSON(w, http.StatusOK, map[string]any{
			"app_host":   hostname,
			"app_os":     runtime.GOOS + "/" + runtime.GOARCH,
			"kms_target": kmsBase,
			"db_path":    dbLoc,
			"split_mode": splitMode,
		})
	})

	mux.HandleFunc("GET /api/health", func(w http.ResponseWriter, _ *http.Request) {
		proxyGet(w, kmsClient, kmsBase+"/v1/health")
	})

	mux.HandleFunc("GET /api/audit", func(w http.ResponseWriter, _ *http.Request) {
		proxyGet(w, kmsClient, kmsBase+"/v1/audit")
	})

	mux.HandleFunc("GET /api/hardware", func(w http.ResponseWriter, _ *http.Request) {
		proxyGet(w, kmsClient, kmsBase+"/v1/hardware")
	})

	mux.HandleFunc("GET /api/hardware/stream", func(w http.ResponseWriter, r *http.Request) {
		proxySSE(w, r, sseClient, kmsBase+"/v1/hardware/stream")
	})

	mux.HandleFunc("POST /api/unseal", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Shares []string `json:"shares"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeWebJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
			return
		}
		proxyPost(w, kmsClient, kmsBase+"/v1/unseal", req)
	})

	mux.HandleFunc("POST /api/seal", func(w http.ResponseWriter, _ *http.Request) {
		proxyPost(w, kmsClient, kmsBase+"/v1/seal", map[string]any{})
	})

	mux.HandleFunc("POST /api/encrypt-msg", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Message string `json:"message"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Message == "" {
			writeWebJSON(w, http.StatusBadRequest, map[string]string{"error": "message is required"})
			return
		}
		status, body, err := postJSONRaw(kmsClient, kmsBase+"/v1/keys/dek", map[string]any{"nonce": newNonce()})
		if err != nil {
			writeWebJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
			return
		}
		if status != http.StatusOK {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			_, _ = w.Write(body)
			return
		}

		var dekResp struct {
			PlaintextDEK string `json:"plaintext_dek"`
			EncryptedDEK string `json:"encrypted_dek"`
		}
		_ = json.Unmarshal(body, &dekResp)
		dekBytes, err := base64.StdEncoding.DecodeString(dekResp.PlaintextDEK)
		if err != nil {
			writeWebJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		ct, err := encryptLocalAESGCM(dekBytes, []byte(req.Message))
		for i := range dekBytes {
			dekBytes[i] = 0
		}
		if err != nil {
			writeWebJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}

		writeWebJSON(w, http.StatusOK, map[string]string{
			"encrypted_dek": dekResp.EncryptedDEK,
			"ciphertext":    base64.StdEncoding.EncodeToString(ct),
		})
	})

	mux.HandleFunc("POST /api/decrypt-msg", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			EncryptedDEK string `json:"encrypted_dek"`
			Ciphertext   string `json:"ciphertext"`
			Context      string `json:"context"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeWebJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
			return
		}
		ctxLabel := strings.TrimSpace(req.Context)
		if ctxLabel == "" {
			ctxLabel = "web-ui-decrypt"
		}
		status, body, err := postJSONRaw(kmsClient, kmsBase+"/v1/keys/decrypt", map[string]any{
			"encrypted_dek": req.EncryptedDEK,
			"context":       ctxLabel,
			"nonce":         newNonce(),
		})
		if err != nil {
			writeWebJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
			return
		}
		if status != http.StatusOK {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			_, _ = w.Write(body)
			return
		}

		var decResp struct {
			PlaintextDEK string `json:"plaintext_dek"`
		}
		_ = json.Unmarshal(body, &decResp)
		dekBytes, _ := base64.StdEncoding.DecodeString(decResp.PlaintextDEK)
		ctBytes, err := base64.StdEncoding.DecodeString(strings.TrimSpace(req.Ciphertext))
		if err != nil {
			writeWebJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid base64 ciphertext"})
			return
		}
		pt, err := decryptLocalAESGCM(dekBytes, ctBytes)
		for i := range dekBytes {
			dekBytes[i] = 0
		}
		if err != nil {
			writeWebJSON(w, http.StatusBadRequest, map[string]string{"error": "decrypt failed: " + err.Error()})
			return
		}
		writeWebJSON(w, http.StatusOK, map[string]string{"plaintext": string(pt)})
	})

	mux.HandleFunc("POST /api/sign", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Payload string `json:"payload"`
			Context string `json:"context"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		ctxLabel := strings.TrimSpace(req.Context)
		if ctxLabel == "" {
			ctxLabel = "web-ui-sign"
		}
		proxyPost(w, kmsClient, kmsBase+"/v1/sign", map[string]any{
			"payload": base64.StdEncoding.EncodeToString([]byte(req.Payload)),
			"context": ctxLabel,
			"nonce":   newNonce(),
		})
	})

	mux.HandleFunc("POST /api/blind-index", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Value string `json:"value"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		proxyPost(w, kmsClient, kmsBase+"/v1/blind-index", map[string]any{
			"value": base64.StdEncoding.EncodeToString([]byte(req.Value)),
			"nonce": newNonce(),
		})
	})

	mux.HandleFunc("POST /api/replay", func(w http.ResponseWriter, _ *http.Request) {
		fixedNonce := newNonce()
		s1, b1, err := postJSONRaw(kmsClient, kmsBase+"/v1/keys/dek", map[string]any{"nonce": fixedNonce})
		if err != nil {
			writeWebJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
			return
		}
		s2, b2, err := postJSONRaw(kmsClient, kmsBase+"/v1/keys/dek", map[string]any{"nonce": fixedNonce})
		if err != nil {
			writeWebJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
			return
		}
		writeWebJSON(w, s2, map[string]any{
			"request_1_status": s1,
			"request_1_body":   strings.TrimSpace(string(b1)),
			"request_2_status": s2,
			"request_2_body":   strings.TrimSpace(string(b2)),
		})
	})

	mux.HandleFunc("POST /api/test-no-cert", func(w http.ResponseWriter, _ *http.Request) {
		noCertClient := &http.Client{
			Timeout: 5 * time.Second,
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{
					InsecureSkipVerify: true, // test specifically that server rejects missing client cert
				},
			},
		}
		resp, err := noCertClient.Get(kmsBase + "/v1/health")
		if err != nil {
			writeWebJSON(w, http.StatusOK, map[string]any{
				"blocked": true,
				"reason":  err.Error(),
			})
			return
		}
		resp.Body.Close()
		writeWebJSON(w, http.StatusOK, map[string]any{
			"blocked": false,
			"status":  resp.StatusCode,
		})
	})

	mux.HandleFunc("POST /api/test-bad-unseal", func(w http.ResponseWriter, _ *http.Request) {
		bad1 := make([]byte, 33)
		bad1[0] = 1
		bad2 := make([]byte, 33)
		bad2[0] = 2
		payload := map[string]any{
			"shares": []string{
				base64.StdEncoding.EncodeToString(bad1),
				base64.StdEncoding.EncodeToString(bad2),
			},
		}
		var attempts []map[string]any
		for i := 1; i <= 3; i++ {
			st, body, err := postJSONRaw(kmsClient, kmsBase+"/v1/unseal", payload)
			if err != nil {
				writeWebJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
				return
			}
			attempts = append(attempts, map[string]any{
				"attempt": i,
				"status":  st,
				"body":    strings.TrimSpace(string(body)),
			})
		}
		writeWebJSON(w, http.StatusOK, map[string]any{
			"attempts": attempts,
		})
	})

	mux.HandleFunc("POST /api/verify-sign", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Payload   string `json:"payload"`
			Signature string `json:"signature"`
			PublicKey string `json:"public_key"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeWebJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
			return
		}
		pub, err1 := base64.StdEncoding.DecodeString(strings.TrimSpace(req.PublicKey))
		sig, err2 := base64.StdEncoding.DecodeString(strings.TrimSpace(req.Signature))
		if err1 != nil || err2 != nil || len(pub) != ed25519.PublicKeySize {
			writeWebJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid base64 public_key or signature"})
			return
		}
		valid := ed25519.Verify(ed25519.PublicKey(pub), []byte(req.Payload), sig)
		writeWebJSON(w, http.StatusOK, map[string]any{
			"valid": valid,
		})
	})

	mux.HandleFunc("POST /api/db-save", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			IDNumber   string `json:"id_number"`
			SecretNote string `json:"secret_note"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.IDNumber == "" || req.SecretNote == "" {
			writeWebJSON(w, http.StatusBadRequest, map[string]string{"error": "id_number and secret_note are required"})
			return
		}

		// 1. Compute Blind Index via KMS
		st1, b1, err := postJSONRaw(kmsClient, kmsBase+"/v1/blind-index", map[string]any{
			"value": base64.StdEncoding.EncodeToString([]byte(req.IDNumber)),
			"nonce": newNonce(),
		})
		if err != nil {
			writeWebJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
			return
		}
		if st1 != http.StatusOK {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(st1)
			_, _ = w.Write(b1)
			return
		}
		var idxResp struct {
			Index string `json:"index"`
		}
		_ = json.Unmarshal(b1, &idxResp)

		// 2. Request DEK & encrypt secret_note locally (AES-256-GCM)
		st2, b2, err := postJSONRaw(kmsClient, kmsBase+"/v1/keys/dek", map[string]any{"nonce": newNonce()})
		if err != nil {
			writeWebJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
			return
		}
		if st2 != http.StatusOK {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(st2)
			_, _ = w.Write(b2)
			return
		}
		var dekResp struct {
			PlaintextDEK string `json:"plaintext_dek"`
			EncryptedDEK string `json:"encrypted_dek"`
		}
		_ = json.Unmarshal(b2, &dekResp)
		dekBytes, _ := base64.StdEncoding.DecodeString(dekResp.PlaintextDEK)
		ct, err := encryptLocalAESGCM(dekBytes, []byte(req.SecretNote))
		for i := range dekBytes {
			dekBytes[i] = 0
		}
		if err != nil {
			writeWebJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}

		row, total, err := store.Insert(idxResp.Index, dekResp.EncryptedDEK, base64.StdEncoding.EncodeToString(ct))
		if err != nil {
			writeWebJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}

		writeWebJSON(w, http.StatusOK, map[string]any{
			"row":        row,
			"total_rows": total,
		})
	})

	mux.HandleFunc("GET /api/db-rows", func(w http.ResponseWriter, _ *http.Request) {
		rows, err := store.ListAll()
		if err != nil {
			writeWebJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		writeWebJSON(w, http.StatusOK, map[string]any{
			"db_path":    store.Path(),
			"total_rows": len(rows),
			"rows":       rows,
		})
	})

	mux.HandleFunc("DELETE /api/db-rows/{id}", func(w http.ResponseWriter, r *http.Request) {
		id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
		if err != nil || id <= 0 {
			writeWebJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid row id"})
			return
		}
		deleted, total, err := store.DeleteByID(id)
		if err != nil {
			writeWebJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		if !deleted {
			writeWebJSON(w, http.StatusNotFound, map[string]string{"error": "row not found"})
			return
		}
		writeWebJSON(w, http.StatusOK, map[string]any{
			"deleted":    true,
			"id":         id,
			"total_rows": total,
		})
	})

	mux.HandleFunc("POST /api/db-search", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			IDNumber string `json:"id_number"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.IDNumber == "" {
			writeWebJSON(w, http.StatusBadRequest, map[string]string{"error": "id_number is required"})
			return
		}
		st, body, err := postJSONRaw(kmsClient, kmsBase+"/v1/blind-index", map[string]any{
			"value": base64.StdEncoding.EncodeToString([]byte(req.IDNumber)),
			"nonce": newNonce(),
		})
		if err != nil {
			writeWebJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
			return
		}
		if st != http.StatusOK {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(st)
			_, _ = w.Write(body)
			return
		}
		var idxResp struct {
			Index string `json:"index"`
		}
		_ = json.Unmarshal(body, &idxResp)

		matches, total, err := store.SearchByBlindIndex(idxResp.Index)
		if err != nil {
			writeWebJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}

		writeWebJSON(w, http.StatusOK, map[string]any{
			"found":        len(matches) > 0,
			"search_index": idxResp.Index,
			"matches":      matches,
			"total_rows":   total,
		})
	})

	return mux
}

func proxyGet(w http.ResponseWriter, client *http.Client, url string) {
	resp, err := client.Get(url)
	if err != nil {
		writeWebJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	defer resp.Body.Close()
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(readAllBytes(resp.Body))
}

func proxySSE(w http.ResponseWriter, r *http.Request, client *http.Client, url string) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeWebJSON(w, http.StatusInternalServerError, map[string]string{"error": "streaming unsupported"})
		return
	}
	req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, url, nil)
	if err != nil {
		writeWebJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	resp, err := client.Do(req)
	if err != nil {
		writeWebJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(resp.StatusCode)
		_, _ = w.Write(readAllBytes(resp.Body))
		return
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	flusher.Flush()

	reader := bufio.NewReader(resp.Body)
	for {
		line, err := reader.ReadBytes('\n')
		if len(line) > 0 {
			if _, wErr := w.Write(line); wErr != nil {
				return
			}
			flusher.Flush()
		}
		if err != nil {
			return
		}
	}
}

func proxyPost(w http.ResponseWriter, client *http.Client, url string, body any) {
	status, data, err := postJSONRaw(client, url, body)
	if err != nil {
		writeWebJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(data)
}

func readAllBytes(r interface{ Read([]byte) (int, error) }) []byte {
	var out []byte
	buf := make([]byte, 4096)
	for {
		n, err := r.Read(buf)
		if n > 0 {
			out = append(out, buf[:n]...)
		}
		if err != nil {
			break
		}
	}
	return out
}

func writeWebJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}
