package main

import (
	"embed"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strings"
)

//go:embed web.html
var webFS embed.FS

func runWebUI(kmsClient *http.Client, kmsBase, listenAddr string) {
	mux := http.NewServeMux()

	mux.HandleFunc("GET /", func(w http.ResponseWriter, _ *http.Request) {
		data, err := webFS.ReadFile("web.html")
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write(data)
	})

	mux.HandleFunc("GET /api/health", func(w http.ResponseWriter, _ *http.Request) {
		proxyGet(w, kmsClient, kmsBase+"/v1/health")
	})

	mux.HandleFunc("GET /api/audit", func(w http.ResponseWriter, _ *http.Request) {
		proxyGet(w, kmsClient, kmsBase+"/v1/audit")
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
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeWebJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
			return
		}
		status, body, err := postJSONRaw(kmsClient, kmsBase+"/v1/keys/decrypt", map[string]any{
			"encrypted_dek": req.EncryptedDEK,
			"context":       "web-ui-decrypt",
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
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		proxyPost(w, kmsClient, kmsBase+"/v1/sign", map[string]any{
			"payload": base64.StdEncoding.EncodeToString([]byte(req.Payload)),
			"context": "web-ui-sign",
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

	fmt.Printf("\n[Web UI] Open http://localhost%s (or http://kms.local%s) in your browser\n", listenAddr, listenAddr)
	log.Fatal(http.ListenAndServe(listenAddr, mux))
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
