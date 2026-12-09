package main

import (
	"bytes"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"strings"
	"time"
)

func main() {
	addr := flag.String("addr", "https://kms.local:8443", "KMS server base URL")
	caFile := flag.String("ca", "certs/ca.crt", "Path to Internal CA cert")
	certFile := flag.String("cert", "certs/client.crt", "Path to Client cert")
	keyFile := flag.String("key", "certs/client.key", "Path to Client key")
	action := flag.String("action", "health", "Action: health | unseal | seal | dek | decrypt | sign | blind-index | replay")
	sharesFlag := flag.String("shares", "", "Comma-separated base64 shares for unseal (e.g. s1,s2)")
	encDEK := flag.String("encrypted-dek", "", "Base64 encrypted_dek for decrypt")
	payload := flag.String("payload", "tx_id=99182&amount=50000", "Plaintext payload for sign")
	value := flag.String("value", "1100200300401", "Plaintext value for blind-index")
	ctxDesc := flag.String("context", "demo-request", "Context description for critical requests")
	flag.Parse()

	client, err := newMTLSClient(*caFile, *certFile, *keyFile)
	if err != nil {
		log.Fatalf("init mTLS client: %v", err)
	}

	base := strings.TrimRight(*addr, "/")
	switch *action {
	case "health":
		doGet(client, base+"/v1/health")
	case "unseal":
		parts := strings.Split(*sharesFlag, ",")
		if len(parts) < 2 || parts[0] == "" {
			log.Fatal("--shares requires 2 comma-separated base64 shares")
		}
		doPost(client, base+"/v1/unseal", map[string]any{"shares": parts})
	case "seal":
		doPost(client, base+"/v1/seal", map[string]any{})
	case "dek":
		doPost(client, base+"/v1/keys/dek", map[string]any{"nonce": newNonce()})
	case "decrypt":
		if *encDEK == "" {
			log.Fatal("--encrypted-dek is required for decrypt")
		}
		doPost(client, base+"/v1/keys/decrypt", map[string]any{
			"encrypted_dek": *encDEK,
			"context":       *ctxDesc,
			"nonce":         newNonce(),
		})
	case "sign":
		doPost(client, base+"/v1/sign", map[string]any{
			"payload": base64.StdEncoding.EncodeToString([]byte(*payload)),
			"context": *ctxDesc,
			"nonce":   newNonce(),
		})
	case "blind-index":
		doPost(client, base+"/v1/blind-index", map[string]any{
			"value": base64.StdEncoding.EncodeToString([]byte(*value)),
			"nonce": newNonce(),
		})
	case "replay":
		fixedNonce := newNonce()
		fmt.Println("--- Request 1 (fresh nonce) ---")
		doPost(client, base+"/v1/keys/dek", map[string]any{"nonce": fixedNonce})
		fmt.Println("--- Request 2 (replayed nonce, expect 403) ---")
		doPost(client, base+"/v1/keys/dek", map[string]any{"nonce": fixedNonce})
	default:
		log.Fatalf("unknown --action %q", *action)
	}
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

func doGet(client *http.Client, url string) {
	resp, err := client.Get(url)
	if err != nil {
		log.Fatalf("GET %s: %v", url, err)
	}
	defer resp.Body.Close()
	printResp(resp)
}

func doPost(client *http.Client, url string, body any) {
	raw, _ := json.Marshal(body)
	resp, err := client.Post(url, "application/json", bytes.NewReader(raw))
	if err != nil {
		log.Fatalf("POST %s: %v", url, err)
	}
	defer resp.Body.Close()
	printResp(resp)
}

func printResp(resp *http.Response) {
	data, _ := io.ReadAll(resp.Body)
	fmt.Printf("HTTP %d %s\n%s\n", resp.StatusCode, http.StatusText(resp.StatusCode), strings.TrimSpace(string(data)))
}

func newNonce() string {
	b := make([]byte, 16)
	_, _ = io.ReadFull(rand.Reader, b)
	return hex.EncodeToString(b)
}
