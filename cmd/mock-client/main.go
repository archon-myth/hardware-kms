package main

import (
	"bufio"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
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
	addr := flag.String("addr", "https://localhost:8443", "KMS server base URL")
	caFile := flag.String("ca", "certs/ca.crt", "Path to Internal CA cert")
	certFile := flag.String("cert", "certs/client.crt", "Path to Client cert")
	keyFile := flag.String("key", "certs/client.key", "Path to Client key")
	action := flag.String("action", "", "Optional non-interactive action: health | unseal | seal | dek | decrypt | sign | blind-index | replay (leave empty for Terminal UI)")
	webAddr := flag.String("web", "", "Start Terminal-themed Web UI on this address (e.g. :8080)")
	dbPath := flag.String("db", "data/encrypted.db", "Path to SQLite database file for Encrypted DB")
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

	if *webAddr != "" {
		runWebUI(client, base, *webAddr, *dbPath)
		return
	}

	if *action == "" {
		runInteractiveUI(client, base)
		return
	}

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

func runInteractiveUI(client *http.Client, base string) {
	reader := bufio.NewReader(os.Stdin)
	var savedEncDEK string
	var savedCiphertext string

	for {
		fmt.Println("\n==================================================")
		fmt.Println("   Hardware-Presence KMS — App Server Terminal UI")
		fmt.Printf("   Target: %s\n", base)
		fmt.Println("==================================================")
		fmt.Println("  [1] เช็กสถานะเครื่อง (GET /v1/health)")
		fmt.Println("  [2] ปลดล็อกเครื่องด้วย Key 2-of-3 (Unseal)")
		fmt.Println("  [3] เข้ารหัสข้อความ (Envelope Encryption: ขอ DEK + เข้ารหัสข้อความ)")
		fmt.Println("  [4] ถอดรหัสข้อความ (Critical: รอปุ่ม Approve -> ถอดข้อความเดิม)")
		fmt.Println("  [5] เซ็นลายมือชื่อดิจิทัล (Critical: Ed25519 Sign)")
		fmt.Println("  [6] สร้าง Blind Index (HMAC-SHA256)")
		fmt.Println("  [7] ทดสอบ Replay Attack (ยิง Nonce ซ้ำ)")
		fmt.Println("  [8] ล็อกเครื่อง / ล้าง RAM (Seal & Zeroize)")
		fmt.Println("  [0] ออกจากโปรแกรม")
		fmt.Print("\nเลือกเมนู [0-8]: ")

		choice, _ := reader.ReadString('\n')
		choice = strings.TrimSpace(choice)

		switch choice {
		case "1":
			doGet(client, base+"/v1/health")

		case "2":
			fmt.Print("ใส่ Share 1 (Base64): ")
			s1, _ := reader.ReadString('\n')
			fmt.Print("ใส่ Share 2 (Base64): ")
			s2, _ := reader.ReadString('\n')
			doPost(client, base+"/v1/unseal", map[string]any{
				"shares": []string{strings.TrimSpace(s1), strings.TrimSpace(s2)},
			})

		case "3":
			fmt.Print("พิมพ์ข้อความที่ต้องการเข้ารหัส (เช่น โอนเงิน 50000 บาท): ")
			msg, _ := reader.ReadString('\n')
			msg = strings.TrimRight(msg, "\r\n")
			if msg == "" {
				fmt.Println("[!] ข้อความห้ามว่าง")
				continue
			}

			status, body, err := postJSONRaw(client, base+"/v1/keys/dek", map[string]any{"nonce": newNonce()})
			if err != nil {
				fmt.Printf("[ERR] %v\n", err)
				continue
			}
			if status != http.StatusOK {
				fmt.Printf("HTTP %d\n%s\n", status, string(body))
				continue
			}

			var dekResp struct {
				PlaintextDEK string `json:"plaintext_dek"`
				EncryptedDEK string `json:"encrypted_dek"`
			}
			_ = json.Unmarshal(body, &dekResp)

			dekBytes, err := base64.StdEncoding.DecodeString(dekResp.PlaintextDEK)
			if err != nil {
				fmt.Printf("[ERR] decode DEK: %v\n", err)
				continue
			}
			ct, err := encryptLocalAESGCM(dekBytes, []byte(msg))
			for i := range dekBytes {
				dekBytes[i] = 0
			}
			if err != nil {
				fmt.Printf("[ERR] encrypt message: %v\n", err)
				continue
			}

			savedEncDEK = dekResp.EncryptedDEK
			savedCiphertext = base64.StdEncoding.EncodeToString(ct)

			fmt.Println("\n[OK] เข้ารหัสข้อความสำเร็จ (ลบ Plaintext DEK ออกจาก RAM แล้ว):")
			fmt.Printf("  - Encrypted DEK : %s\n", savedEncDEK)
			fmt.Printf("  - Ciphertext    : %s\n", savedCiphertext)
			fmt.Println("  (บันทึกค่าไว้ในเมนู [4] แล้ว กด [4] เพื่อทดสอบถอดรหัสได้เลย)")

		case "4":
			encDEK := savedEncDEK
			ctB64 := savedCiphertext
			if encDEK == "" || ctB64 == "" {
				fmt.Print("ใส่ Encrypted DEK (Base64): ")
				encDEK, _ = reader.ReadString('\n')
				encDEK = strings.TrimSpace(encDEK)
				fmt.Print("ใส่ Ciphertext (Base64): ")
				ctB64, _ = reader.ReadString('\n')
				ctB64 = strings.TrimSpace(ctB64)
			} else {
				fmt.Println("ใช้ Encrypted DEK และ Ciphertext ล่าสุดจากเมนู [3]...")
			}

			fmt.Println("กำลังส่งคำขอไปที่ Raspberry Pi... (กรุณากดปุ่ม Approve / พิมพ์ a ภายใน 15 วินาที)")
			status, body, err := postJSONRaw(client, base+"/v1/keys/decrypt", map[string]any{
				"encrypted_dek": encDEK,
				"context":       "decrypt-message-ui",
				"nonce":         newNonce(),
			})
			if err != nil {
				fmt.Printf("[ERR] %v\n", err)
				continue
			}
			if status != http.StatusOK {
				fmt.Printf("HTTP %d %s\n%s\n", status, http.StatusText(status), strings.TrimSpace(string(body)))
				continue
			}

			var decResp struct {
				PlaintextDEK string `json:"plaintext_dek"`
			}
			_ = json.Unmarshal(body, &decResp)

			dekBytes, _ := base64.StdEncoding.DecodeString(decResp.PlaintextDEK)
			ctBytes, err := base64.StdEncoding.DecodeString(ctB64)
			if err != nil {
				fmt.Printf("[ERR] invalid base64 ciphertext: %v\n", err)
				continue
			}
			plaintext, err := decryptLocalAESGCM(dekBytes, ctBytes)
			for i := range dekBytes {
				dekBytes[i] = 0
			}
			if err != nil {
				fmt.Printf("[ERR] decrypt message: %v\n", err)
				continue
			}
			fmt.Printf("\n[OK] ถอดรหัสสำเร็จ! ข้อความเดิมคือ: %q\n", string(plaintext))

		case "5":
			fmt.Print("พิมพ์ข้อมูลที่ต้องการเซ็น (เช่น tx=99183): ")
			msg, _ := reader.ReadString('\n')
			msg = strings.TrimRight(msg, "\r\n")
			fmt.Println("กำลังส่งคำขอ Sign... (กรุณากดปุ่ม Approve/Deny ภายใน 15 วินาที)")
			doPost(client, base+"/v1/sign", map[string]any{
				"payload": base64.StdEncoding.EncodeToString([]byte(msg)),
				"context": "sign-ui",
				"nonce":   newNonce(),
			})

		case "6":
			fmt.Print("พิมพ์ค่าที่ต้องการทำ Blind Index (เช่น เลขบัตร 1100200300401): ")
			val, _ := reader.ReadString('\n')
			val = strings.TrimRight(val, "\r\n")
			doPost(client, base+"/v1/blind-index", map[string]any{
				"value": base64.StdEncoding.EncodeToString([]byte(val)),
				"nonce": newNonce(),
			})

		case "7":
			fixedNonce := newNonce()
			fmt.Println("--- Request 1 (fresh nonce) ---")
			doPost(client, base+"/v1/keys/dek", map[string]any{"nonce": fixedNonce})
			fmt.Println("--- Request 2 (replayed nonce, expect 403) ---")
			doPost(client, base+"/v1/keys/dek", map[string]any{"nonce": fixedNonce})

		case "8":
			doPost(client, base+"/v1/seal", map[string]any{})

		case "0":
			fmt.Println("ลาก่อนครับ!")
			return

		default:
			fmt.Println("กรุณาเลือกเลข 0-8 ครับ")
		}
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

func doGet(client *http.Client, url string) {
	resp, err := client.Get(url)
	if err != nil {
		fmt.Printf("[ERR] GET %s: %v\n", url, err)
		return
	}
	defer resp.Body.Close()
	printResp(resp)
}

func doPost(client *http.Client, url string, body any) {
	status, data, err := postJSONRaw(client, url, body)
	if err != nil {
		fmt.Printf("[ERR] POST %s: %v\n", url, err)
		return
	}
	fmt.Printf("HTTP %d %s\n%s\n", status, http.StatusText(status), strings.TrimSpace(string(data)))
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

func printResp(resp *http.Response) {
	data, _ := io.ReadAll(resp.Body)
	fmt.Printf("HTTP %d %s\n%s\n", resp.StatusCode, http.StatusText(resp.StatusCode), strings.TrimSpace(string(data)))
}

func newNonce() string {
	b := make([]byte, 16)
	_, _ = io.ReadFull(rand.Reader, b)
	return hex.EncodeToString(b)
}
