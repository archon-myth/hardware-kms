package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"hardware-kms/internal"
	"hardware-kms/internal/api"
	"hardware-kms/internal/audit"
	"hardware-kms/internal/crypto"
	"hardware-kms/internal/gpio"
)

func main() {
	initKeys := flag.Bool("init-keys", false, "Generate a 256-bit Master Key, split into 2-of-3 Shamir shares, print commitment, and exit")
	keyHashB64 := flag.String("key-hash", os.Getenv("KMS_KEY_HASH"), "Base64-encoded SHA-256 commitment of the Master Key (optional in dev)")
	mockGPIO := flag.Bool("mock-gpio", true, "Use terminal MockHardwareGate instead of Raspberry Pi /dev/gpiochip0")
	gpioChip := flag.String("gpio-chip", "gpiochip0", "Linux GPIO character device name (used when --mock-gpio=false)")
	listenAddr := flag.String("listen", ":8443", "mTLS HTTPS listen address")
	certFile := flag.String("cert", "certs/server.crt", "Path to KMS server TLS certificate")
	keyFile := flag.String("key", "certs/server.key", "Path to KMS server TLS private key")
	caFile := flag.String("ca", "certs/ca.crt", "Path to Internal CA certificate for client mTLS verification")
	auditPath := flag.String("audit-log", "logs/audit.ndjson", "Path to append-only hash-chained audit log")
	flag.Parse()

	if *initKeys {
		if err := runInitKeys(); err != nil {
			log.Fatalf("init-keys failed: %v", err)
		}
		return
	}

	var expectedHash []byte
	if *keyHashB64 != "" {
		decoded, err := base64.StdEncoding.DecodeString(*keyHashB64)
		if err != nil || len(decoded) != 32 {
			log.Fatalf("invalid --key-hash: must be base64-encoded 32-byte SHA-256 commitment")
		}
		expectedHash = decoded
	} else {
		log.Println("[WARN] --key-hash not provided; running in dev mode (any 2 valid shares can unseal)")
	}

	// Layer 2 & 3: Volatile Key Storage & Cryptographic Engine (starts SEALED)
	engine := crypto.NewEngine(expectedHash)

	// Layer 4: Physical Presence Gate (Mock Terminal or Raspberry Pi GPIO)
	var gate internal.HardwareGate
	var err error
	if *mockGPIO {
		gate = gpio.NewMockHardwareGate(os.Stdin, os.Stdout)
	} else {
		gate, err = gpio.NewPiHardwareGate(*gpioChip)
		if err != nil {
			log.Fatalf("init Pi GPIO: %v", err)
		}
	}
	defer gate.Close()

	// Layer 5: Tamper-Evident Hash-Chained Audit Log
	auditLogger, err := audit.NewLogger(*auditPath, engine)
	if err != nil {
		log.Fatalf("init audit logger: %v", err)
	}
	defer auditLogger.Close()

	// Sync initial LED state (SEALED -> Red LED ON) and register Panic Zeroize hook.
	gate.SetSystemState(engine.State())
	gate.OnPanicZeroize(func() {
		log.Println("[PANIC] Hardware panic triggered -> zeroizing Master Key in RAM")
		engine.Zeroize()
		gate.SetSystemState(engine.State())
		_ = auditLogger.Log(context.Background(), internal.AuditEvent{
			Timestamp: time.Now().UTC(),
			ClientID:  "hardware-button",
			Action:    "PANIC_ZEROIZE",
			Status:    "SEALED",
			Detail:    "physical panic button held",
		})
	})

	_ = auditLogger.Log(context.Background(), internal.AuditEvent{
		Timestamp: time.Now().UTC(),
		ClientID:  "system",
		Action:    "BOOT",
		Status:    string(engine.State()),
	})

	// Layer 1: mTLS Gateway
	apiSrv := api.NewServer(engine, gate, auditLogger)
	apiSrv.SetAuditPath(*auditPath)
	mtlsSrv, err := api.NewMTLSServer(*listenAddr, *certFile, *keyFile, *caFile, apiSrv.Handler())
	if err != nil {
		log.Fatalf("init mTLS server (run scripts/gen_certs.sh first): %v", err)
	}

	errCh := make(chan error, 1)
	go func() {
		log.Printf("[KMS] mTLS Server listening on %s (state=%s, mock_gpio=%v, audit=%s)", *listenAddr, engine.State(), *mockGPIO, *auditPath)
		if *mockGPIO {
			log.Println("[KMS] Mock GPIO active: type [a] Approve, [d] Deny, or [p] Panic + Enter anytime to test external buttons (live on Web UI)")
		}
		if err := mtlsSrv.ListenAndServeTLS("", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	select {
	case <-ctx.Done():
		log.Println("[KMS] Shutting down -> zeroizing volatile RAM...")
	case srvErr := <-errCh:
		log.Printf("[KMS] Server error: %v", srvErr)
	}

	apiSrv.Close()
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = mtlsSrv.Shutdown(shutdownCtx)
	engine.Zeroize()
	gate.SetSystemState(internal.StateSealed)
	_ = auditLogger.Log(context.Background(), internal.AuditEvent{
		Timestamp: time.Now().UTC(),
		ClientID:  "system",
		Action:    "SHUTDOWN",
		Status:    string(engine.State()),
	})
}

func runInitKeys() error {
	masterKey := make([]byte, crypto.MasterKeySize)
	if _, err := io.ReadFull(rand.Reader, masterKey); err != nil {
		return fmt.Errorf("generate master key: %w", err)
	}
	defer func() {
		for i := range masterKey {
			masterKey[i] = 0
		}
	}()

	shares, err := crypto.SplitMasterKey(masterKey)
	if err != nil {
		return err
	}
	commitment := crypto.KeyCommitment(masterKey)

	fmt.Println("=== Hardware-Presence KMS: Key Ceremony (2-of-3 Shamir Shares) ===")
	fmt.Printf("KMS_KEY_HASH=%s\n\n", base64.StdEncoding.EncodeToString(commitment))
	for i, s := range shares {
		fmt.Printf("Share %d: %s\n", i+1, base64.StdEncoding.EncodeToString(s))
	}
	fmt.Println("\nStore each share separately. Any 2 shares are required to unseal the KMS.")
	return nil
}
