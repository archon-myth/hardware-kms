package main

import (
	"crypto/ed25519"
	"encoding/base64"
	"flag"
	"fmt"
	"os"
	"strings"

	"hardware-kms/internal/audit"
)

func main() {
	filePath := flag.String("file", "logs/audit.ndjson", "Path to NDJSON audit log file")
	pubKeyB64 := flag.String("pubkey", "", "Optional Base64-encoded Ed25519 public key for signature verification")
	flag.Parse()

	var pubKey ed25519.PublicKey
	if *pubKeyB64 != "" {
		raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(*pubKeyB64))
		if err != nil || len(raw) != ed25519.PublicKeySize {
			fmt.Fprintf(os.Stderr, "[FAIL] Invalid --pubkey (must be base64-encoded 32-byte Ed25519 public key)\n")
			os.Exit(1)
		}
		pubKey = ed25519.PublicKey(raw)
	}

	count, err := audit.VerifyFile(*filePath, pubKey)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[FAIL] Tampering or corruption detected after %d valid records: %v\n", count, err)
		os.Exit(1)
	}

	fmt.Printf("[OK] Verified %d records in %s. Hash chain is intact.\n", count, *filePath)
}
