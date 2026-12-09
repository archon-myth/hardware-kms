package audit

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"hardware-kms/internal"
)

func TestAuditLoggerChainAndTamperDetection(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "audit.ndjson")

	logger, err := NewLogger(logPath, nil)
	if err != nil {
		t.Fatalf("NewLogger: %v", err)
	}

	ctx := context.Background()
	events := []internal.AuditEvent{
		{Timestamp: time.Now(), ClientID: "system", Action: "BOOT", Status: "SEALED"},
		{Timestamp: time.Now(), ClientID: "app-server-01", Action: "DECRYPT", Status: "PHYSICAL_APPROVE", Detail: "tx=1"},
		{Timestamp: time.Now(), ClientID: "app-server-01", Action: "SIGN", Status: "TIMEOUT", Detail: "tx=2"},
	}
	for _, ev := range events {
		if err := logger.Log(ctx, ev); err != nil {
			t.Fatalf("Log: %v", err)
		}
	}
	if err := logger.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	count, err := VerifyFile(logPath, nil)
	if err != nil {
		t.Fatalf("VerifyFile failed on valid log: %v", err)
	}
	if count != len(events) {
		t.Fatalf("expected %d verified records, got %d", len(events), count)
	}

	// Tamper 1 character in the log and verify detection.
	raw, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	tampered := strings.Replace(string(raw), "PHYSICAL_APPROVE", "PHYSICAL_DENIED!", 1)
	if err := os.WriteFile(logPath, []byte(tampered), 0o640); err != nil {
		t.Fatalf("WriteFile tampered: %v", err)
	}

	if _, err := VerifyFile(logPath, nil); err == nil {
		t.Fatal("expected VerifyFile to detect tampering, but got nil error")
	}
}
