package audit

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"hardware-kms/internal"
)

// GenesisHash is the initial H_0 hash (64 zeros) for the audit chain.
const GenesisHash = "0000000000000000000000000000000000000000000000000000000000000000"

// Signer is an optional interface (satisfied by internal.CryptoEngine)
// used to sign each audit hash when the engine is READY.
type Signer interface {
	Sign(ctx context.Context, payload []byte) ([]byte, error)
}

// Logger implements internal.AuditLogger using an append-only NDJSON file
// with SHA-256 hash chaining and optional Ed25519 signatures.
type Logger struct {
	mu       sync.Mutex
	file     *os.File
	signer   Signer
	seq      uint64
	lastHash string
}

// NewLogger opens (or creates) the append-only NDJSON file at path.
// If the file already contains records, it recovers the latest seq and hash.
func NewLogger(path string, signer Signer) (*Logger, error) {
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			return nil, fmt.Errorf("audit: mkdir %s: %w", dir, err)
		}
	}

	seq, lastHash, err := recoverChainState(path)
	if err != nil {
		return nil, err
	}

	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o640)
	if err != nil {
		return nil, fmt.Errorf("audit: open %s: %w", path, err)
	}

	return &Logger{
		file:     f,
		signer:   signer,
		seq:      seq,
		lastHash: lastHash,
	}, nil
}

func recoverChainState(path string) (uint64, string, error) {
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return 0, GenesisHash, nil
		}
		return 0, "", fmt.Errorf("audit: read existing %s: %w", path, err)
	}
	defer f.Close()

	var seq uint64
	lastHash := GenesisHash
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var rec internal.AuditRecord
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			return 0, "", fmt.Errorf("audit: corrupt existing log line: %w", err)
		}
		seq = rec.Seq
		lastHash = rec.Hash
	}
	if err := scanner.Err(); err != nil {
		return 0, "", fmt.Errorf("audit: scan existing log: %w", err)
	}
	return seq, lastHash, nil
}

// ComputeHash computes H_n = SHA256(H_{n-1} || "|" || Timestamp || "|" || ClientID || "|" || Action || "|" || Status).
func ComputeHash(prevHash, timestamp, clientID, action, status string) string {
	h := sha256.New()
	h.Write([]byte(prevHash))
	h.Write([]byte("|"))
	h.Write([]byte(timestamp))
	h.Write([]byte("|"))
	h.Write([]byte(clientID))
	h.Write([]byte("|"))
	h.Write([]byte(action))
	h.Write([]byte("|"))
	h.Write([]byte(status))
	return hex.EncodeToString(h.Sum(nil))
}

// Log appends a new hash-chained record to the audit log.
func (l *Logger) Log(ctx context.Context, event internal.AuditEvent) error {
	l.mu.Lock()
	defer l.mu.Unlock()

	if l.file == nil {
		return fmt.Errorf("audit: logger is closed")
	}

	ts := event.Timestamp
	if ts.IsZero() {
		ts = time.Now().UTC()
	} else {
		ts = ts.UTC()
	}
	tsStr := ts.Format(time.RFC3339Nano)

	nextSeq := l.seq + 1
	hashHex := ComputeHash(l.lastHash, tsStr, event.ClientID, event.Action, event.Status)

	var sigB64 string
	if l.signer != nil {
		if sig, err := l.signer.Sign(ctx, []byte(hashHex)); err == nil && len(sig) > 0 {
			sigB64 = base64.StdEncoding.EncodeToString(sig)
		}
	}

	rec := internal.AuditRecord{
		Seq:       nextSeq,
		Timestamp: tsStr,
		ClientID:  event.ClientID,
		Action:    event.Action,
		Status:    event.Status,
		Detail:    event.Detail,
		PrevHash:  l.lastHash,
		Hash:      hashHex,
		Signature: sigB64,
	}

	line, err := json.Marshal(rec)
	if err != nil {
		return fmt.Errorf("audit: marshal record: %w", err)
	}
	line = append(line, '\n')

	if _, err := l.file.Write(line); err != nil {
		return fmt.Errorf("audit: write record: %w", err)
	}
	if err := l.file.Sync(); err != nil {
		return fmt.Errorf("audit: sync record: %w", err)
	}

	l.seq = nextSeq
	l.lastHash = hashHex
	return nil
}

// LastHash returns the most recent record's SHA-256 hex hash.
func (l *Logger) LastHash() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.lastHash
}

// Close flushes and closes the audit log file.
func (l *Logger) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.file == nil {
		return nil
	}
	err := l.file.Close()
	l.file = nil
	return err
}

// VerifyFile reads an NDJSON audit log file and validates sequence numbers,
// hash chain continuity, SHA-256 digests, and optional Ed25519 signatures.
func VerifyFile(path string, pubKey ed25519.PublicKey) (int, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, fmt.Errorf("open audit log: %w", err)
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	expectedPrev := GenesisHash
	var expectedSeq uint64 = 1
	count := 0

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}

		var rec internal.AuditRecord
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			return count, fmt.Errorf("line %d: invalid JSON: %w", count+1, err)
		}

		if rec.Seq != expectedSeq {
			return count, fmt.Errorf("seq=%d: expected seq=%d", rec.Seq, expectedSeq)
		}
		if rec.PrevHash != expectedPrev {
			return count, fmt.Errorf("seq=%d: prev_hash mismatch (expected %s, got %s)", rec.Seq, expectedPrev, rec.PrevHash)
		}

		computed := ComputeHash(rec.PrevHash, rec.Timestamp, rec.ClientID, rec.Action, rec.Status)
		if rec.Hash != computed {
			return count, fmt.Errorf("seq=%d: hash mismatch (expected %s, got %s)", rec.Seq, computed, rec.Hash)
		}

		if len(pubKey) == ed25519.PublicKeySize && rec.Signature != "" {
			sig, err := base64.StdEncoding.DecodeString(rec.Signature)
			if err != nil {
				return count, fmt.Errorf("seq=%d: invalid base64 signature: %w", rec.Seq, err)
			}
			if !ed25519.Verify(pubKey, []byte(rec.Hash), sig) {
				return count, fmt.Errorf("seq=%d: ed25519 signature verification failed", rec.Seq)
			}
		}

		expectedPrev = rec.Hash
		expectedSeq++
		count++
	}

	if err := scanner.Err(); err != nil {
		return count, fmt.Errorf("scan audit log: %w", err)
	}
	return count, nil
}

// TailRecords returns up to the last limit records from the NDJSON audit file.
func TailRecords(path string, limit int) ([]internal.AuditRecord, error) {
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	defer f.Close()

	var all []internal.AuditRecord
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var rec internal.AuditRecord
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			continue
		}
		all = append(all, rec)
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	if limit > 0 && len(all) > limit {
		all = all[len(all)-limit:]
	}
	return all, nil
}
