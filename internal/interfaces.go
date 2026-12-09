package internal

import (
	"context"
	"crypto/ed25519"
	"errors"
	"time"
)

// Common sentinel errors shared across KMS components.
var (
	ErrSealed            = errors.New("kms: engine is sealed")
	ErrAlreadyReady      = errors.New("kms: engine is already unsealed")
	ErrInvalidShares     = errors.New("kms: invalid or insufficient key shares")
	ErrPanicZeroized     = errors.New("kms: panic zeroization triggered")
	ErrInvalidCiphertext = errors.New("kms: invalid or corrupted ciphertext")
	ErrEmptyInput        = errors.New("kms: input payload cannot be empty")
)

// EngineState represents the operational state of the KMS Volatile Key Storage.
type EngineState string

const (
	StateSealed EngineState = "SEALED"
	StateReady  EngineState = "READY"
)

// PolicyLevel classifies API operations by risk.
type PolicyLevel string

const (
	PolicyRoutine  PolicyLevel = "ROUTINE"
	PolicyCritical PolicyLevel = "CRITICAL"
)

// ApprovalDecision represents the outcome of a physical presence check.
type ApprovalDecision string

const (
	DecisionApproved ApprovalDecision = "APPROVED"
	DecisionDenied   ApprovalDecision = "DENIED"
	DecisionTimeout  ApprovalDecision = "TIMEOUT"
	DecisionPanic    ApprovalDecision = "PANIC"
)

// ApprovalRequest describes a critical operation awaiting physical confirmation.
type ApprovalRequest struct {
	ClientID string
	Action   string
	Context  string
	Timeout  time.Duration
}

// CryptoEngine defines the contract for Layer 2 (Volatile Key Storage & Unseal)
// and Layer 3 (Cryptographic Engine).
type CryptoEngine interface {
	// State returns the current thread-safe state (SEALED or READY).
	State() EngineState

	// Unseal reconstructs the Master Key into mlock'd RAM from 2-of-3 Shamir shares.
	// Three consecutive failed attempts trigger Panic Zeroization.
	Unseal(ctx context.Context, shares [][]byte) error

	// Zeroize overwrites all sensitive key material in RAM with 0x00 and transitions to SEALED.
	Zeroize()

	// GenerateDEK creates a random 256-bit DEK and wraps it with the Master Key (AES-256-GCM).
	GenerateDEK(ctx context.Context) (plaintextDEK []byte, encryptedDEK []byte, err error)

	// UnwrapDEK decrypts a wrapped DEK using the Master Key (AES-256-GCM).
	UnwrapDEK(ctx context.Context, encryptedDEK []byte) (plaintextDEK []byte, err error)

	// Sign produces an Ed25519 digital signature over payload.
	Sign(ctx context.Context, payload []byte) ([]byte, error)

	// PublicKey returns the Ed25519 public key associated with the active Master Key.
	PublicKey(ctx context.Context) (ed25519.PublicKey, error)

	// BlindIndex computes an HMAC-SHA256 blind index using the RAM-resident Pepper Key.
	BlindIndex(ctx context.Context, value []byte) ([]byte, error)
}

// HardwareGate defines the contract for Layer 4 (Physical Presence Gate).
// Implemented by internal/gpio/pi.go (Raspberry Pi GPIO) and internal/gpio/mock.go (Terminal).
type HardwareGate interface {
	// RequestApproval triggers pending indicators (Yellow LED + Buzzer) and waits
	// for physical Approve, Deny, Panic, or context timeout.
	RequestApproval(ctx context.Context, req ApprovalRequest) (ApprovalDecision, error)

	// SetSystemState updates status LEDs (Green for READY, Red for SEALED).
	SetSystemState(state EngineState)

	// TriggerAlert activates the Red Alert LED for abnormal API or auth failures.
	TriggerAlert()

	// OnPanicZeroize registers a callback invoked immediately when the Panic button
	// is triggered (e.g., holding Deny/Panic for 5s), even outside an active request.
	OnPanicZeroize(callback func())

	// Close releases underlying hardware/terminal resources.
	Close() error
}

// AuditEvent represents an event submitted to the tamper-evident audit log.
type AuditEvent struct {
	Timestamp time.Time
	ClientID  string
	Action    string
	Status    string
	Detail    string
}

// AuditRecord represents a persisted line in logs/audit.ndjson.
type AuditRecord struct {
	Seq       uint64 `json:"seq"`
	Timestamp string `json:"timestamp"`
	ClientID  string `json:"client_id"`
	Action    string `json:"action"`
	Status    string `json:"status"`
	Detail    string `json:"detail,omitempty"`
	PrevHash  string `json:"prev_hash"`
	Hash      string `json:"hash"`
	Signature string `json:"signature,omitempty"`
}

// AuditLogger defines the contract for Layer 5 (Tamper-Evident Hash-Chained Ledger).
type AuditLogger interface {
	// Log appends a hash-chained (and optionally signed) record to the audit log.
	Log(ctx context.Context, event AuditEvent) error

	// LastHash returns the hex-encoded SHA-256 hash of the most recent record.
	LastHash() string

	// Close flushes and closes the underlying log file.
	Close() error
}
