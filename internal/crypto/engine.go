package crypto

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"runtime"
	"sync"

	"hardware-kms/internal"
)

const (
	MasterKeySize        = 32
	DEKSize              = 32
	ShareLength          = 1 + MasterKeySize // 1-byte x-coordinate + 32-byte y-values
	RequiredShares       = 2
	TotalShares          = 3
	MaxUnsealFailures    = 3
	aesGCMNonceSize      = 12
	aesGCMOverhead       = aesGCMNonceSize + 16
	keyVerifyDomain      = "kms-key-verify-v1:"
	pepperDeriveDomain   = "kms-pepper-v1"
	signingDeriveDomain  = "kms-ed25519-v1"
)

// Engine implements internal.CryptoEngine for Layer 2 (Volatile Key Storage & Unseal)
// and Layer 3 (Envelope Encryption, Ed25519 Signing, HMAC-SHA256 Blind Indexing).
type Engine struct {
	mu              sync.RWMutex
	state           internal.EngineState
	expectedKeyHash []byte

	masterKey     []byte
	pepperKey     []byte
	signingKey    ed25519.PrivateKey
	publicKey     ed25519.PublicKey
	failedUnseals int
}

// NewEngine creates a new CryptoEngine starting in the SEALED state.
// If expectedKeyHash is 32 bytes (computed via KeyCommitment), Unseal verifies
// the reconstructed Master Key against it and triggers Panic Zeroization after 3 failures.
func NewEngine(expectedKeyHash []byte) *Engine {
	var commitment []byte
	if len(expectedKeyHash) == sha256.Size {
		commitment = make([]byte, sha256.Size)
		copy(commitment, expectedKeyHash)
	}
	return &Engine{
		state:           internal.StateSealed,
		expectedKeyHash: commitment,
	}
}

// KeyCommitment computes the SHA-256 verification hash for a 32-byte Master Key.
func KeyCommitment(masterKey []byte) []byte {
	h := sha256.New()
	h.Write([]byte(keyVerifyDomain))
	h.Write(masterKey)
	return h.Sum(nil)
}

// State returns the current operational state (SEALED or READY) safely.
func (e *Engine) State() internal.EngineState {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.state
}

// Unseal reconstructs the 256-bit Master Key from 2-of-3 Shamir key shares
// into mlock'd RAM and transitions the engine to READY.
// Three consecutive failed attempts trigger Panic Zeroization.
func (e *Engine) Unseal(ctx context.Context, shares [][]byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	e.mu.Lock()
	defer e.mu.Unlock()

	if e.state == internal.StateReady {
		return internal.ErrAlreadyReady
	}

	reconstructed, err := CombineShares(shares)
	if err != nil {
		return e.recordUnsealFailureLocked(err)
	}

	if len(e.expectedKeyHash) == sha256.Size {
		actualHash := KeyCommitment(reconstructed)
		if subtle.ConstantTimeCompare(actualHash, e.expectedKeyHash) != 1 {
			zeroBytes(reconstructed)
			return e.recordUnsealFailureLocked(internal.ErrInvalidShares)
		}
	}

	if err := mlockBytes(reconstructed); err != nil {
		zeroBytes(reconstructed)
		return fmt.Errorf("kms: mlock master key: %w", err)
	}

	pepper := deriveSubkey(reconstructed, pepperDeriveDomain)
	if err := mlockBytes(pepper); err != nil {
		zeroBytes(pepper)
		munlockBytes(reconstructed)
		zeroBytes(reconstructed)
		return fmt.Errorf("kms: mlock pepper key: %w", err)
	}

	seed := deriveSubkey(reconstructed, signingDeriveDomain)
	privKey := ed25519.NewKeyFromSeed(seed)
	zeroBytes(seed)
	if err := mlockBytes(privKey); err != nil {
		zeroBytes(privKey)
		munlockBytes(pepper)
		zeroBytes(pepper)
		munlockBytes(reconstructed)
		zeroBytes(reconstructed)
		return fmt.Errorf("kms: mlock signing key: %w", err)
	}

	pubKey := make(ed25519.PublicKey, ed25519.PublicKeySize)
	copy(pubKey, privKey.Public().(ed25519.PublicKey))

	e.masterKey = reconstructed
	e.pepperKey = pepper
	e.signingKey = privKey
	e.publicKey = pubKey
	e.failedUnseals = 0
	e.state = internal.StateReady

	return nil
}

func (e *Engine) recordUnsealFailureLocked(cause error) error {
	e.failedUnseals++
	if e.failedUnseals >= MaxUnsealFailures {
		e.zeroizeLocked()
		e.failedUnseals = 0
		return fmt.Errorf("%w: %v", internal.ErrPanicZeroized, cause)
	}
	return cause
}

// Zeroize overwrites all sensitive key material in RAM with 0x00,
// calls runtime.KeepAlive to prevent compiler dead-store elimination,
// unlocks memory pages, and transitions back to SEALED.
func (e *Engine) Zeroize() {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.zeroizeLocked()
	e.failedUnseals = 0
}

func (e *Engine) zeroizeLocked() {
	if len(e.masterKey) > 0 {
		zeroBytes(e.masterKey)
		munlockBytes(e.masterKey)
		e.masterKey = nil
	}
	if len(e.pepperKey) > 0 {
		zeroBytes(e.pepperKey)
		munlockBytes(e.pepperKey)
		e.pepperKey = nil
	}
	if len(e.signingKey) > 0 {
		zeroBytes(e.signingKey)
		munlockBytes(e.signingKey)
		e.signingKey = nil
	}
	e.publicKey = nil
	e.state = internal.StateSealed
}

// zeroBytes overwrites b with 0x00 and calls runtime.KeepAlive so the compiler
// cannot optimize away the zeroing loop.
func zeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
	runtime.KeepAlive(b)
}

// GenerateDEK generates a random 256-bit Data Encryption Key and wraps it
// with the RAM-resident Master Key (KEK) using AES-256-GCM.
func (e *Engine) GenerateDEK(ctx context.Context) ([]byte, []byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}

	e.mu.RLock()
	defer e.mu.RUnlock()

	if e.state != internal.StateReady {
		return nil, nil, internal.ErrSealed
	}

	plaintextDEK := make([]byte, DEKSize)
	if _, err := io.ReadFull(rand.Reader, plaintextDEK); err != nil {
		return nil, nil, fmt.Errorf("kms: generate random DEK: %w", err)
	}

	encryptedDEK, err := wrapAESGCM(e.masterKey, plaintextDEK)
	if err != nil {
		zeroBytes(plaintextDEK)
		return nil, nil, err
	}

	return plaintextDEK, encryptedDEK, nil
}

// UnwrapDEK decrypts a wrapped DEK using the RAM-resident Master Key (AES-256-GCM).
func (e *Engine) UnwrapDEK(ctx context.Context, encryptedDEK []byte) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	e.mu.RLock()
	defer e.mu.RUnlock()

	if e.state != internal.StateReady {
		return nil, internal.ErrSealed
	}

	return unwrapAESGCM(e.masterKey, encryptedDEK)
}

// Sign produces an Ed25519 digital signature over payload.
func (e *Engine) Sign(ctx context.Context, payload []byte) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(payload) == 0 {
		return nil, internal.ErrEmptyInput
	}

	e.mu.RLock()
	defer e.mu.RUnlock()

	if e.state != internal.StateReady {
		return nil, internal.ErrSealed
	}

	sig := ed25519.Sign(e.signingKey, payload)
	return sig, nil
}

// PublicKey returns a copy of the active Ed25519 public key.
func (e *Engine) PublicKey(ctx context.Context) (ed25519.PublicKey, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	e.mu.RLock()
	defer e.mu.RUnlock()

	if e.state != internal.StateReady {
		return nil, internal.ErrSealed
	}

	out := make(ed25519.PublicKey, len(e.publicKey))
	copy(out, e.publicKey)
	return out, nil
}

// BlindIndex computes an HMAC-SHA256 blind index using the RAM-resident Pepper Key.
func (e *Engine) BlindIndex(ctx context.Context, value []byte) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(value) == 0 {
		return nil, internal.ErrEmptyInput
	}

	e.mu.RLock()
	defer e.mu.RUnlock()

	if e.state != internal.StateReady {
		return nil, internal.ErrSealed
	}

	mac := hmac.New(sha256.New, e.pepperKey)
	mac.Write(value)
	return mac.Sum(nil), nil
}

func deriveSubkey(masterKey []byte, domain string) []byte {
	mac := hmac.New(sha256.New, masterKey)
	mac.Write([]byte(domain))
	return mac.Sum(nil)
}

func wrapAESGCM(kek, plaintext []byte) ([]byte, error) {
	block, err := aes.NewCipher(kek)
	if err != nil {
		return nil, fmt.Errorf("kms: aes cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("kms: gcm: %w", err)
	}

	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, fmt.Errorf("kms: gcm nonce: %w", err)
	}

	return gcm.Seal(nonce, nonce, plaintext, nil), nil
}

func unwrapAESGCM(kek, ciphertext []byte) ([]byte, error) {
	if len(ciphertext) < aesGCMOverhead {
		return nil, internal.ErrInvalidCiphertext
	}

	block, err := aes.NewCipher(kek)
	if err != nil {
		return nil, fmt.Errorf("kms: aes cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("kms: gcm: %w", err)
	}

	nonceSize := gcm.NonceSize()
	nonce, ct := ciphertext[:nonceSize], ciphertext[nonceSize:]
	plaintext, err := gcm.Open(nil, nonce, ct, nil)
	if err != nil {
		return nil, internal.ErrInvalidCiphertext
	}
	return plaintext, nil
}

// SplitMasterKey splits a 32-byte Master Key into 3 Shamir shares (threshold 2-of-3) over GF(256).
// Each returned share is 33 bytes: [x-coordinate (1 byte) || y-values (32 bytes)].
func SplitMasterKey(masterKey []byte) ([][]byte, error) {
	if len(masterKey) != MasterKeySize {
		return nil, fmt.Errorf("kms: master key must be %d bytes", MasterKeySize)
	}

	coeffs := make([]byte, MasterKeySize)
	if _, err := io.ReadFull(rand.Reader, coeffs); err != nil {
		return nil, fmt.Errorf("kms: random coefficients: %w", err)
	}
	defer zeroBytes(coeffs)

	shares := make([][]byte, TotalShares)
	for s := 0; s < TotalShares; s++ {
		x := byte(s + 1) // x = 1, 2, 3
		share := make([]byte, ShareLength)
		share[0] = x
		for i := 0; i < MasterKeySize; i++ {
			share[1+i] = masterKey[i] ^ gfMul(coeffs[i], x)
		}
		shares[s] = share
	}
	return shares, nil
}

// CombineShares reconstructs the 32-byte Master Key from at least 2 valid 2-of-3 shares over GF(256).
func CombineShares(shares [][]byte) ([]byte, error) {
	if len(shares) < RequiredShares {
		return nil, internal.ErrInvalidShares
	}

	seenX := make(map[byte]bool, len(shares))
	for _, s := range shares {
		if len(s) != ShareLength || s[0] == 0 {
			return nil, internal.ErrInvalidShares
		}
		if seenX[s[0]] {
			return nil, errors.New("kms: duplicate share coordinate")
		}
		seenX[s[0]] = true
	}

	s0, s1 := shares[0], shares[1]
	x0, x1 := s0[0], s1[0]
	denom := x1 ^ x0
	if denom == 0 {
		return nil, internal.ErrInvalidShares
	}

	l0 := gfDiv(x1, denom)
	l1 := gfDiv(x0, denom)

	secret := make([]byte, MasterKeySize)
	for i := 0; i < MasterKeySize; i++ {
		secret[i] = gfMul(s0[1+i], l0) ^ gfMul(s1[1+i], l1)
	}
	return secret, nil
}

// gfMul multiplies two elements in GF(2^8) with AES irreducible polynomial x^8 + x^4 + x^3 + x + 1 (0x11b).
func gfMul(a, b byte) byte {
	var p byte
	for i := 0; i < 8; i++ {
		if b&1 != 0 {
			p ^= a
		}
		hiBit := a & 0x80
		a <<= 1
		if hiBit != 0 {
			a ^= 0x1b
		}
		b >>= 1
	}
	return p
}

// gfDiv divides a by b in GF(2^8).
func gfDiv(a, b byte) byte {
	if b == 0 {
		return 0
	}
	return gfMul(a, gfInv(b))
}

// gfInv computes the multiplicative inverse of a in GF(2^8) via a^254.
func gfInv(a byte) byte {
	if a == 0 {
		return 0
	}
	res := byte(1)
	base := a
	exp := byte(254)
	for exp > 0 {
		if exp&1 != 0 {
			res = gfMul(res, base)
		}
		base = gfMul(base, base)
		exp >>= 1
	}
	return res
}
