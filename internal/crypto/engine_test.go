package crypto

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"testing"

	"hardware-kms/internal"
)

func TestEngineLifecycleAndCrypto(t *testing.T) {
	ctx := context.Background()
	masterKey := make([]byte, MasterKeySize)
	if _, err := io.ReadFull(rand.Reader, masterKey); err != nil {
		t.Fatalf("rand master key: %v", err)
	}

	shares, err := SplitMasterKey(masterKey)
	if err != nil {
		t.Fatalf("SplitMasterKey: %v", err)
	}
	if len(shares) != TotalShares {
		t.Fatalf("expected %d shares, got %d", TotalShares, len(shares))
	}

	eng := NewEngine(KeyCommitment(masterKey))
	if eng.State() != internal.StateSealed {
		t.Fatalf("expected initial state SEALED, got %s", eng.State())
	}

	// Operations must fail while SEALED.
	if _, _, err := eng.GenerateDEK(ctx); !errors.Is(err, internal.ErrSealed) {
		t.Fatalf("expected ErrSealed, got %v", err)
	}

	// Unseal with shares[0] and shares[2] (2-of-3).
	if err := eng.Unseal(ctx, [][]byte{shares[0], shares[2]}); err != nil {
		t.Fatalf("Unseal failed: %v", err)
	}
	if eng.State() != internal.StateReady {
		t.Fatalf("expected READY, got %s", eng.State())
	}

	// Envelope Encryption: GenerateDEK & UnwrapDEK.
	ptDEK, encDEK, err := eng.GenerateDEK(ctx)
	if err != nil {
		t.Fatalf("GenerateDEK: %v", err)
	}
	unwrapped, err := eng.UnwrapDEK(ctx, encDEK)
	if err != nil {
		t.Fatalf("UnwrapDEK: %v", err)
	}
	if !bytes.Equal(ptDEK, unwrapped) {
		t.Fatal("unwrapped DEK does not match generated DEK")
	}

	// Digital Signing (Ed25519).
	payload := []byte("tx_id=99182&amount=50000")
	sig, err := eng.Sign(ctx, payload)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	pub, err := eng.PublicKey(ctx)
	if err != nil {
		t.Fatalf("PublicKey: %v", err)
	}
	if !ed25519.Verify(pub, payload, sig) {
		t.Fatal("Ed25519 signature verification failed")
	}

	// Blind Indexing (HMAC-SHA256) is deterministic for same input.
	idx1, err := eng.BlindIndex(ctx, []byte("1100200300401"))
	if err != nil {
		t.Fatalf("BlindIndex: %v", err)
	}
	idx2, err := eng.BlindIndex(ctx, []byte("1100200300401"))
	if err != nil {
		t.Fatalf("BlindIndex: %v", err)
	}
	if !bytes.Equal(idx1, idx2) || len(idx1) != 32 {
		t.Fatal("BlindIndex mismatch or unexpected length")
	}

	// Zeroize returns engine to SEALED and blocks crypto ops.
	eng.Zeroize()
	if eng.State() != internal.StateSealed {
		t.Fatalf("expected SEALED after Zeroize, got %s", eng.State())
	}
	if _, err := eng.Sign(ctx, payload); !errors.Is(err, internal.ErrSealed) {
		t.Fatalf("expected ErrSealed after Zeroize, got %v", err)
	}
}

func TestPanicZeroizationAfterThreeFailedUnseals(t *testing.T) {
	ctx := context.Background()
	masterKey := bytes.Repeat([]byte{0xAB}, MasterKeySize)
	eng := NewEngine(KeyCommitment(masterKey))

	badShare1 := make([]byte, ShareLength)
	badShare1[0] = 1
	badShare2 := make([]byte, ShareLength)
	badShare2[0] = 2

	for i := 1; i <= 2; i++ {
		err := eng.Unseal(ctx, [][]byte{badShare1, badShare2})
		if !errors.Is(err, internal.ErrInvalidShares) {
			t.Fatalf("attempt %d: expected ErrInvalidShares, got %v", i, err)
		}
	}

	err := eng.Unseal(ctx, [][]byte{badShare1, badShare2})
	if !errors.Is(err, internal.ErrPanicZeroized) {
		t.Fatalf("attempt 3: expected ErrPanicZeroized, got %v", err)
	}
}
