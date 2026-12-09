//go:build !linux

package crypto

// mlockBytes is a no-op on non-Linux platforms (e.g., Windows/macOS local development).
// Production builds targeting Raspberry Pi 3 (GOOS=linux GOARCH=arm64) use unix.Mlock.
func mlockBytes(_ []byte) error {
	return nil
}

// munlockBytes is a no-op on non-Linux platforms.
func munlockBytes(_ []byte) {}
