//go:build linux

package crypto

import "golang.org/x/sys/unix"

// mlockBytes pins the backing memory pages in RAM to prevent swapping to MicroSD/disk.
func mlockBytes(b []byte) error {
	if len(b) == 0 {
		return nil
	}
	return unix.Mlock(b)
}

// munlockBytes releases the memory lock after sensitive bytes have been zeroized.
func munlockBytes(b []byte) {
	if len(b) == 0 {
		return
	}
	_ = unix.Munlock(b)
}
