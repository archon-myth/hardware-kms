//go:build !linux

package gpio

import (
	"errors"

	"hardware-kms/internal"
)

// NewPiHardwareGate is only supported on Linux (Raspberry Pi /dev/gpiochip0).
func NewPiHardwareGate(_ string) (internal.HardwareGate, error) {
	return nil, errors.New("gpio: Raspberry Pi /dev/gpiochip0 is only supported on Linux; use --mock-gpio=true")
}
