package gpio

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"

	"hardware-kms/internal"
)

// MockHardwareGate simulates the Raspberry Pi GPIO Physical Presence Gate
// (Approve/Deny/Panic buttons, Yellow/Green/Red LEDs, and Active Buzzer) via a terminal.
type MockHardwareGate struct {
	mu      sync.Mutex
	out     io.Writer
	lines   chan string
	closeCh chan struct{}
	once    sync.Once
	onPanic func()
}

// NewMockHardwareGate creates a terminal-based HardwareGate.
// Pass os.Stdin and os.Stdout for interactive CLI/server runs.
func NewMockHardwareGate(in io.Reader, out io.Writer) *MockHardwareGate {
	if in == nil {
		in = os.Stdin
	}
	if out == nil {
		out = os.Stdout
	}

	m := &MockHardwareGate{
		out:     out,
		lines:   make(chan string, 16),
		closeCh: make(chan struct{}),
	}

	go m.readLoop(in)
	return m
}

func (m *MockHardwareGate) readLoop(in io.Reader) {
	scanner := bufio.NewScanner(in)
	for scanner.Scan() {
		text := strings.TrimSpace(strings.ToLower(scanner.Text()))
		select {
		case m.lines <- text:
		case <-m.closeCh:
			return
		}
	}
}

// RequestApproval prompts the operator in the terminal and waits for Approve, Deny, Panic, or timeout.
func (m *MockHardwareGate) RequestApproval(ctx context.Context, req internal.ApprovalRequest) (internal.ApprovalDecision, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	timeout := req.Timeout
	if timeout <= 0 {
		timeout = 15 * time.Second
	}

	waitCtx := ctx
	var cancel context.CancelFunc
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		waitCtx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}

	// Drain any stale buffered inputs before prompting for this request.
	for {
		select {
		case <-m.lines:
		default:
			goto prompted
		}
	}

prompted:
	fmt.Fprintf(m.out, "\n[GPIO MOCK] LED YELLOW: BLINKING | BUZZER: BEEP!\n")
	fmt.Fprintf(m.out, "[GPIO MOCK] Critical Request: Action=%s | Client=%s | Context=%q\n", req.Action, req.ClientID, req.Context)
	fmt.Fprintf(m.out, "[GPIO MOCK] Press [a] Approve | [d] Deny | [p] Panic Zeroize (Timeout: %s): ", timeout)

	for {
		select {
		case <-waitCtx.Done():
			fmt.Fprintf(m.out, "\n[GPIO MOCK] TIMEOUT -> LED YELLOW: OFF | LED RED: ON\n")
			return internal.DecisionTimeout, waitCtx.Err()

		case input := <-m.lines:
			switch input {
			case "a", "approve", "y", "yes":
				fmt.Fprintf(m.out, "[GPIO MOCK] APPROVED -> LED YELLOW: OFF | LED GREEN: BLINK (OK)\n")
				return internal.DecisionApproved, nil
			case "d", "deny", "n", "no":
				fmt.Fprintf(m.out, "[GPIO MOCK] DENIED -> LED YELLOW: OFF | LED RED: ON\n")
				return internal.DecisionDenied, nil
			case "p", "panic":
				fmt.Fprintf(m.out, "[GPIO MOCK] PANIC ZEROIZE -> LED RED: ON (SEALED)\n")
				if m.onPanic != nil {
					m.onPanic()
				}
				return internal.DecisionPanic, nil
			default:
				fmt.Fprintf(m.out, "[GPIO MOCK] Invalid input %q. Enter [a] Approve, [d] Deny, or [p] Panic: ", input)
			}
		}
	}
}

// SetSystemState logs the status LED transition (Green for READY, Red for SEALED).
func (m *MockHardwareGate) SetSystemState(state internal.EngineState) {
	if state == internal.StateReady {
		fmt.Fprintf(m.out, "[GPIO MOCK] System State: READY -> LED GREEN: ON | LED RED: OFF\n")
		return
	}
	fmt.Fprintf(m.out, "[GPIO MOCK] System State: SEALED -> LED GREEN: OFF | LED RED: ON\n")
}

// TriggerAlert logs activation of the Red Alert LED.
func (m *MockHardwareGate) TriggerAlert() {
	fmt.Fprintf(m.out, "[GPIO MOCK] ALERT -> LED RED: FLASHING (Abnormal API / Auth Failure)\n")
}

// OnPanicZeroize registers a callback invoked when Panic Zeroize is triggered.
func (m *MockHardwareGate) OnPanicZeroize(callback func()) {
	m.onPanic = callback
}

// Close stops the mock terminal reader.
func (m *MockHardwareGate) Close() error {
	m.once.Do(func() {
		close(m.closeCh)
	})
	return nil
}
