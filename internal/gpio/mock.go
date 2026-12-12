package gpio

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"hardware-kms/internal"
)

var _ internal.HardwareMonitor = (*MockHardwareGate)(nil)

// MockHardwareGate simulates the Raspberry Pi GPIO Physical Presence Gate
// (Approve/Deny/Panic buttons, Yellow/Green/Red LEDs, and Active Buzzer) via a terminal.
type MockHardwareGate struct {
	mu          sync.Mutex
	outMu       sync.Mutex
	out         io.Writer
	lines       chan string
	closeCh     chan struct{}
	once        sync.Once
	panicMu     sync.Mutex
	onPanic     func()
	interactive atomic.Bool
	tracker     *hardwareTracker
}

// NewMockHardwareGate creates a terminal-based HardwareGate.
// Pass os.Stdin and os.Stdout for interactive CLI/server runs.
func NewMockHardwareGate(in io.Reader, out io.Writer) *MockHardwareGate {
	interactive := false
	if in == nil {
		in = os.Stdin
		interactive = true
	} else if in == os.Stdin {
		interactive = true
	}
	if out == nil {
		out = os.Stdout
	}

	m := &MockHardwareGate{
		out:     out,
		lines:   make(chan string, 16),
		closeCh: make(chan struct{}),
		tracker: newHardwareTracker("mock-terminal"),
	}
	m.interactive.Store(interactive)

	go m.readLoop(in)
	return m
}

// SetInteractive enables or disables idle external button test handling from the input reader.
// Interactive mode defaults to true when reading from os.Stdin and false for buffered test inputs.
func (m *MockHardwareGate) SetInteractive(v bool) {
	m.interactive.Store(v)
}

func (m *MockHardwareGate) printf(format string, args ...any) {
	m.outMu.Lock()
	defer m.outMu.Unlock()
	_, _ = fmt.Fprintf(m.out, format, args...)
}

func (m *MockHardwareGate) invokePanic() {
	m.panicMu.Lock()
	cb := m.onPanic
	m.panicMu.Unlock()
	if cb != nil {
		cb()
	}
}

func (m *MockHardwareGate) readLoop(in io.Reader) {
	scanner := bufio.NewScanner(in)
	for scanner.Scan() {
		text := strings.TrimSpace(strings.ToLower(scanner.Text()))

		if m.interactive.Load() {
			if pending, _ := m.tracker.isPending(); !pending {
				m.handleIdleInput(text)
				continue
			}
		}

		select {
		case m.lines <- text:
		case <-m.closeCh:
			return
		}
	}
}

func (m *MockHardwareGate) handleIdleInput(input string) {
	switch input {
	case "":
		return
	case "a", "approve", "y", "yes":
		m.tracker.pulseButton("APPROVE", 450*time.Millisecond)
		m.tracker.recordEvent("APPROVE", "GPIO 17 (Mock)", "IDLE_TEST", "Keyboard 'a' pressed while idle (test only)", false)
		m.printf("[GPIO MOCK] IDLE TEST -> Button APPROVE (GPIO 17) pressed [live on Web UI]\n")
	case "d", "deny", "n", "no":
		m.tracker.pulseButton("DENY", 450*time.Millisecond)
		m.tracker.recordEvent("DENY", "GPIO 27 (Mock)", "IDLE_TEST", "Keyboard 'd' pressed while idle (test only)", false)
		m.printf("[GPIO MOCK] IDLE TEST -> Button DENY (GPIO 27) pressed [live on Web UI]\n")
	case "p", "panic":
		m.tracker.pulseButton("DENY", 750*time.Millisecond)
		m.tracker.recordEvent("PANIC", "GPIO 27 Hold 5s (Mock)", "IDLE_PANIC", "Keyboard 'p' -> Panic Zeroize triggered", false)
		m.printf("[GPIO MOCK] PANIC ZEROIZE (IDLE) -> LED RED: ON (SEALED)\n")
		m.invokePanic()
	default:
		m.printf("[GPIO MOCK] Idle input %q ignored. Press [a] Test Approve, [d] Test Deny, or [p] Panic Zeroize.\n", input)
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

	m.tracker.setPendingApproval(&req, timeout)
	defer m.tracker.setPendingApproval(nil, 0)

	m.printf("\n[GPIO MOCK] LED YELLOW: BLINKING | BUZZER: BEEP!\n")
	m.printf("[GPIO MOCK] Critical Request: Action=%s | Client=%s | Context=%q\n", req.Action, req.ClientID, req.Context)
	m.printf("[GPIO MOCK] Press [a] Approve | [d] Deny | [p] Panic Zeroize (Timeout: %s): ", timeout)

	for {
		select {
		case <-waitCtx.Done():
			m.tracker.recordEvent("TIMEOUT", "TIMER", req.Action, "Physical approval timed out", true)
			m.printf("\n[GPIO MOCK] TIMEOUT -> LED YELLOW: OFF | LED RED: ON\n")
			return internal.DecisionTimeout, waitCtx.Err()

		case input := <-m.lines:
			switch input {
			case "a", "approve", "y", "yes":
				m.tracker.pulseButton("APPROVE", 450*time.Millisecond)
				m.tracker.recordEvent("APPROVE", "GPIO 17 (Mock)", req.Action, "Approved via terminal mock", true)
				m.printf("[GPIO MOCK] APPROVED -> LED YELLOW: OFF | LED GREEN: BLINK (OK)\n")
				return internal.DecisionApproved, nil
			case "d", "deny", "n", "no":
				m.tracker.pulseButton("DENY", 450*time.Millisecond)
				m.tracker.recordEvent("DENY", "GPIO 27 (Mock)", req.Action, "Denied via terminal mock", true)
				m.printf("[GPIO MOCK] DENIED -> LED YELLOW: OFF | LED RED: ON\n")
				return internal.DecisionDenied, nil
			case "p", "panic":
				m.tracker.pulseButton("DENY", 750*time.Millisecond)
				m.tracker.recordEvent("PANIC", "GPIO 27 Hold 5s (Mock)", req.Action, "Panic Zeroize via terminal mock", true)
				m.printf("[GPIO MOCK] PANIC ZEROIZE -> LED RED: ON (SEALED)\n")
				m.invokePanic()
				return internal.DecisionPanic, nil
			default:
				m.printf("[GPIO MOCK] Invalid input %q. Enter [a] Approve, [d] Deny, or [p] Panic: ", input)
			}
		}
	}
}

// SetSystemState logs the status LED transition (Green for READY, Red for SEALED).
func (m *MockHardwareGate) SetSystemState(state internal.EngineState) {
	m.tracker.setSystemState(state)
	if state == internal.StateReady {
		m.printf("[GPIO MOCK] System State: READY -> LED GREEN: ON | LED RED: OFF\n")
		return
	}
	m.printf("[GPIO MOCK] System State: SEALED -> LED GREEN: OFF | LED RED: ON\n")
}

// TriggerAlert logs activation of the Red Alert LED.
func (m *MockHardwareGate) TriggerAlert() {
	m.tracker.triggerAlert(900 * time.Millisecond)
	m.printf("[GPIO MOCK] ALERT -> LED RED: FLASHING (Abnormal API / Auth Failure)\n")
}

// OnPanicZeroize registers a callback invoked when Panic Zeroize is triggered.
func (m *MockHardwareGate) OnPanicZeroize(callback func()) {
	m.panicMu.Lock()
	defer m.panicMu.Unlock()
	m.onPanic = callback
}

// Status returns the current read-only snapshot of simulated GPIO LEDs, Buzzer, and button events.
func (m *MockHardwareGate) Status() internal.HardwareStatus {
	return m.tracker.Status()
}

// Subscribe returns a channel receiving live HardwareStatus updates on every button/LED change.
func (m *MockHardwareGate) Subscribe() (<-chan internal.HardwareStatus, func()) {
	return m.tracker.Subscribe()
}

// Close stops the mock terminal reader and closes telemetry subscribers.
func (m *MockHardwareGate) Close() error {
	m.once.Do(func() {
		close(m.closeCh)
		m.tracker.Close()
	})
	return nil
}
