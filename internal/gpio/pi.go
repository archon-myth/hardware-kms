//go:build linux

package gpio

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/warthog618/go-gpiocdev"
	"hardware-kms/internal"
)

var _ internal.HardwareMonitor = (*PiHardwareGate)(nil)

const (
	pinApprove   = 17 // Physical Pin 11
	pinDenyPanic = 27 // Physical Pin 13
	pinLEDYellow = 22 // Physical Pin 15
	pinLEDGreen  = 23 // Physical Pin 16
	pinLEDRed    = 24 // Physical Pin 18
	pinBuzzer    = 25 // Physical Pin 22

	debouncePeriod    = 50 * time.Millisecond
	panicHoldDuration = 5 * time.Second
)

// PiHardwareGate implements internal.HardwareGate and internal.HardwareMonitor
// using Linux /dev/gpiochip0 via github.com/warthog618/go-gpiocdev.
type PiHardwareGate struct {
	mu      sync.Mutex
	chip    *gpiocdev.Chip
	approve *gpiocdev.Line
	deny    *gpiocdev.Line
	ledY    *gpiocdev.Line
	ledG    *gpiocdev.Line
	ledR    *gpiocdev.Line
	buzzer  *gpiocdev.Line

	approveCh chan struct{}
	denyCh    chan struct{}
	panicCh   chan struct{}

	panicMu    sync.Mutex
	panicTimer *time.Timer
	onPanic    func()
	tracker    *hardwareTracker
	closeOnce  sync.Once
}

// NewPiHardwareGate opens gpiochip0 and configures all 6 GPIO lines (3.3V logic).
func NewPiHardwareGate(chipName string) (*PiHardwareGate, error) {
	if chipName == "" {
		chipName = "gpiochip0"
	}
	chip, err := gpiocdev.NewChip(chipName)
	if err != nil {
		return nil, fmt.Errorf("gpio: open %s: %w", chipName, err)
	}

	g := &PiHardwareGate{
		chip:      chip,
		approveCh: make(chan struct{}, 4),
		denyCh:    make(chan struct{}, 4),
		panicCh:   make(chan struct{}, 4),
		tracker:   newHardwareTracker("pi-gpio"),
	}

	cleanup := func() {
		_ = g.Close()
	}

	if g.ledY, err = chip.RequestLine(pinLEDYellow, gpiocdev.AsOutput(0)); err != nil {
		cleanup()
		return nil, fmt.Errorf("gpio: request yellow LED (GPIO %d): %w", pinLEDYellow, err)
	}
	if g.ledG, err = chip.RequestLine(pinLEDGreen, gpiocdev.AsOutput(0)); err != nil {
		cleanup()
		return nil, fmt.Errorf("gpio: request green LED (GPIO %d): %w", pinLEDGreen, err)
	}
	if g.ledR, err = chip.RequestLine(pinLEDRed, gpiocdev.AsOutput(1)); err != nil {
		cleanup()
		return nil, fmt.Errorf("gpio: request red LED (GPIO %d): %w", pinLEDRed, err)
	}
	if g.buzzer, err = chip.RequestLine(pinBuzzer, gpiocdev.AsOutput(0)); err != nil {
		cleanup()
		return nil, fmt.Errorf("gpio: request buzzer (GPIO %d): %w", pinBuzzer, err)
	}

	g.approve, err = chip.RequestLine(
		pinApprove,
		gpiocdev.WithPullUp,
		gpiocdev.WithDebounce(debouncePeriod),
		gpiocdev.WithBothEdges,
		gpiocdev.WithEventHandler(g.handleApproveEdge),
	)
	if err != nil {
		cleanup()
		return nil, fmt.Errorf("gpio: request approve button (GPIO %d): %w", pinApprove, err)
	}

	g.deny, err = chip.RequestLine(
		pinDenyPanic,
		gpiocdev.WithPullUp,
		gpiocdev.WithDebounce(debouncePeriod),
		gpiocdev.WithBothEdges,
		gpiocdev.WithEventHandler(g.handleDenyPanicEdge),
	)
	if err != nil {
		cleanup()
		return nil, fmt.Errorf("gpio: request deny/panic button (GPIO %d): %w", pinDenyPanic, err)
	}

	return g, nil
}

func (g *PiHardwareGate) handleApproveEdge(evt gpiocdev.LineEvent) {
	if evt.Type == gpiocdev.LineEventFallingEdge {
		g.tracker.setButtonPressed("APPROVE", true)
		pending, action := g.tracker.isPending()
		detail := "Physical button pressed (GPIO 17)"
		if !pending {
			action = "IDLE_TEST"
			detail = "Physical button pressed while idle (GPIO 17)"
		}
		g.tracker.recordEvent("APPROVE", "GPIO 17 (Pin 11)", action, detail, pending)
		select {
		case g.approveCh <- struct{}{}:
		default:
		}
		return
	}
	if evt.Type == gpiocdev.LineEventRisingEdge {
		g.tracker.setButtonPressed("APPROVE", false)
	}
}

func (g *PiHardwareGate) handleDenyPanicEdge(evt gpiocdev.LineEvent) {
	g.panicMu.Lock()
	defer g.panicMu.Unlock()

	if evt.Type == gpiocdev.LineEventFallingEdge {
		g.tracker.setButtonPressed("DENY", true)
		if g.panicTimer != nil {
			g.panicTimer.Stop()
		}
		g.panicTimer = time.AfterFunc(panicHoldDuration, func() {
			pending, action := g.tracker.isPending()
			if !pending {
				action = "IDLE_PANIC"
			}
			g.tracker.recordEvent("PANIC", "GPIO 27 (Hold 5s)", action, "Held 5s -> Panic Zeroize triggered", pending)
			select {
			case g.panicCh <- struct{}{}:
			default:
			}
			g.panicMu.Lock()
			cb := g.onPanic
			g.panicMu.Unlock()
			if cb != nil {
				cb()
			}
		})
		return
	}

	// Rising edge: button released before 5s panic threshold -> treat as Deny.
	if evt.Type == gpiocdev.LineEventRisingEdge {
		g.tracker.setButtonPressed("DENY", false)
		if g.panicTimer != nil && g.panicTimer.Stop() {
			g.panicTimer = nil
			pending, action := g.tracker.isPending()
			detail := "Physical button short press (GPIO 27)"
			if !pending {
				action = "IDLE_TEST"
				detail = "Physical button short press while idle (GPIO 27)"
			}
			g.tracker.recordEvent("DENY", "GPIO 27 (Pin 13)", action, detail, pending)
			select {
			case g.denyCh <- struct{}{}:
			default:
			}
		}
	}
}

// RequestApproval blinks the Yellow LED, pulses the Buzzer, and waits for physical confirmation.
func (g *PiHardwareGate) RequestApproval(ctx context.Context, req internal.ApprovalRequest) (internal.ApprovalDecision, error) {
	g.mu.Lock()
	defer g.mu.Unlock()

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

	// Drain stale button events (so idle button tests never auto-approve future requests).
	drainChannel(g.approveCh)
	drainChannel(g.denyCh)
	drainChannel(g.panicCh)

	g.tracker.setPendingApproval(&req, timeout)
	defer g.tracker.setPendingApproval(nil, 0)

	stopInd := make(chan struct{})
	indDone := make(chan struct{})
	go func() {
		defer close(indDone)
		ticker := time.NewTicker(250 * time.Millisecond)
		defer ticker.Stop()
		on := false
		for {
			select {
			case <-stopInd:
				_ = g.ledY.SetValue(0)
				_ = g.buzzer.SetValue(0)
				return
			case <-ticker.C:
				on = !on
				val := 0
				if on {
					val = 1
				}
				_ = g.ledY.SetValue(val)
				_ = g.buzzer.SetValue(val)
			}
		}
	}()

	stopAndWait := func() {
		close(stopInd)
		<-indDone
	}

	select {
	case <-waitCtx.Done():
		stopAndWait()
		_ = g.ledR.SetValue(1)
		g.tracker.recordEvent("TIMEOUT", "TIMER", req.Action, "Physical approval timed out", true)
		return internal.DecisionTimeout, waitCtx.Err()

	case <-g.approveCh:
		stopAndWait()
		_ = g.ledG.SetValue(0)
		time.Sleep(100 * time.Millisecond)
		_ = g.ledG.SetValue(1)
		return internal.DecisionApproved, nil

	case <-g.denyCh:
		stopAndWait()
		_ = g.ledR.SetValue(1)
		return internal.DecisionDenied, nil

	case <-g.panicCh:
		stopAndWait()
		_ = g.ledR.SetValue(1)
		_ = g.ledG.SetValue(0)
		return internal.DecisionPanic, nil
	}
}

// SetSystemState updates Green (READY) and Red (SEALED) LEDs.
func (g *PiHardwareGate) SetSystemState(state internal.EngineState) {
	g.tracker.setSystemState(state)
	if state == internal.StateReady {
		_ = g.ledG.SetValue(1)
		_ = g.ledR.SetValue(0)
		return
	}
	_ = g.ledG.SetValue(0)
	_ = g.ledR.SetValue(1)
}

// TriggerAlert flashes the Red Alert LED briefly.
func (g *PiHardwareGate) TriggerAlert() {
	g.tracker.triggerAlert(900 * time.Millisecond)
	go func() {
		for i := 0; i < 3; i++ {
			_ = g.ledR.SetValue(1)
			time.Sleep(150 * time.Millisecond)
			_ = g.ledR.SetValue(0)
			time.Sleep(150 * time.Millisecond)
		}
		if !g.tracker.Status().LEDGreen {
			_ = g.ledR.SetValue(1)
		}
	}()
}

// OnPanicZeroize registers the callback invoked when Deny/Panic is held for 5s.
func (g *PiHardwareGate) OnPanicZeroize(callback func()) {
	g.panicMu.Lock()
	defer g.panicMu.Unlock()
	g.onPanic = callback
}

// Status returns the current read-only snapshot of GPIO LEDs, Buzzer, and physical button events.
func (g *PiHardwareGate) Status() internal.HardwareStatus {
	return g.tracker.Status()
}

// Subscribe returns a channel receiving live HardwareStatus updates on every button/LED change.
func (g *PiHardwareGate) Subscribe() (<-chan internal.HardwareStatus, func()) {
	return g.tracker.Subscribe()
}

// Close releases all GPIO lines and closes the chip.
func (g *PiHardwareGate) Close() error {
	g.closeOnce.Do(func() {
		g.panicMu.Lock()
		if g.panicTimer != nil {
			g.panicTimer.Stop()
			g.panicTimer = nil
		}
		g.panicMu.Unlock()

		g.tracker.Close()

		for _, l := range []*gpiocdev.Line{g.approve, g.deny, g.ledY, g.ledG, g.ledR, g.buzzer} {
			if l != nil {
				_ = l.Close()
			}
		}
		if g.chip != nil {
			_ = g.chip.Close()
		}
	})
	return nil
}

func drainChannel(ch chan struct{}) {
	for {
		select {
		case <-ch:
		default:
			return
		}
	}
}
