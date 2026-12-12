package gpio

import (
	"sync"
	"time"

	"hardware-kms/internal"
)

const maxHardwareEvents = 25

// hardwareTracker maintains a thread-safe real-time snapshot of GPIO LEDs, Buzzer,
// external button states, and recent button events, with non-blocking SSE fan-out.
type hardwareTracker struct {
	mu                sync.Mutex
	status            internal.HardwareStatus
	nextSeq           uint64
	subs              map[chan internal.HardwareStatus]struct{}
	closed            bool
	approvePulseTimer *time.Timer
	denyPulseTimer    *time.Timer
	alertTimer        *time.Timer
}

func newHardwareTracker(mode string) *hardwareTracker {
	return &hardwareTracker{
		status: internal.HardwareStatus{
			Mode:   mode,
			LEDRed: true, // Starts SEALED -> Red LED ON
			Events: []internal.HardwareEvent{},
		},
		subs: make(map[chan internal.HardwareStatus]struct{}),
	}
}

func (t *hardwareTracker) Status() internal.HardwareStatus {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.snapshotLocked()
}

func (t *hardwareTracker) Subscribe() (<-chan internal.HardwareStatus, func()) {
	t.mu.Lock()
	defer t.mu.Unlock()

	ch := make(chan internal.HardwareStatus, 8)
	if t.closed {
		close(ch)
		return ch, func() {}
	}

	t.subs[ch] = struct{}{}
	ch <- t.snapshotLocked()

	unsub := func() {
		t.mu.Lock()
		defer t.mu.Unlock()
		if _, ok := t.subs[ch]; ok {
			delete(t.subs, ch)
			close(ch)
		}
	}
	return ch, unsub
}

func (t *hardwareTracker) Close() {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return
	}
	t.closed = true
	if t.approvePulseTimer != nil {
		t.approvePulseTimer.Stop()
		t.approvePulseTimer = nil
	}
	if t.denyPulseTimer != nil {
		t.denyPulseTimer.Stop()
		t.denyPulseTimer = nil
	}
	if t.alertTimer != nil {
		t.alertTimer.Stop()
		t.alertTimer = nil
	}
	for ch := range t.subs {
		delete(t.subs, ch)
		close(ch)
	}
}

func (t *hardwareTracker) setSystemState(state internal.EngineState) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if state == internal.StateReady {
		t.status.LEDGreen = true
		t.status.LEDRed = t.status.AlertActive
	} else {
		t.status.LEDGreen = false
		t.status.LEDRed = true
	}
	t.broadcastLocked()
}

func (t *hardwareTracker) setPendingApproval(req *internal.ApprovalRequest, timeout time.Duration) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if req == nil {
		t.status.LEDYellow = false
		t.status.Buzzer = false
		t.status.PendingApproval = nil
	} else {
		now := time.Now().UTC()
		t.status.LEDYellow = true
		t.status.Buzzer = true
		t.status.PendingApproval = &internal.PendingApprovalInfo{
			ClientID:  req.ClientID,
			Action:    req.Action,
			Context:   req.Context,
			StartedAt: now.Format(time.RFC3339Nano),
			ExpiresAt: now.Add(timeout).Format(time.RFC3339Nano),
		}
	}
	t.broadcastLocked()
}

func (t *hardwareTracker) isPending() (bool, string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.status.PendingApproval == nil {
		return false, ""
	}
	return true, t.status.PendingApproval.Action
}

func (t *hardwareTracker) setButtonPressed(button string, pressed bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	switch button {
	case "APPROVE":
		t.status.ApprovePressed = pressed
	case "DENY":
		t.status.DenyPressed = pressed
	}
	t.broadcastLocked()
}

func (t *hardwareTracker) pulseButton(button string, dur time.Duration) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return
	}
	switch button {
	case "APPROVE":
		t.status.ApprovePressed = true
		if t.approvePulseTimer != nil {
			t.approvePulseTimer.Stop()
		}
		t.approvePulseTimer = time.AfterFunc(dur, func() {
			t.mu.Lock()
			defer t.mu.Unlock()
			if t.closed {
				return
			}
			t.status.ApprovePressed = false
			t.broadcastLocked()
		})
	case "DENY":
		t.status.DenyPressed = true
		if t.denyPulseTimer != nil {
			t.denyPulseTimer.Stop()
		}
		t.denyPulseTimer = time.AfterFunc(dur, func() {
			t.mu.Lock()
			defer t.mu.Unlock()
			if t.closed {
				return
			}
			t.status.DenyPressed = false
			t.broadcastLocked()
		})
	}
	t.broadcastLocked()
}

func (t *hardwareTracker) triggerAlert(dur time.Duration) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return
	}
	t.status.AlertActive = true
	t.status.LEDRed = true
	if t.alertTimer != nil {
		t.alertTimer.Stop()
	}
	t.alertTimer = time.AfterFunc(dur, func() {
		t.mu.Lock()
		defer t.mu.Unlock()
		if t.closed {
			return
		}
		t.status.AlertActive = false
		t.status.LEDRed = !t.status.LEDGreen
		t.broadcastLocked()
	})
	t.broadcastLocked()
}

func (t *hardwareTracker) recordEvent(button, pin, action, detail string, duringRequest bool) {
	t.mu.Lock()
	defer t.mu.Unlock()

	if action == "" {
		if duringRequest {
			action = "CRITICAL"
		} else {
			action = "IDLE_TEST"
		}
	}

	t.nextSeq++
	ev := internal.HardwareEvent{
		Seq:           t.nextSeq,
		Timestamp:     time.Now().UTC().Format(time.RFC3339Nano),
		Button:        button,
		Pin:           pin,
		Source:        t.status.Mode,
		DuringRequest: duringRequest,
		Action:        action,
		Detail:        detail,
	}

	switch button {
	case "APPROVE":
		t.status.ApproveCount++
	case "DENY":
		t.status.DenyCount++
	case "PANIC":
		t.status.PanicCount++
	}

	t.status.Events = append(t.status.Events, ev)
	if len(t.status.Events) > maxHardwareEvents {
		t.status.Events = t.status.Events[len(t.status.Events)-maxHardwareEvents:]
	}
	evCopy := ev
	t.status.LastEvent = &evCopy
	t.broadcastLocked()
}

func (t *hardwareTracker) snapshotLocked() internal.HardwareStatus {
	snap := t.status
	if len(t.status.Events) > 0 {
		snap.Events = make([]internal.HardwareEvent, len(t.status.Events))
		copy(snap.Events, t.status.Events)
	} else {
		snap.Events = []internal.HardwareEvent{}
	}
	if t.status.LastEvent != nil {
		ev := *t.status.LastEvent
		snap.LastEvent = &ev
	}
	if t.status.PendingApproval != nil {
		p := *t.status.PendingApproval
		snap.PendingApproval = &p
	}
	return snap
}

func (t *hardwareTracker) broadcastLocked() {
	if t.closed || len(t.subs) == 0 {
		return
	}
	snap := t.snapshotLocked()
	for ch := range t.subs {
		select {
		case ch <- snap:
		default:
			select {
			case <-ch:
			default:
			}
			select {
			case ch <- snap:
			default:
			}
		}
	}
}
