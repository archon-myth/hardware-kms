package gpio

import (
	"bytes"
	"context"
	"io"
	"sync/atomic"
	"testing"
	"time"

	"hardware-kms/internal"
)

func TestMockHardwareGateDecisions(t *testing.T) {
	var out bytes.Buffer
	in := bytes.NewBufferString("a\nd\np\n")
	gate := NewMockHardwareGate(in, &out)
	defer gate.Close()

	gate.SetSystemState(internal.StateReady)
	gate.TriggerAlert()

	ctx := context.Background()
	req := internal.ApprovalRequest{
		ClientID: "app-server-01",
		Action:   "DECRYPT",
		Context:  "tx_id=1",
		Timeout:  2 * time.Second,
	}

	dec, err := gate.RequestApproval(ctx, req)
	if err != nil || dec != internal.DecisionApproved {
		t.Fatalf("expected APPROVED, got %v (err=%v)", dec, err)
	}

	dec, err = gate.RequestApproval(ctx, req)
	if err != nil || dec != internal.DecisionDenied {
		t.Fatalf("expected DENIED, got %v (err=%v)", dec, err)
	}

	dec, err = gate.RequestApproval(ctx, req)
	if err != nil || dec != internal.DecisionPanic {
		t.Fatalf("expected PANIC, got %v (err=%v)", dec, err)
	}
}

func TestMockHardwareGateTimeout(t *testing.T) {
	var out bytes.Buffer
	gate := NewMockHardwareGate(bytes.NewBuffer(nil), &out)
	defer gate.Close()

	req := internal.ApprovalRequest{
		ClientID: "app-server-01",
		Action:   "SIGN",
		Timeout:  50 * time.Millisecond,
	}

	dec, err := gate.RequestApproval(context.Background(), req)
	if err == nil || dec != internal.DecisionTimeout {
		t.Fatalf("expected TIMEOUT with error, got %v (err=%v)", dec, err)
	}
}

func TestMockHardwareGateIdleButtonTelemetryAndStream(t *testing.T) {
	pr, pw := io.Pipe()
	defer pw.Close()

	var out bytes.Buffer
	gate := NewMockHardwareGate(pr, &out)
	gate.SetInteractive(true)
	defer gate.Close()

	var panicCalled atomic.Int32
	gate.OnPanicZeroize(func() {
		panicCalled.Add(1)
	})

	ch, unsub := gate.Subscribe()
	defer unsub()

	// Drain initial snapshot.
	select {
	case initSnap := <-ch:
		if initSnap.Mode != "mock-terminal" || !initSnap.LEDRed {
			t.Fatalf("unexpected initial snapshot: %+v", initSnap)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for initial snapshot")
	}

	waitForEvent := func(wantButton, wantAction string) {
		t.Helper()
		deadline := time.After(2 * time.Second)
		for {
			select {
			case snap := <-ch:
				if snap.LastEvent != nil && snap.LastEvent.Button == wantButton && snap.LastEvent.Action == wantAction {
					return
				}
			case <-deadline:
				t.Fatalf("timed out waiting for %s (%s) event; current=%+v", wantButton, wantAction, gate.Status())
			}
		}
	}

	// Press Approve & Deny while IDLE -> must show up in telemetry, NOT queue into RequestApproval.
	_, _ = io.WriteString(pw, "a\n")
	waitForEvent("APPROVE", "IDLE_TEST")

	_, _ = io.WriteString(pw, "d\n")
	waitForEvent("DENY", "IDLE_TEST")

	// Subsequent RequestApproval with no fresh input must still time out (idle presses are not stale approvals).
	dec, err := gate.RequestApproval(context.Background(), internal.ApprovalRequest{
		ClientID: "app-server-01",
		Action:   "DECRYPT",
		Timeout:  80 * time.Millisecond,
	})
	if err == nil || dec != internal.DecisionTimeout {
		t.Fatalf("expected TIMEOUT after idle button tests, got %v (err=%v)", dec, err)
	}

	// Press Panic while IDLE -> must trigger OnPanicZeroize callback immediately.
	_, _ = io.WriteString(pw, "p\n")
	waitForEvent("PANIC", "IDLE_PANIC")
	if panicCalled.Load() != 1 {
		t.Fatalf("expected OnPanicZeroize to be called once, got %d", panicCalled.Load())
	}

	st := gate.Status()
	if st.ApproveCount != 1 || st.DenyCount != 1 || st.PanicCount != 1 {
		t.Fatalf("unexpected button counts: approve=%d deny=%d panic=%d", st.ApproveCount, st.DenyCount, st.PanicCount)
	}
}
