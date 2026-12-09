package gpio

import (
	"bytes"
	"context"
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
