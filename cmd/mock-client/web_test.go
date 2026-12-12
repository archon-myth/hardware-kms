package main

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"hardware-kms/internal"
	"hardware-kms/internal/api"
	"hardware-kms/internal/crypto"
	"hardware-kms/internal/gpio"
)

func TestWebUIHardwareMonitorProxyAndSSE(t *testing.T) {
	pr, pw := io.Pipe()
	defer pw.Close()

	eng := crypto.NewEngine(nil)
	gate := gpio.NewMockHardwareGate(pr, io.Discard)
	gate.SetInteractive(true)
	defer gate.Close()

	kmsAPI := api.NewServer(eng, gate, nil)
	kmsTS := httptest.NewServer(kmsAPI.Handler())
	defer func() {
		kmsAPI.Close()
		kmsTS.Close()
	}()

	webTS := httptest.NewServer(newWebHandler(kmsTS.Client(), kmsTS.URL))
	defer webTS.Close()

	// 1. Web UI HTML page serves the Live Hardware Monitor.
	htmlResp, err := http.Get(webTS.URL + "/")
	if err != nil {
		t.Fatalf("GET /: %v", err)
	}
	htmlBody, _ := io.ReadAll(htmlResp.Body)
	htmlResp.Body.Close()
	if htmlResp.StatusCode != http.StatusOK || !strings.Contains(string(htmlBody), "/api/hardware/stream") {
		t.Fatalf("expected web.html with /api/hardware/stream, got status %d", htmlResp.StatusCode)
	}

	// 2. Proxied SSE stream receives real-time external button presses.
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, webTS.URL+"/api/hardware/stream", nil)
	sseResp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET /api/hardware/stream: %v", err)
	}
	defer sseResp.Body.Close()

	if ct := sseResp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/event-stream") {
		t.Fatalf("expected text/event-stream, got %q", ct)
	}

	reader := bufio.NewReader(sseResp.Body)
	readFrame := func() internal.HardwareStatus {
		t.Helper()
		for {
			line, err := reader.ReadString('\n')
			if err != nil {
				t.Fatalf("read proxied SSE line: %v", err)
			}
			if strings.HasPrefix(line, "data: ") {
				var st internal.HardwareStatus
				if err := json.Unmarshal([]byte(strings.TrimPrefix(line, "data: ")), &st); err != nil {
					t.Fatalf("unmarshal proxied SSE payload: %v", err)
				}
				return st
			}
		}
	}

	// Initial frame.
	_ = readFrame()

	// Press external Deny button while idle and verify proxied SSE delivers it live.
	_, _ = io.WriteString(pw, "d\n")
	for {
		st := readFrame()
		if st.LastEvent != nil && st.LastEvent.Button == "DENY" && st.LastEvent.Action == "IDLE_TEST" && st.DenyCount == 1 {
			break
		}
	}
}
