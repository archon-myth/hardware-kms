//go:build linux

package crypto

import (
	"bufio"
	"os"
	"strconv"
	"strings"
)

// MemTelemetry holds live Linux process memory-lock and OS swap metrics.
type MemTelemetry struct {
	VmLckKB     int64 `json:"vm_lck_kb"`
	VmRSSKB     int64 `json:"vm_rss_kb"`
	SwapTotalKB int64 `json:"swap_total_kb"`
	SwapUsedKB  int64 `json:"swap_used_kb"`
}

// ReadMemTelemetry reads /proc/self/status (VmLck, VmRSS) and /proc/meminfo (Swap).
func ReadMemTelemetry() MemTelemetry {
	var t MemTelemetry

	if f, err := os.Open("/proc/self/status"); err == nil {
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			line := sc.Text()
			if strings.HasPrefix(line, "VmLck:") {
				t.VmLckKB = parseKBField(line)
			} else if strings.HasPrefix(line, "VmRSS:") {
				t.VmRSSKB = parseKBField(line)
			}
		}
		_ = f.Close()
	}

	var swapTotal, swapFree int64
	if f, err := os.Open("/proc/meminfo"); err == nil {
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			line := sc.Text()
			if strings.HasPrefix(line, "SwapTotal:") {
				swapTotal = parseKBField(line)
			} else if strings.HasPrefix(line, "SwapFree:") {
				swapFree = parseKBField(line)
			}
		}
		_ = f.Close()
	}
	t.SwapTotalKB = swapTotal
	if swapTotal >= swapFree {
		t.SwapUsedKB = swapTotal - swapFree
	}
	return t
}

func parseKBField(line string) int64 {
	fields := strings.Fields(line)
	if len(fields) < 2 {
		return 0
	}
	v, err := strconv.ParseInt(fields[1], 10, 64)
	if err != nil {
		return 0
	}
	return v
}
