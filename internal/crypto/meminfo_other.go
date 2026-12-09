//go:build !linux

package crypto

// MemTelemetry holds process memory-lock and OS swap metrics.
type MemTelemetry struct {
	VmLckKB     int64 `json:"vm_lck_kb"`
	VmRSSKB     int64 `json:"vm_rss_kb"`
	SwapTotalKB int64 `json:"swap_total_kb"`
	SwapUsedKB  int64 `json:"swap_used_kb"`
}

// ReadMemTelemetry returns zeroed metrics on non-Linux development hosts.
func ReadMemTelemetry() MemTelemetry {
	return MemTelemetry{}
}
