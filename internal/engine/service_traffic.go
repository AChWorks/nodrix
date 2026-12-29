package engine

import (
	"encoding/hex"
	"encoding/json"
	"math"
	"strconv"

	"golang.org/x/sys/unix"
)

// ServiceTraffic is cumulative IP traffic for one systemd service cgroup.
// It includes both sides of forwarding, control traffic and IP overhead.
// It must never be equated to payload bytes or summed across endpoints.
type ServiceTraffic struct {
	InvocationID string `json:"invocation_id"`
	IngressBytes uint64 `json:"ingress_bytes"`
	EgressBytes  uint64 `json:"egress_bytes"`
	MonotonicNS  int64  `json:"monotonic_ns"`
}

func (v ServiceTraffic) Valid() bool {
	if len(v.InvocationID) != 32 || v.InvocationID == "00000000000000000000000000000000" ||
		v.MonotonicNS <= 0 || v.IngressBytes == math.MaxUint64 || v.EgressBytes == math.MaxUint64 {
		return false
	}
	var id [16]byte
	_, err := hex.Decode(id[:], []byte(v.InvocationID))
	return err == nil
}

// Do not re-emit an unusable optional reading as a pair of zeroes.
func (v ServiceTraffic) MarshalJSON() ([]byte, error) {
	if !v.Valid() {
		return []byte("null"), nil
	}
	type reading ServiceTraffic
	return json.Marshal(reading(v))
}

// Missing direction values are not observed zeroes. Unusable optional
// evidence does not invalidate an otherwise valid runtime observation.
func (v *ServiceTraffic) UnmarshalJSON(raw []byte) error {
	var w struct {
		InvocationID string  `json:"invocation_id"`
		IngressBytes *uint64 `json:"ingress_bytes"`
		EgressBytes  *uint64 `json:"egress_bytes"`
		MonotonicNS  int64   `json:"monotonic_ns"`
	}
	*v = ServiceTraffic{}
	if json.Unmarshal(raw, &w) == nil && w.IngressBytes != nil && w.EgressBytes != nil {
		candidate := ServiceTraffic{w.InvocationID, *w.IngressBytes, *w.EgressBytes, w.MonotonicNS}
		if candidate.Valid() {
			*v = candidate
		}
	}
	return nil
}

func serviceCounter(s string) (uint64, bool) {
	n, err := strconv.ParseUint(s, 10, 64)
	return n, err == nil && n != math.MaxUint64
}

func counterRegressed(first, last string) bool {
	a, ok1 := serviceCounter(first)
	b, ok2 := serviceCounter(last)
	return !ok1 || !ok2 || b < a
}

// Properties come from the bracketed unit identity read. Disabled,
// unsupported, transitioning and manager "not available" values are gaps.
func readServiceTraffic(props map[string]string) *ServiceTraffic {
	if props["IPAccounting"] != "yes" || props["ActiveState"] != "active" {
		return nil
	}
	in, ok := serviceCounter(props["IPIngressBytes"])
	if !ok {
		return nil
	}
	out, ok := serviceCounter(props["IPEgressBytes"])
	if !ok {
		return nil
	}
	var now unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_BOOTTIME, &now); err != nil {
		return nil
	}
	sample := ServiceTraffic{props["InvocationID"], in, out, now.Nano()}
	if !sample.Valid() {
		return nil
	}
	return &sample
}
