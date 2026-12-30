package checkhost

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"net/netip"
	"time"
)

func decode(method string, address netip.Addr, raw jsontext.Value, timeout time.Duration) (string, string, *float64) {
	var rows []jsontext.Value
	if json.Unmarshal(raw, &rows) != nil || len(rows) != 1 {
		return "unknown", "invalid_result", nil
	}
	if method == "tcp" {
		return tcp(address, rows[0], timeout)
	}
	return ping(address, rows[0], timeout)
}

func tcp(address netip.Addr, raw jsontext.Value, timeout time.Duration) (string, string, *float64) {
	var reply struct {
		Error   *string    `json:"error"`
		Address netip.Addr `json:"address"`
		Time    *float64   `json:"time"`
	}
	if json.Unmarshal(raw, &reply) != nil || (reply.Address.IsValid() && reply.Address != address) {
		return "unknown", "invalid_result", nil
	}
	if reply.Error != nil {
		if reply.Time != nil {
			return "unknown", "invalid_result", nil
		}
		switch *reply.Error {
		case "Connection refused":
			return "issue", "tcp_refused", nil
		case "Connection timed out":
			return "unconfirmed", "tcp_timeout", nil
		default:
			return "unknown", "observer_error", nil
		}
	}
	if reply.Address != address || reply.Time == nil || *reply.Time < 0 || *reply.Time > timeout.Seconds() {
		return "unknown", "invalid_result", nil
	}
	ms := *reply.Time * 1000
	return "observed", "tcp_connected", &ms
}

// Check-Host reports [status, seconds, optional IP] per attempt. Latency
// is the mean of successful replies only. Missing replies alone cannot
// distinguish ICMP policy from an unreachable endpoint or path.
func ping(address netip.Addr, raw jsontext.Value, timeout time.Duration) (string, string, *float64) {
	var attempts [][]jsontext.Value
	if json.Unmarshal(raw, &attempts) != nil || len(attempts) == 0 {
		return "unknown", "invalid_result", nil
	}
	if len(attempts) == 1 && attempts[0] == nil {
		return "unknown", "observer_error", nil
	}
	replies, timeouts := 0, 0
	var total float64
	for _, attempt := range attempts {
		var status string
		var elapsed float64
		if len(attempt) < 2 || len(attempt) > 3 || json.Unmarshal(attempt[0], &status) != nil ||
			attempt[1].Kind() != '0' || json.Unmarshal(attempt[1], &elapsed) != nil ||
			elapsed < 0 || elapsed > timeout.Seconds() {
			return "unknown", "invalid_result", nil
		}
		if len(attempt) == 3 {
			var ip netip.Addr
			if json.Unmarshal(attempt[2], &ip) != nil || ip != address {
				return "unknown", "invalid_result", nil
			}
		}
		switch status {
		case "OK":
			replies++
			total += elapsed
		case "TIMEOUT":
			timeouts++
		case "MALFORMED":
			// Counted in attempts only.
		default:
			return "unknown", "invalid_result", nil
		}
	}
	if replies > 0 {
		mean := 1000 * total / float64(replies)
		if replies < len(attempts) {
			return "mixed", "ping_partial", &mean
		}
		return "observed", "ping_reply", &mean
	}
	if timeouts == len(attempts) {
		return "unconfirmed", "ping_timeout", nil
	}
	return "unknown", "observer_error", nil
}
