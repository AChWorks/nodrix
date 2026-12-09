package engine

import (
	"encoding/json"
	"io"
	"math"
	"os"
	"syscall"
	"time"
)

// A native persisted port-usage snapshot, not packet content, a fresh
// bandwidth measurement, a management receipt or a promise of monotonic
// counters. Backhaul writes it in place; concurrent/invalid snapshots
// are unqualified without changing native lifecycle.
type BackhaulUsageReading struct {
	State      string     `json:"state"`
	Reason     string     `json:"reason,omitempty"`
	UpdatedAt  *time.Time `json:"updated_at,omitempty"`
	TotalBytes *uint64    `json:"total_bytes,omitempty"`
	PortCount  *int       `json:"port_count,omitempty"`
}

func readBackhaulUsage(path string, uid, gid uint32) BackhaulUsageReading {
	out := BackhaulUsageReading{State: "unknown", Reason: "usage_file_unavailable"}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return out
	}
	defer f.Close()
	before, err := f.Stat()
	if err != nil {
		return out
	}
	if checkNativeMutableStat(before, uid, &gid) != nil {
		out.Reason = "usage_file_identity_unverified"
		return out
	}
	// Stream the provider's bounded-by-port-space records instead of
	// retaining raw file contents or copying them into telemetry.
	dec := json.NewDecoder(f)
	token, err := dec.Token()
	if err != nil || token != json.Delim('[') {
		out.Reason = "usage_snapshot_unqualified"
		return out
	}
	ports := map[uint16]struct{}{}
	var total uint64
	for dec.More() {
		var entry struct {
			Port  *uint16
			Usage *uint64
		}
		if err := dec.Decode(&entry); err != nil || entry.Port == nil || *entry.Port == 0 || entry.Usage == nil {
			out.Reason = "usage_snapshot_unqualified"
			return out
		}
		if _, dup := ports[*entry.Port]; dup || math.MaxUint64-total < *entry.Usage {
			out.Reason = "usage_snapshot_unqualified"
			return out
		}
		ports[*entry.Port] = struct{}{}
		total += *entry.Usage
	}
	token, err = dec.Token()
	if err != nil || token != json.Delim(']') {
		out.Reason = "usage_snapshot_unqualified"
		return out
	}
	if _, err = dec.Token(); err != io.EOF {
		out.Reason = "usage_snapshot_unqualified"
		return out
	}
	after, err := f.Stat()
	if err != nil || !os.SameFile(before, after) || before.Size() != after.Size() || !before.ModTime().Equal(after.ModTime()) || checkNativeMutableStat(after, uid, &gid) != nil {
		out.Reason = "usage_snapshot_changed_during_read"
		return out
	}
	updated, count := after.ModTime().UTC(), len(ports)
	return BackhaulUsageReading{State: "observed", UpdatedAt: &updated, TotalBytes: &total, PortCount: &count}
}
