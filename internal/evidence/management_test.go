package evidence

import (
	"math"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/protocol"
)

func TestManagementContactHealth(t *testing.T) {
	now := time.Date(2026, 11, 30, 0, 0, 0, 0, time.UTC)
	window := time.Minute
	ptr := func(t time.Time) *time.Time { return &t }
	cases := []struct {
		name              string
		enrolled, revoked bool
		seen              *time.Time
		state, reason     string
		age               *time.Duration
	}{
		{"unregistered", false, false, nil, "not_enrolled", "node_not_enrolled", nil},
		{"revoked", true, true, ptr(now), "revoked", "node_revoked", nil},
		{"never_seen", true, false, nil, "unknown", "no_contact_evidence", nil},
		{"zero_timestamp", true, false, ptr(time.Time{}), "unknown", "no_contact_evidence", nil},
		{"future", true, false, ptr(now.Add(time.Nanosecond)), "unknown", "controller_clock_regressed_or_inconsistent", nil},
		{"recent", true, false, ptr(now), "recent", "authenticated_contact_within_freshness_policy", new(time.Duration)},
		{"boundary", true, false, ptr(now.Add(-window)), "recent", "authenticated_contact_within_freshness_policy", &window},
		{"expired", true, false, ptr(now.Add(-window - time.Nanosecond)), "stale", "last_contact_exceeds_freshness_policy", nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			inv := protocol.NodeInventory{Node: "node-a", Enrolled: tc.enrolled, Revoked: tc.revoked, LastSeen: tc.seen}
			got, err := AssessManagementContact(inv, "epoch-a", now, window)
			if err != nil || got.Node != inv.Node || got.Epoch != "epoch-a" || got.State != tc.state || got.Reason != tc.reason || !got.EvaluatedAt.Equal(now) || got.MaxAge != window {
				t.Fatal(got, err)
			}
			if tc.seen == nil {
				if got.LastContact != nil {
					t.Fatal("invented contact")
				}
			} else if got.LastContact == nil || !got.LastContact.Equal(*tc.seen) || got.LastContact == tc.seen {
				t.Fatal("lost snapshot contact")
			}
			if tc.age != nil {
				if got.Age == nil || *got.Age != *tc.age {
					t.Fatal("incorrect age", got)
				}
			} else if tc.state == "stale" {
				if got.Age == nil || *got.Age != window+time.Nanosecond {
					t.Fatal("incorrect stale age")
				}
			} else if got.Age != nil {
				t.Fatal("invented age", got)
			}
		})
	}
	// Avoid falsely fresh contact if time.Sub saturates at the maximum
	// representable time.Duration. Keep the original timestamp.
	inv := protocol.NodeInventory{Node: "node-a", Enrolled: true, LastSeen: ptr(time.Date(1700, 1, 1, 0, 0, 0, 0, time.UTC))}
	got, err := AssessManagementContact(inv, "epoch-a", now, time.Duration(math.MaxInt64))
	if err != nil || got.State != "stale" || got.Age != nil {
		t.Fatal("saturated age invented freshness", got, err)
	}
	if _, err := AssessManagementContact(inv, "epoch-a", now, 0); err == nil {
		t.Fatal("missing freshness policy accepted")
	}
	inv.Node = ""
	if _, err := AssessManagementContact(inv, "epoch-a", now, window); err == nil {
		t.Fatal("missing node accepted")
	}
}
