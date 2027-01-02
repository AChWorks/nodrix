package controller

import "testing"

func TestOverviewDeliveryCategory(t *testing.T) {
	for _, tc := range []struct {
		name, signal, check, want string
		attempts                  []string
	}{
		{"no check", "unmeasured", "", "unknown", nil},
		{"no reply", "unconfirmed", "delivery_no_reply", "unknown", nil},
		{"stale", "stale", "delivery_stale", "stale", []string{"response_observed"}},
		{"latest failure", "issue", "delivery_issue", "failed", nil},
		{"mixed current failure", "mixed", "delivery_issue", "failed", nil},
		{"mixed current stale", "mixed", "delivery_stale", "stale", nil},
		{"mixed unconfirmed", "mixed", "delivery_no_reply", "unknown", nil},
		{"current response", "observed", "delivery_reply", "healthy", []string{"response_observed"}},
		{"unconfirmed earlier", "observed", "delivery_reply", "unknown", []string{"response_unconfirmed", "response_observed"}},
		{"recovery", "observed", "delivery_reply", "degraded", []string{"response_issue_observed", "response_observed"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tile := OverviewConnectionTile{State: "running", Delivery: tc.signal, Samples: []DeliverySamples{{Check: ConnectionCheck{State: tc.check}, Outcomes: tc.attempts}}}
			if got := tile.DeliveryCategory(); got != tc.want {
				t.Errorf("category=%s, want %s", got, tc.want)
			}
		})
	}
}
