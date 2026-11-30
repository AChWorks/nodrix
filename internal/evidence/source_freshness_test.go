package evidence

import (
	"testing"
	"time"
)

func TestSourceFreshnessCausalBounds(t *testing.T) {
	ns := func(v int64) *int64 { return &v }
	for _, tc := range []struct {
		name          string
		now           int64
		clockOK       bool
		before, after *int64
		want, reason  string
		lower, upper  *int64
	}{
		{"recent inclusive", 100, true, ns(90), ns(95), "recent", "source_age_upper_bound_within_policy", ns(5), ns(10)},
		{"delayed receipt", 100, true, ns(10), ns(99), "unknown", "source_age_bounds_straddle_policy", ns(1), ns(90)},
		{"old receipt", 100, true, ns(20), ns(89), "stale", "source_age_lower_bound_exceeds_policy", ns(11), ns(80)},
		{"legacy recent receipt", 100, true, nil, ns(99), "unknown", "source_start_anchor_unverified", ns(1), nil},
		{"legacy old receipt", 100, true, nil, ns(89), "stale", "source_age_lower_bound_exceeds_policy", ns(11), nil},
		{"lower boundary", 100, true, ns(89), ns(90), "unknown", "source_age_bounds_straddle_policy", ns(10), ns(11)},
		{"missing receipt", 100, true, ns(99), nil, "unknown", "source_receipt_clock_unverified", nil, nil},
		{"future receipt", 100, true, ns(99), ns(101), "unknown", "source_clock_bounds_inconsistent", nil, nil},
		{"reversed bounds", 100, true, ns(99), ns(95), "unknown", "source_clock_bounds_inconsistent", nil, nil},
		{"negative start", 100, true, ns(-1), ns(95), "unknown", "source_clock_bounds_inconsistent", nil, nil},
		{"negative receipt", 100, true, nil, ns(-1), "unknown", "source_clock_bounds_inconsistent", nil, nil},
		{"clock unavailable", 100, false, ns(90), ns(95), "unknown", "controller_elapsed_clock_unavailable", nil, nil},
		{"zero is real", 0, true, ns(0), ns(0), "recent", "source_age_upper_bound_within_policy", ns(0), ns(0)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, err := AssessSourceFreshness(tc.now, tc.clockOK, tc.before, tc.after, 10*time.Nanosecond)
			check := func(got *time.Duration, want *int64) bool {
				return got == nil && want == nil || got != nil && want != nil && int64(*got) == *want
			}
			if err != nil || out.State != tc.want || out.Reason != tc.reason || !check(out.LowerAge, tc.lower) || !check(out.UpperAge, tc.upper) {
				t.Fatalf("freshness: %+v %v", out, err)
			}
		})
	}
	if _, err := AssessSourceFreshness(1, true, nil, nil, 0); err == nil {
		t.Fatal("missing age policy")
	}
}
