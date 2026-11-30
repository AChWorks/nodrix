package evidence

import (
	"context"
	"errors"
	"math"
	"math/big"
	"testing"
	"time"
)

func highPolicy(trigger, recover float64) ThresholdPolicy {
	return ThresholdPolicy{Direction: "high", Trigger: trigger, Recover: recover, Severity: "warning"}
}
func TestThresholdExactBounds(t *testing.T) {
	p := highPolicy(.8, .7)
	for _, tc := range []struct {
		n, d  int64
		state string
	}{{8, 10, "breach"}, {7, 10, "hold"}, {69, 100, "clear"}} {
		v := assessBand(p, scalarBand(big.NewInt(tc.n), big.NewInt(tc.d), "fraction"), "fraction", "")
		if v.State != tc.state {
			t.Fatal(tc, v)
		}
	}
	p.Direction, p.Trigger, p.Recover = "low", .2, .3
	for _, tc := range []struct {
		n, d  int64
		state string
	}{{2, 10, "breach"}, {3, 10, "hold"}, {31, 100, "clear"}} {
		v := assessBand(p, scalarBand(big.NewInt(tc.n), big.NewInt(tc.d), "fraction"), "fraction", "")
		if v.State != tc.state {
			t.Fatal(tc, v)
		}
	}
	// Both possible rate bounds must prove the same condition. The
	// midpoint alone cannot authorize opening or recovery.
	delta := uint64(100)
	band := rateBand(CounterRate{State: "estimated", Delta: &delta}, &ElapsedBounds{MinNS: second, EstimateNS: 2 * second, MaxNS: 4 * second}, "bytes/s")
	for _, tc := range []struct {
		trigger, recover float64
		state            string
	}{{25, 20, "breach"}, {50, 20, "unknown"}, {110, 101, "clear"}, {110, 25, "hold"}, {110, 50, "unknown"}} {
		v := assessBand(highPolicy(tc.trigger, tc.recover), band, "bytes/s", "")
		if v.State != tc.state || *v.Min != 25 || *v.Max != 100 || *v.Estimate != 50 {
			t.Fatal(tc, v)
		}
	}
	// Wide exact delta lies one integer below the threshold even
	// though the displayed float rounds to the threshold.
	delta = 1 << 53
	band = rateBand(CounterRate{State: "estimated", Delta: &delta}, &ElapsedBounds{second, second, second}, "bytes/s")
	if v := assessBand(highPolicy(float64(1<<53)+2, float64(1<<53)+2), band, "bytes/s", ""); v.State != "clear" {
		t.Fatal(v)
	}
	delta = 1<<53 + 3
	band = rateBand(CounterRate{State: "estimated", Delta: &delta}, &ElapsedBounds{second, second, second}, "bytes/s")
	if v := assessBand(highPolicy(float64(1<<53)+4, float64(1<<53)+4), band, "bytes/s", ""); v.State != "clear" || *v.Estimate != float64(1<<53)+4 {
		t.Fatal(v)
	}
	delta = 0
	band = rateBand(CounterRate{State: "estimated", Delta: &delta}, &ElapsedBounds{second, second, second}, "bytes/s")
	if v := assessBand(highPolicy(0, 0), band, "bytes/s", ""); v.State != "breach" || *v.Estimate != 0 {
		t.Fatal(v)
	}
	if v := assessBand(highPolicy(0, 0), nil, "bytes/s", "missing"); v.State != "unknown" || v.Estimate != nil {
		t.Fatal(v)
	}
	for _, bad := range []ThresholdPolicy{highPolicy(math.NaN(), 0), highPolicy(1, 2), {Direction: "low", Trigger: 1, Recover: 0, Severity: "warn"}, {Direction: "high", Trigger: 1, Recover: 1, OpenFor: -1, Severity: "warn"}} {
		if bad.Validate() == nil {
			t.Fatal("invalid policy accepted", bad)
		}
	}
	// Large and small finite policy values remain valid decimal input.
	for _, v := range []float64{math.MaxFloat64, math.SmallestNonzeroFloat64, -math.MaxFloat64} {
		if decimalThreshold(v) == nil {
			t.Fatal(v)
		}
	}
}

func TestNodeGaugeThresholds(t *testing.T) {
	a, b := testNodeSample(1, 0), testNodeSample(2, 5*second)
	b.Memory.Value.Available = nil
	b.Filesystems = append(b.Filesystems, b.Filesystems[0])
	samples := []NodeResourceEvidence{b, a}
	h, err := AnalyzeNodeResourceHistory(context.Background(), samples, nil)
	if err != nil {
		t.Fatal(err)
	}
	p := highPolicy(.3, .3)
	gauge := func(kind, path string) []ThresholdAssessment {
		t.Helper()
		v, err := EvaluateNodeGaugeThresholds(context.Background(), samples, h, GaugeMetric{kind, path}, p)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	if v := gauge("memory_unavailable", ""); v[0].State != "unknown" || v[1].State != "breach" || *v[1].Estimate != .3 {
		t.Fatal(v)
	}
	if v := gauge("swap_used", ""); v[0].State != "not_applicable" || v[1].Estimate != nil {
		t.Fatal(v)
	}
	if v := gauge("filesystem_used", "/fs"); v[0].Reason != "ambiguous_filesystem_path" || v[1].State != "breach" || *v[1].Estimate != .6 {
		t.Fatal(v)
	}
	if v := gauge("filesystem_unavailable", "/fs"); *v[1].Estimate != .7 {
		t.Fatal(v)
	}
	if v := gauge("filesystem_used", "/unselected"); v[0].Reason != "filesystem_path_unobserved" {
		t.Fatal(v)
	}
}

func linkThreshold(t *testing.T, samples []ManagedLinkEvidence, r CounterRange, p ThresholdPolicy) ThresholdTimeline {
	t.Helper()
	h := analyze(t, r, samples...)
	v, err := EvaluateLinkIntervalThreshold(context.Background(), samples, h, r, CounterMetric{"ingress", "bytes"}, p)
	if err != nil {
		t.Fatal(err)
	}
	return v
}
func thresholdLink(seq uint64, start, end int64, value uint64) ManagedLinkEvidence {
	return historySample("threshold-series", seq, start, end, value)
}

func TestThresholdIncidentHysteresisDurationAndDedup(t *testing.T) {
	// First two uncertain windows provide 9s minimum over the shared
	// endpoint, not 8s from naively summing the lower interval bounds.
	s := []ManagedLinkEvidence{
		thresholdLink(1, 0, second, 0), thresholdLink(2, 5*second, 6*second, 600), thresholdLink(3, 10*second, 11*second, 1200),
		thresholdLink(4, 15*second, 15*second, 1700), // possible 100-125 bytes/s, remains breach
		thresholdLink(5, 20*second, 20*second, 2100), // hold at 80
		thresholdLink(6, 25*second, 25*second, 2300), // clear, 5s
		thresholdLink(7, 30*second, 30*second, 2300), // clear, 10s, resolves
		thresholdLink(8, 35*second, 35*second, 2900), // pending, only 5s
	}
	// Retained publication order deliberately different from native order.
	s[0], s[7] = s[7], s[0]
	p := highPolicy(100, 60)
	p.OpenFor = 9 * time.Second
	p.RecoverFor = 10 * time.Second
	v := linkThreshold(t, s, historyRange(0, 35*second), p)
	if len(v.Episodes) != 1 || v.QualifiedIntervals != 7 || v.UnobservedTailMinNS == nil || *v.UnobservedTailMinNS != 0 {
		t.Fatal(v)
	}
	ep := v.Episodes[0]
	if ep.State != "resolved" || ep.FirstFrom != 7 || ep.OpenedAt != 2 || ep.OpenElapsed.MinNS != 9*second || ep.RecoveryFrom == nil || *ep.RecoveryFrom != 4 || ep.ResolvedAt == nil || *ep.ResolvedAt != 6 || ep.RecoveryElapsed.MinNS != 10*second || ep.EvidenceGap {
		t.Fatal(ep)
	}
	want := []string{"pending", "open", "open", "open", "recovery_pending", "resolved", "pending"}
	for i, x := range v.Intervals {
		if x.Decision != want[i] {
			t.Fatal(i, x, want[i])
		}
	}
	if v.Intervals[3].Assessment.State != "hold" {
		t.Fatal(v.Intervals[3])
	}
}

func TestThresholdIncidentUnknownAndContinuity(t *testing.T) {
	p := highPolicy(100, 70)
	a, b := thresholdLink(1, 0, 0, 0), thresholdLink(2, second, second, 200)
	c := thresholdLink(3, 2*second, 3*second, 350) // [75,150], uncertain, not recovery
	d := thresholdLink(4, 4*second, 4*second, 350) // clear on same identity
	v := linkThreshold(t, []ManagedLinkEvidence{a, b, c, d}, historyRange(0, 4*second), p)
	if len(v.Episodes) != 1 || v.Episodes[0].State != "resolved" || !v.Episodes[0].EvidenceGap || v.Intervals[1].Decision != "unconfirmed" || v.Intervals[1].Assessment.State != "unknown" {
		t.Fatal(v)
	}
	// A missing acquisition or reset cannot close an existing episode
	// with evidence from a later disconnected continuity run.
	c.CounterSequence = 4
	d.CounterSequence = 5
	v = linkThreshold(t, []ManagedLinkEvidence{a, b, c, d}, historyRange(0, 4*second), p)
	if len(v.Episodes) != 1 || v.Episodes[0].State != "unconfirmed" || v.Episodes[0].ResolvedAt != nil || v.Episodes[0].UnconfirmedReason != "acquisition_gap" || v.Intervals[1].Exclusion != "samples_not_adjacent" {
		t.Fatal(v)
	}
	c.CounterSequence = 3
	d.CounterSequence = 4
	c.Reading.Ingress.Bytes = counter(0)
	d.Reading.Ingress.Bytes = counter(0)
	v = linkThreshold(t, []ManagedLinkEvidence{a, b, c, d}, historyRange(0, 4*second), p)
	if len(v.Episodes) != 1 || v.Episodes[0].State != "unconfirmed" || v.Episodes[0].ResolvedAt != nil || v.Intervals[1].Exclusion != "counter_decreased_reset_or_wrap" {
		t.Fatal(v)
	}
	// Unknown tail is not evidence of a current or resolved incident.
	v = linkThreshold(t, []ManagedLinkEvidence{a, b}, historyRange(0, 10*second), p)
	if v.Episodes[0].State != "unconfirmed" || v.Episodes[0].UnconfirmedReason != "unobserved_tail" || *v.UnobservedTailMinNS != 9*second {
		t.Fatal(v)
	}
	// Another retained acquisition inside the interval removes its
	// coverage, even if that observation never forms its own pair.
	legacy := thresholdLink(1, second/2, second/2, 10)
	legacy.CounterSeries = ""
	v = linkThreshold(t, []ManagedLinkEvidence{a, b, legacy}, historyRange(0, second), p)
	if len(v.Episodes) != 0 || v.QualifiedIntervals != 0 || v.LastWindow != nil || v.UnobservedTailMinNS != nil || v.Intervals[0].Exclusion != "intervening_acquisition_evidence" {
		t.Fatal(v)
	}
}
func TestNodeIntervalThresholdProvenance(t *testing.T) {
	a, b, c := testNodeSample(1, 0), testNodeSample(2, 5*second), testNodeSample(3, 10*second)
	samples := []NodeResourceEvidence{c, a, b}
	r := testNodeRange()
	r.UntilNS = 13 * second
	h, err := AnalyzeNodeResourceHistory(context.Background(), samples, &r)
	if err != nil {
		t.Fatal(err)
	}
	p := highPolicy(.625, .5)
	p.OpenFor = 9 * time.Second
	v, err := EvaluateNodeIntervalThreshold(context.Background(), samples, h, r, NodeIntervalMetric{CPU: "execution"}, p)
	if err != nil || len(v.Episodes) != 1 || v.Episodes[0].FirstFrom != 1 || v.Episodes[0].OpenedAt != 0 || v.Episodes[0].OpenElapsed.MinNS != 9*second || v.Episodes[0].State != "unconfirmed" {
		t.Fatal(v, err)
	}
	p = highPolicy(20, 10)
	v, err = EvaluateNodeIntervalThreshold(context.Background(), samples, h, r, NodeIntervalMetric{Interface: "eth0", Counter: CounterMetric{"ingress", "bytes"}}, p)
	if err != nil || len(v.Episodes) != 0 || v.Intervals[0].Assessment.State != "unknown" || v.Intervals[0].Assessment.Min == nil || v.QualifiedIntervals != 2 {
		t.Fatal(v, err)
	}
	v, err = EvaluateNodeIntervalThreshold(context.Background(), samples, h, r, NodeIntervalMetric{Interface: "lo", Counter: CounterMetric{"egress", "bytes"}}, highPolicy(0, 0))
	if err != nil || len(v.Episodes) != 1 || v.Episodes[0].State != "open" || *v.Intervals[0].Assessment.Estimate != 0 {
		t.Fatal(v, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err = EvaluateNodeIntervalThreshold(ctx, samples, h, r, NodeIntervalMetric{CPU: "execution"}, p); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}
