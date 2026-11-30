package evidence

import (
	"context"
	"math"
	"math/rand/v2"
	"reflect"
	"testing"
	"time"
)

const second = int64(time.Second)

func historyRange(from, until int64) CounterRange {
	return CounterRange{BootID: "boot-a", NetworkNamespace: "net:[1]", FromNS: from, UntilNS: until}
}

func historySample(series string, seq uint64, start, end int64, bytes uint64) ManagedLinkEvidence {
	s := rateSample(seq, start, end)
	s.CounterSeries = series
	s.Reading.Ingress.Bytes = counter(bytes)
	return *s
}

func analyze(t *testing.T, r CounterRange, samples ...ManagedLinkEvidence) LinkCounterHistory {
	t.Helper()
	got, err := AnalyzeLinkCounterHistory(context.Background(), samples, r)
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func checkRollup(t *testing.T, got CounterRollup, state, delta string, count int, elapsed ElapsedBounds, rate, min, max float64) {
	t.Helper()
	if got.State != state || got.Delta != delta || got.Intervals != count || got.Elapsed == nil || *got.Elapsed != elapsed ||
		got.PerSecond == nil || got.MinPerSecond == nil || got.MaxPerSecond == nil ||
		math.Abs(*got.PerSecond-rate) > 1e-9 || math.Abs(*got.MinPerSecond-min) > 1e-9 || math.Abs(*got.MaxPerSecond-max) > 1e-9 {
		t.Fatalf("unexpected rollup %+v want %s delta=%s n=%d elapsed=%+v rate=%g [%g,%g]", got, state, delta, count, elapsed, rate, min, max)
	}
}

func unknownRollup(t *testing.T, got CounterRollup) {
	t.Helper()
	if got.State != "unknown" || got.Delta != "" || got.Intervals != 0 || got.Elapsed != nil || got.PerSecond != nil || got.MinPerSecond != nil || got.MaxPerSecond != nil {
		t.Fatalf("unknown fabricated coverage: %+v", got)
	}
}

func TestCounterHistoryNativeOrderAndWeightedCoverage(t *testing.T) {
	a := historySample("s", 1, second, 2*second, math.MaxUint64-900)
	b := historySample("s", 2, 4*second, 5*second, math.MaxUint64-600)
	c := historySample("s", 3, 8*second, 10*second, math.MaxUint64)
	// Different metric coverage; missing at first is not zero. Regressed
	// wall clock does not change the native interval or its denominator.
	a.Reading.Ingress.Packets = nil
	c.Reading.Ingress.Packets = counter(70)
	b.StartedAt = a.StartedAt.Add(-time.Hour)
	b.ObservedAt = b.StartedAt.Add(time.Millisecond)
	got := analyze(t, historyRange(second, 10*second), c, b, a)
	if len(got.Intervals) != 2 || got.Samples[2].Predecessor != "baseline" || got.Samples[0].Predecessor != "adjacent" ||
		got.Intervals[0].From != 2 || got.Intervals[0].To != 1 || !got.Intervals[0].Interval.WallClockRegressed || got.Intervals[1].From != 1 || got.Intervals[1].To != 0 {
		t.Fatal("publication order leaked into derivation", got)
	}
	checkRollup(t, got.Ingress.Bytes, "partial", "900", 2, ElapsedBounds{6 * second, 7500 * time.Millisecond.Nanoseconds(), 9 * second}, 120, 100, 150)
	checkRollup(t, got.Ingress.Packets, "partial", "20", 1, ElapsedBounds{3 * second, 4500 * time.Millisecond.Nanoseconds(), 6 * second}, 20/4.5, 20/6.0, 20/3.0)
	checkRollup(t, got.Egress.Bytes, "partial", "0", 2, ElapsedBounds{6 * second, 7500 * time.Millisecond.Nanoseconds(), 9 * second}, 0, 0, 0)
	// A boundary-straddling edge is not prorated, and an edge fully
	// contained (including endpoint at until) is retained.
	got = analyze(t, historyRange(2*second, 10*second), c, a, b)
	checkRollup(t, got.Ingress.Bytes, "partial", "600", 1, ElapsedBounds{3 * second, 4500 * time.Millisecond.Nanoseconds(), 6 * second}, 600/4.5, 100, 200)
	if got.Intervals[0].RollupExclusion != "outside_range_or_boundary" {
		t.Fatal(got.Intervals)
	}
	unknownRollup(t, analyze(t, historyRange(5*second, 8*second), c, a, b).Ingress.Bytes)
}

func TestCounterHistoryExactBoundaryAndWideTotals(t *testing.T) {
	a := historySample("a", 1, 0, 0, 0)
	b := historySample("a", 2, second, second, math.MaxUint64)
	c := historySample("b", 1, second, second, 0)
	d := historySample("b", 2, 2*second, 2*second, math.MaxUint64)
	got := analyze(t, historyRange(0, 2*second), d, b, c, a)
	checkRollup(t, got.Ingress.Bytes, "complete", "36893488147419103230", 2, ElapsedBounds{2 * second, 2 * second, 2 * second}, float64(math.MaxUint64), float64(math.MaxUint64), float64(math.MaxUint64))
	for _, r := range []CounterRange{historyRange(0, second), historyRange(second, 2*second)} {
		x := analyze(t, r, d, b, c, a).Ingress.Bytes
		checkRollup(t, x, "complete", "18446744073709551615", 1, ElapsedBounds{second, second, second}, float64(math.MaxUint64), float64(math.MaxUint64), float64(math.MaxUint64))
	}
}

func TestCounterHistoryMissingAmbiguousResetAndDomains(t *testing.T) {
	a := historySample("a", 3, 0, 0, 100)
	b := historySample("a", 5, second, second, 200)
	c := historySample("a", 6, 2*second, 2*second, 300)
	d := historySample("a", 7, 3*second, 3*second, 10)
	e := historySample("a", 8, 4*second, 4*second, 30)
	f := historySample("a", 9, 5*second, 5*second, 40)
	duplicate := historySample("a", 9, 5*second, 5*second, 41)
	g := historySample("a", 10, 6*second, 6*second, 50)
	h := historySample("a", 11, 7*second, 7*second, 60)
	i := historySample("a", 12, 8*second, 8*second, 70)
	i.BootID = ""
	j := historySample("a", 13, 9*second, 9*second, 80)
	k := historySample("a", 14, 10*second, 10*second, 90)
	other := historySample("other", 1, 0, 0, 100)
	other.BootID = "boot-b"
	retired := historySample("", 0, 0, 0, 0)
	retired.BootID = ""
	retired.Reason = "counter_lineage_retired"
	got := analyze(t, historyRange(0, 11*second), a, b, c, d, e, f, duplicate, g, h, i, j, k, other, retired)
	want := []string{"not_retained", "gap", "adjacent", "adjacent", "adjacent", "ambiguous", "ambiguous", "ambiguous", "adjacent", "adjacent", "adjacent", "adjacent", "baseline", "no_lineage"}
	for idx, s := range got.Samples {
		if s.Predecessor != want[idx] {
			t.Fatalf("sample %d got %+v want %s", idx, s, want[idx])
		}
	}
	if got.Samples[9].Domain != "unknown" || got.Samples[12].Domain != "other" || got.Samples[13].Domain != "unknown" {
		t.Fatal(got.Samples)
	}
	checkRollup(t, got.Ingress.Bytes, "partial", "140", 4, ElapsedBounds{4 * second, 4 * second, 4 * second}, 35, 35, 35)
	reasons := map[string]int{}
	for _, v := range got.Intervals {
		reasons[v.RollupExclusion]++
	}
	if reasons["samples_not_adjacent"] != 1 || reasons["counter_decreased_reset_or_wrap"] != 1 || reasons["outside_clock_domain"] != 2 || reasons[""] != 4 {
		t.Fatal(reasons)
	}
	unknownRollup(t, analyze(t, historyRange(0, second), a).Ingress.Bytes)
	unknownRollup(t, analyze(t, historyRange(0, second)).Ingress.Bytes)
}

func TestCounterHistoryCompetingOverlapAndBoundary(t *testing.T) {
	a := historySample("a", 1, 0, second, 100)
	b := historySample("a", 2, 3*second, 4*second, 200)
	c := historySample("a", 3, 6*second, 7*second, 300)
	d := historySample("a", 4, 9*second, 10*second, 400)
	// Overlap b->c and c->d (and lies beyond the selected window).
	// One conflicting edge reports a decrease, not an estimated rate.
	x := historySample("b", 1, 5*second, 5*second, 1000)
	y := historySample("b", 2, 8*second, 8*second, 0)
	got := analyze(t, historyRange(0, 7*second), a, b, c, d, x, y)
	if got.Intervals[0].RollupExclusion != "" || got.Intervals[1].RollupExclusion != "overlapping_intervals" ||
		got.Intervals[2].RollupExclusion != "overlapping_intervals" || got.Intervals[3].RollupExclusion != "counter_decreased_reset_or_wrap" {
		t.Fatal(got.Intervals)
	}
	checkRollup(t, got.Ingress.Bytes, "partial", "100", 1, ElapsedBounds{2 * second, 3 * second, 4 * second}, 100/3.0, 25, 50)
	// Expected overlap of adjacent shared sample windows must not
	// disqualify the otherwise continuous chain.
	got = analyze(t, historyRange(0, 10*second), a, b, c, d)
	checkRollup(t, got.Ingress.Bytes, "partial", "300", 3, ElapsedBounds{8 * second, 9 * second, 10 * second}, 300/9.0, 30, 37.5)
	// A missing/invalid elapsed window is not an estimate.
	b.CounterWindow = &BootTimeWindow{StartNS: second, EndNS: 2 * second}
	got = analyze(t, historyRange(0, 10*second), a, b)
	unknownRollup(t, got.Ingress.Bytes)
	if got.Intervals[0].RollupExclusion != "counter_windows_unverified" {
		t.Fatal(got.Intervals)
	}
}

func TestCounterHistoryOverlapSweepMatchesPairwise(t *testing.T) {
	// Deterministic randomized envelopes: many nested/tied/overlapping
	// lineages, with legitimate adjacent shared-window exceptions.
	rng := rand.New(rand.NewPCG(42, 8))
	for run := 0; run < 50; run++ {
		var samples []ManagedLinkEvidence
		var intervals []HistoricalCounterInterval
		for chain := 0; chain < 9; chain++ {
			start := int64(rng.IntN(40))
			first := len(samples)
			for j := 0; j < 5; j++ {
				end := start + int64(rng.IntN(4))
				samples = append(samples, historySample("a", uint64(j+1), start, end, uint64(j)))
				if j > 0 {
					idx := first + j
					intervals = append(intervals, HistoricalCounterInterval{From: idx - 1, To: idx, Interval: DeriveLinkCounterInterval(&samples[idx-1], &samples[idx])})
				}
				start = end + 1 + int64(rng.IntN(5))
			}
		}
		rng.Shuffle(len(intervals), func(i, j int) { intervals[i], intervals[j] = intervals[j], intervals[i] })
		want := make([]bool, len(intervals))
		for i, a := range intervals {
			for j, b := range intervals {
				if i == j || a.To == b.From || b.To == a.From {
					continue
				}
				if samples[a.From].CounterWindow.StartNS < samples[b.To].CounterWindow.EndNS &&
					samples[b.From].CounterWindow.StartNS < samples[a.To].CounterWindow.EndNS {
					want[i] = true
				}
			}
		}
		markCounterOverlap(samples, intervals)
		got := make([]bool, len(intervals))
		for i, v := range intervals {
			got[i] = v.RollupExclusion == "overlapping_intervals"
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("sweep mismatch run %d", run)
		}
	}
}

func TestCounterHistoryScopeAndCancellation(t *testing.T) {
	a := historySample("a", 1, 0, 0, 0)
	b := a
	b.Node = "other"
	for _, r := range []CounterRange{{}, historyRange(-1, 2), historyRange(2, 2)} {
		if _, err := AnalyzeLinkCounterHistory(context.Background(), nil, r); err == nil {
			t.Fatal("invalid range accepted")
		}
	}
	if _, err := AnalyzeLinkCounterHistory(context.Background(), []ManagedLinkEvidence{a, b}, historyRange(0, 1)); err == nil {
		t.Fatal("mixed resource accepted")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := AnalyzeLinkCounterHistory(ctx, []ManagedLinkEvidence{a}, historyRange(0, 1)); err != context.Canceled {
		t.Fatal(err)
	}
}
