package evidence

import (
	"context"
	"errors"
	"math/big"
	"sort"
	"time"
)

// CounterRange is a half-open interval in one local boot/namespace clock
// domain, in nanoseconds. It is not a UTC or Controller receipt range.
type CounterRange struct {
	BootID, NetworkNamespace string
	FromNS, UntilNS          int64
}

func (r CounterRange) Validate() error {
	if r.BootID == "" || r.NetworkNamespace == "" || r.FromNS < 0 || r.UntilNS <= r.FromNS {
		return errors.New("counter range requires a boot, network namespace and positive native time range")
	}
	return nil
}

// SampleDisposition is aligned with the caller's retained observations.
// Even unplaceable or ambiguous observations remain visible. An adjacent
// predecessor only establishes sequence order, not counter continuity.
type SampleDisposition struct {
	Domain      string // selected, other, unknown
	Predecessor string // baseline, not_retained, adjacent, gap, ambiguous, no_lineage
}

// HistoricalCounterInterval refers to two exact input observations by
// their snapshot-local indices. Derivation is independent of publication
// order. Overlap and boundary exclusions do not erase the original rate
// evidence; they prevent using it in the rollup.
type HistoricalCounterInterval struct {
	From, To        int
	Interval        LinkCounterInterval
	RollupExclusion string
}

// CounterRollup aggregates only qualified covered time, never a
// zero-filled requested duration. Delta is an exact decimal integer
// (empty if unknown), potentially larger than one uint64 counter.
type CounterRollup struct {
	State                                 string // unknown, partial, complete
	Delta                                 string
	Intervals                             int
	Elapsed                               *ElapsedBounds
	PerSecond, MinPerSecond, MaxPerSecond *float64
}

type DirectionRollups struct {
	Bytes, Packets, Errors CounterRollup
}

type LinkCounterHistory struct {
	queryRange      CounterRange // exact qualification scope, not only duration
	Samples         []SampleDisposition
	Intervals       []HistoricalCounterInterval
	RequestedNS     int64
	Ingress, Egress DirectionRollups
}

// AnalyzeLinkCounterHistory consumes all retained observations of ONE
// node/epoch/resource. No wall-time or spool-sequence prefilter is safe:
// late publications can complete earlier native pairs. Callers must
// preserve the input order for provenance, not treat it as acquisition
// order. Results describe only this retained snapshot.
func AnalyzeLinkCounterHistory(ctx context.Context, samples []ManagedLinkEvidence, r CounterRange) (LinkCounterHistory, error) {
	out := LinkCounterHistory{Samples: make([]SampleDisposition, len(samples)), Intervals: []HistoricalCounterInterval{}}
	if err := r.Validate(); err != nil {
		return out, err
	}
	out.queryRange = r
	out.RequestedNS = r.UntilNS - r.FromNS
	positions := make([]nativeCounterPosition, len(samples))
	for i := range samples {
		if err := ctx.Err(); err != nil {
			return LinkCounterHistory{}, err
		}
		s := &samples[i]
		if s.Node != samples[0].Node || s.Epoch != samples[0].Epoch || s.Resource != samples[0].Resource {
			return LinkCounterHistory{}, errors.New("mixed counter history scope")
		}
		domain := "other"
		switch {
		case s.BootID == "" || s.NetworkNamespace == "":
			domain = "unknown"
		case s.BootID == r.BootID && s.NetworkNamespace == r.NetworkNamespace:
			domain = "selected"
		}
		positions[i] = nativeCounterPosition{s.CounterSeries, s.CounterSequence, domain, s.CounterWindow}
	}
	var pairs []nativeCounterPair
	var err error
	out.Samples, pairs, err = nativeCounterPairs(ctx, positions)
	if err != nil {
		return LinkCounterHistory{}, err
	}
	for i := range pairs {
		pair := &pairs[i]
		if err := ctx.Err(); err != nil {
			return LinkCounterHistory{}, err
		}
		v := HistoricalCounterInterval{From: pair.From, To: pair.To, Interval: DeriveLinkCounterInterval(&samples[pair.From], &samples[pair.To])}
		switch {
		case positions[pair.From].domain != "selected" || positions[pair.To].domain != "selected":
			v.RollupExclusion = "outside_clock_domain"
		case v.Interval.State != "estimated":
			v.RollupExclusion = v.Interval.Reason
		}
		pair.Timed, pair.Exclusion = v.Interval.Elapsed != nil, v.RollupExclusion
		out.Intervals = append(out.Intervals, v)
	}
	// Detect incompatible overlap BEFORE range filtering. A partially
	// intersecting competing interval outside the requested boundary
	// must not make the contained one appear trustworthy.
	markNativeOverlap(positions, pairs)
	// Sequence is allocated before the native read starts. A retained
	// third acquisition can fall inside an adjacent pair's possible
	// elapsed span without producing a valid timed edge of its own.
	if err := markNativeIntervening(ctx, positions, pairs); err != nil {
		return LinkCounterHistory{}, err
	}
	for i := range out.Intervals {
		if err := ctx.Err(); err != nil {
			return LinkCounterHistory{}, err
		}
		v := &out.Intervals[i]
		v.RollupExclusion = pairs[i].Exclusion
		if v.RollupExclusion == "" && (samples[v.From].CounterWindow.StartNS < r.FromNS || samples[v.To].CounterWindow.EndNS > r.UntilNS) {
			v.RollupExclusion = "outside_range_or_boundary"
		}
	}
	// Only qualified fully contained intervals. Ordering by native
	// window (not by wall time) also allows consecutive edges to share
	// one uncertain acquisition without summing its uncertainty twice.
	eligible := make([]int, 0, len(out.Intervals))
	for i, v := range out.Intervals {
		if v.RollupExclusion == "" {
			eligible = append(eligible, i)
		}
	}
	sort.Slice(eligible, func(i, j int) bool {
		return samples[out.Intervals[eligible[i]].From].CounterWindow.StartNS < samples[out.Intervals[eligible[j]].From].CounterWindow.StartNS
	})
	for metric := 0; metric < 6; metric++ {
		if err := ctx.Err(); err != nil {
			return LinkCounterHistory{}, err
		}
		v := rollupCounter(samples, out.Intervals, eligible, out.RequestedNS, metric)
		switch metric {
		case 0:
			out.Ingress.Bytes = v
		case 1:
			out.Ingress.Packets = v
		case 2:
			out.Ingress.Errors = v
		case 3:
			out.Egress.Bytes = v
		case 4:
			out.Egress.Packets = v
		case 5:
			out.Egress.Errors = v
		}
	}
	if err := ctx.Err(); err != nil {
		return LinkCounterHistory{}, err
	}
	return out, nil
}

func metricRate(v LinkCounterInterval, metric int) CounterRate {
	return [6]CounterRate{v.Ingress.Bytes, v.Ingress.Packets, v.Ingress.Errors, v.Egress.Bytes, v.Egress.Packets, v.Egress.Errors}[metric]
}

func rollupCounter(samples []ManagedLinkEvidence, intervals []HistoricalCounterInterval, eligible []int, requested int64, metric int) CounterRollup {
	out := CounterRollup{State: "unknown"}
	var total big.Int
	var elapsed ElapsedBounds
	first, last := -1, -1
	flush := func() {
		if first < 0 {
			return
		}
		// For a run of edges sharing endpoint samples, elapsed time
		// telescopes; use the outermost TWO acquisition windows. Across
		// gaps/lineages sum only the disjoint covered durations.
		e := elapsedBounds(samples[first].CounterWindow, samples[last].CounterWindow)
		elapsed.MinNS += e.MinNS
		elapsed.EstimateNS += e.EstimateNS
		elapsed.MaxNS += e.MaxNS
		first, last = -1, -1
	}
	for _, i := range eligible {
		v := intervals[i]
		r := metricRate(v.Interval, metric)
		if r.Delta == nil {
			continue
		}
		if last != v.From {
			flush()
			first = v.From
		}
		last = v.To
		total.Add(&total, new(big.Int).SetUint64(*r.Delta))
		out.Intervals++
	}
	flush()
	if out.Intervals == 0 {
		return out
	}
	out.State = "partial"
	if elapsed.MinNS == requested {
		out.State = "complete"
	}
	out.Delta = total.String()
	out.Elapsed = &elapsed
	n, _ := new(big.Float).SetInt(&total).Float64()
	rate := func(ns int64) *float64 { v := n * float64(time.Second) / float64(ns); return &v }
	out.PerSecond = rate(elapsed.EstimateNS)
	out.MinPerSecond = rate(elapsed.MaxNS)
	out.MaxPerSecond = rate(elapsed.MinNS)
	return out
}
