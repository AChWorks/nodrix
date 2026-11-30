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
	out.RequestedNS = r.UntilNS - r.FromNS
	series := make(map[string][]int)
	for i := range samples {
		if err := ctx.Err(); err != nil {
			return LinkCounterHistory{}, err
		}
		s := &samples[i]
		// The caller scopes by node/epoch/resource. Reject accidental
		// heterogeneous inputs instead of silently merging attachments.
		if s.Node != samples[0].Node || s.Epoch != samples[0].Epoch || s.Resource != samples[0].Resource {
			return LinkCounterHistory{}, errors.New("mixed counter history scope")
		}
		d := &out.Samples[i]
		switch {
		case s.BootID == "" || s.NetworkNamespace == "":
			d.Domain = "unknown"
		case s.BootID == r.BootID && s.NetworkNamespace == r.NetworkNamespace:
			d.Domain = "selected"
		default:
			d.Domain = "other"
		}
		d.Predecessor = "no_lineage"
		if s.CounterSeries != "" && s.CounterSequence > 0 {
			series[s.CounterSeries] = append(series[s.CounterSeries], i)
		}
	}
	// Sort native acquisition sequences within a lineage, across all
	// spool incarnations. Duplicate native positions are ambiguous even
	// when the payloads happen to be equal: retain every original.
	// Lineage keys have no chronological meaning across incarnations.
	// Return deterministic lineage/sequence order, never publication order.
	ids := make([]string, 0, len(series))
	for id := range series {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		indices := series[id]
		if err := ctx.Err(); err != nil {
			return LinkCounterHistory{}, err
		}
		sort.Slice(indices, func(i, j int) bool {
			a, b := samples[indices[i]].CounterSequence, samples[indices[j]].CounterSequence
			if a == b {
				return indices[i] < indices[j]
			}
			return a < b
		})
		prev, previousAmbiguous := -1, false
		for i := 0; i < len(indices); {
			if err := ctx.Err(); err != nil {
				return LinkCounterHistory{}, err
			}
			end := i + 1
			current := indices[i]
			seq := samples[current].CounterSequence
			for end < len(indices) && samples[indices[end]].CounterSequence == seq {
				end++
			}
			if end-i > 1 {
				for _, idx := range indices[i:end] {
					out.Samples[idx].Predecessor = "ambiguous"
				}
				previousAmbiguous = true
				prev = -1
				i = end
				continue
			}
			d := &out.Samples[current]
			switch {
			case previousAmbiguous:
				d.Predecessor = "ambiguous"
			case prev < 0 && seq == 1:
				d.Predecessor = "baseline"
			case prev < 0:
				d.Predecessor = "not_retained"
			case seq-samples[prev].CounterSequence == 1:
				d.Predecessor = "adjacent"
			default:
				d.Predecessor = "gap"
			}
			if prev >= 0 && (d.Domain == "selected" || out.Samples[prev].Domain == "selected") {
				v := HistoricalCounterInterval{From: prev, To: current, Interval: DeriveLinkCounterInterval(&samples[prev], &samples[current])}
				switch {
				case d.Domain != "selected" || out.Samples[prev].Domain != "selected":
					v.RollupExclusion = "outside_clock_domain"
				case v.Interval.State != "estimated":
					v.RollupExclusion = v.Interval.Reason
				}
				out.Intervals = append(out.Intervals, v)
			}
			prev, previousAmbiguous = current, false
			i = end
		}
	}
	// Detect incompatible overlap BEFORE range filtering. A partially
	// intersecting competing interval outside the requested boundary
	// must not make the contained one appear trustworthy.
	markCounterOverlap(samples, out.Intervals)
	// Sequence is allocated before the native read starts. A retained
	// third acquisition can fall inside an adjacent pair's possible
	// elapsed span without producing a valid timed edge of its own.
	if err := markInterveningAcquisitions(ctx, samples, out.Samples, out.Intervals); err != nil {
		return LinkCounterHistory{}, err
	}
	for i := range out.Intervals {
		if err := ctx.Err(); err != nil {
			return LinkCounterHistory{}, err
		}
		v := &out.Intervals[i]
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

// Sorted endpoint counts answer strict open-span intersection queries,
// including a zero-width observation strictly inside the span. A window
// merely touching the outer boundary does not overlap elapsed coverage.
type counterEnvelopes struct {
	starts, ends []int64
}

func (e *counterEnvelopes) add(start, end int64) {
	e.starts = append(e.starts, start)
	e.ends = append(e.ends, end)
}

func (e *counterEnvelopes) sort() {
	sort.Slice(e.starts, func(i, j int) bool { return e.starts[i] < e.starts[j] })
	sort.Slice(e.ends, func(i, j int) bool { return e.ends[i] < e.ends[j] })
}

func (e counterEnvelopes) intersecting(start, end int64) int {
	return sort.Search(len(e.starts), func(i int) bool { return e.starts[i] >= end }) -
		sort.Search(len(e.ends), func(i int) bool { return e.ends[i] > start })
}

// Count strict intersections of outer acquisition envelopes in O(n log n).
// Two adjacent edges sharing the very same sample may overlap at that
// sample's uncertainty window, which is not duplicate counter coverage.
// Every other possible overlap is conservatively excluded on both sides,
// including an adjacent timed interval with unavailable/decreased counters.
// Do not pick a winning lineage based on receipt order.
func markCounterOverlap(samples []ManagedLinkEvidence, intervals []HistoricalCounterInterval) {
	var envelopes counterEnvelopes
	from, to := map[int]struct{}{}, map[int]struct{}{}
	for _, v := range intervals {
		if v.Interval.Elapsed == nil {
			continue
		}
		envelopes.add(samples[v.From].CounterWindow.StartNS, samples[v.To].CounterWindow.EndNS)
		from[v.From], to[v.To] = struct{}{}, struct{}{}
	}
	envelopes.sort()
	for i := range intervals {
		v := &intervals[i]
		if v.RollupExclusion != "" {
			continue
		}
		a, b := samples[v.From].CounterWindow, samples[v.To].CounterWindow
		overlaps := envelopes.intersecting(a.StartNS, b.EndNS) - 1
		if _, ok := to[v.From]; ok && a.EndNS > a.StartNS {
			overlaps--
		}
		if _, ok := from[v.To]; ok && b.EndNS > b.StartNS {
			overlaps--
		}
		if overlaps > 0 {
			v.RollupExclusion = "overlapping_intervals"
		}
	}
}

// An eligible pair has adjacent native positions and strictly ordered
// endpoint windows. Any *other* acquisition that can lie within its
// outer span makes that inference ambiguous, even if the extra sample
// has a reversed/overlapping sequence, changed identity, duplicate
// position, retired lineage or cannot produce an elapsed interval.
// Consider all retained, valid windows in the selected clock domain.
// Do not infer another pair or turn a sequence gap into a timed span.
// Exclude only affected coverage; preserve the original pair result and
// sample references. Sorting once keeps this pass O(n log n).
func markInterveningAcquisitions(ctx context.Context, samples []ManagedLinkEvidence, dispositions []SampleDisposition, intervals []HistoricalCounterInterval) error {
	var envelopes counterEnvelopes
	for i := range samples {
		if err := ctx.Err(); err != nil {
			return err
		}
		w := samples[i].CounterWindow
		if dispositions[i].Domain == "selected" && w != nil && w.StartNS >= 0 && w.EndNS >= w.StartNS {
			envelopes.add(w.StartNS, w.EndNS)
		}
	}
	envelopes.sort()
	for i := range intervals {
		if err := ctx.Err(); err != nil {
			return err
		}
		v := &intervals[i]
		if v.RollupExclusion != "" {
			continue
		}
		a, b := samples[v.From].CounterWindow, samples[v.To].CounterWindow
		others := envelopes.intersecting(a.StartNS, b.EndNS)
		// Remove precisely our two endpoint observations if their
		// nonzero windows intersect the open span. An instantaneous
		// endpoint sits on the outer boundary and is not counted.
		if a.EndNS > a.StartNS {
			others--
		}
		if b.EndNS > b.StartNS {
			others--
		}
		if others > 0 {
			v.RollupExclusion = "intervening_acquisition_evidence"
		}
	}
	return ctx.Err()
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
