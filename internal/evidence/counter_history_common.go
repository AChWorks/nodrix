package evidence

import (
	"context"
	"sort"
)

// A native position is independent of the spool and measurement kind.
// Domain classification is supplied by the actual source's clock/scope.
type nativeCounterPosition struct {
	series   string
	sequence uint64
	domain   string
	window   *BootTimeWindow
}

type nativeCounterPair struct {
	From, To  int
	Timed     bool
	Exclusion string
}

// Pair retained positions in process-local acquisition order across all
// publication streams. Duplicates are ambiguous, including exact copies.
func nativeCounterPairs(ctx context.Context, positions []nativeCounterPosition) ([]SampleDisposition, []nativeCounterPair, error) {
	dispositions := make([]SampleDisposition, len(positions))
	pairs := []nativeCounterPair{}
	series := make(map[string][]int)
	for i, p := range positions {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		dispositions[i] = SampleDisposition{Domain: p.domain, Predecessor: "no_lineage"}
		if p.series != "" && p.sequence > 0 {
			series[p.series] = append(series[p.series], i)
		}
	}
	ids := make([]string, 0, len(series))
	for id := range series {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		indices := series[id]
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		sort.Slice(indices, func(i, j int) bool {
			a, b := positions[indices[i]].sequence, positions[indices[j]].sequence
			if a == b {
				return indices[i] < indices[j]
			}
			return a < b
		})
		prev, ambiguous := -1, false
		for i := 0; i < len(indices); {
			if err := ctx.Err(); err != nil {
				return nil, nil, err
			}
			end, current := i+1, indices[i]
			seq := positions[current].sequence
			for end < len(indices) && positions[indices[end]].sequence == seq {
				end++
			}
			if end-i > 1 {
				for _, idx := range indices[i:end] {
					dispositions[idx].Predecessor = "ambiguous"
				}
				prev, ambiguous, i = -1, true, end
				continue
			}
			d := &dispositions[current]
			switch {
			case ambiguous:
				d.Predecessor = "ambiguous"
			case prev < 0 && seq == 1:
				d.Predecessor = "baseline"
			case prev < 0:
				d.Predecessor = "not_retained"
			case seq-positions[prev].sequence == 1:
				d.Predecessor = "adjacent"
			default:
				d.Predecessor = "gap"
			}
			if prev >= 0 && (d.Domain == "selected" || positions[prev].domain == "selected") {
				pairs = append(pairs, nativeCounterPair{From: prev, To: current})
			}
			prev, ambiguous, i = current, false, end
		}
	}
	return dispositions, pairs, ctx.Err()
}

// Preserve conflicting intervals even when their counters are unavailable.
// Only pairs sharing the very same endpoint can share its time uncertainty.
func markNativeOverlap(positions []nativeCounterPosition, pairs []nativeCounterPair) {
	var envelopes counterEnvelopes
	from, to := map[int]struct{}{}, map[int]struct{}{}
	for _, v := range pairs {
		if !v.Timed {
			continue
		}
		envelopes.add(positions[v.From].window.StartNS, positions[v.To].window.EndNS)
		from[v.From], to[v.To] = struct{}{}, struct{}{}
	}
	envelopes.sort()
	for i := range pairs {
		v := &pairs[i]
		if v.Exclusion != "" {
			continue
		}
		a, b := positions[v.From].window, positions[v.To].window
		overlaps := envelopes.intersecting(a.StartNS, b.EndNS) - 1
		if _, ok := to[v.From]; ok && a.EndNS > a.StartNS {
			overlaps--
		}
		if _, ok := from[v.To]; ok && b.EndNS > b.StartNS {
			overlaps--
		}
		if overlaps > 0 {
			v.Exclusion = "overlapping_intervals"
		}
	}
}

// An acquisition inside a possible elapsed span can invalidate a pair
// even when it could not form an interval itself.
func markNativeIntervening(ctx context.Context, positions []nativeCounterPosition, pairs []nativeCounterPair) error {
	var envelopes counterEnvelopes
	for _, p := range positions {
		if err := ctx.Err(); err != nil {
			return err
		}
		w := p.window
		if p.domain == "selected" && w != nil && w.StartNS >= 0 && w.EndNS >= w.StartNS {
			envelopes.add(w.StartNS, w.EndNS)
		}
	}
	envelopes.sort()
	for i := range pairs {
		if err := ctx.Err(); err != nil {
			return err
		}
		v := &pairs[i]
		if v.Exclusion != "" {
			continue
		}
		a, b := positions[v.From].window, positions[v.To].window
		others := envelopes.intersecting(a.StartNS, b.EndNS)
		if a.EndNS > a.StartNS {
			others--
		}
		if b.EndNS > b.StartNS {
			others--
		}
		if others > 0 {
			v.Exclusion = "intervening_acquisition_evidence"
		}
	}
	return ctx.Err()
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
