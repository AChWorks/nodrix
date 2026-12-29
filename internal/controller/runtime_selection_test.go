package controller

import (
	"testing"

	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
)

func TestRuntimeFrontierSelection(t *testing.T) {
	p := func(name, series string, seq uint64, before, after int64) runtimePosition {
		return runtimePosition{ref: CounterObservationRef{Stream: name, Sequence: 1}, order: protocol.RuntimeOrder{Series: series, Sequence: seq}, before: before, after: after}
	}
	cases := []struct {
		name          string
		rows          []runtimePosition
		state, winner string
	}{
		{"empty", nil, "no_retained", ""},
		{"single legacy", []runtimePosition{p("only", "", 0, -1, -1)}, "unique_retained", "only"},
		{"serial ignores receipt and gaps", []runtimePosition{p("old", "a", 1, 1, 20), p("new", "a", 5, 1, 10)}, "unique_retained", "new"},
		{"same series after clock restart", []runtimePosition{p("old", "a", 1, -1, -1), p("new", "a", 2, 10, 20)}, "unique_retained", "new"},
		{"distinct series overlap", []runtimePosition{p("a", "a", 1, 1, 20), p("b", "b", 1, 2, 30)}, "ambiguous_retained", ""},
		{"disjoint series", []runtimePosition{p("a", "a", 9, 1, 20), p("b", "b", 1, 21, 30)}, "unique_retained", "b"},
		{"touching bounds not strict order", []runtimePosition{p("a", "a", 9, 1, 20), p("b", "b", 1, 20, 30)}, "ambiguous_retained", ""},
		{"legacy missing proof partial", []runtimePosition{p("legacy", "", 0, -1, -1), p("new", "a", 1, 10, 20)}, "partial_retained", "new"},
		{"legacy ordered by actual bounds", []runtimePosition{p("legacy", "", 0, -1, 5), p("new", "", 0, 10, 20)}, "unique_retained", "new"},
		{"legacy overlap", []runtimePosition{p("a", "", 0, 1, 20), p("b", "", 0, 2, 30)}, "ambiguous_retained", ""},
		{"legacy missing receipt partial", []runtimePosition{p("a", "", 0, -1, -1), p("b", "", 0, 10, 20)}, "partial_retained", "b"},
		{"legacy receipt tie", []runtimePosition{p("a", "", 0, 1, 20), p("b", "", 0, 2, 20)}, "ambiguous_retained", ""},
		{"duplicate head", []runtimePosition{p("a", "s", 9, 1, 20), p("b", "s", 9, 2, 30)}, "ambiguous_retained", ""},
		{"duplicate older position", []runtimePosition{p("a", "s", 1, 1, 20), p("b", "s", 1, 2, 30), p("c", "s", 2, 3, 10)}, "unique_retained", "c"},
		{"contradictory earlier start", []runtimePosition{p("a", "s", 1, 21, 30), p("b", "s", 2, 1, 20)}, "ambiguous_retained", ""},
		{"later cohort dominates duplicate", []runtimePosition{p("a", "s", 2, 1, 20), p("b", "s", 2, 2, 30), p("c", "t", 1, 31, 40)}, "unique_retained", "c"},
		{"delayed older foreign receipt blocks proof", []runtimePosition{p("a", "s", 1, 1, 40), p("b", "s", 2, 2, 10), p("c", "t", 1, 11, 20)}, "ambiguous_retained", ""},
		{"known overlapping row prevents partial head", []runtimePosition{p("a", "s", 1, 1, 20), p("b", "t", 1, 2, 30), p("legacy", "", 0, -1, -1)}, "ambiguous_retained", ""},
		{"all incomparable", []runtimePosition{p("a", "s", 1, -1, -1), p("b", "t", 1, -1, -1)}, "ambiguous_retained", ""},
		{"known newer start with unknown receipt", []runtimePosition{p("a", "s", 1, 1, 20), p("b", "t", 1, 21, -1)}, "ambiguous_retained", ""},
		{"legacy known newer start with unknown receipt", []runtimePosition{p("a", "", 0, 1, 20), p("b", "", 0, 21, -1)}, "ambiguous_retained", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			// Every insertion permutation of the small fixtures must produce
			// the same result, independent of database plan/iteration order.
			var visit func([]runtimePosition, []runtimePosition)
			visit = func(prefix, rest []runtimePosition) {
				if len(rest) == 0 {
					var f runtimeFrontier
					for _, v := range prefix {
						f.add(v)
					}
					got, state, reason := f.selectHead()
					if state != c.state || got.ref.Stream != c.winner || reason == "" || f.retained != int64(len(c.rows)) {
						t.Fatalf("state=%s reason=%s winner=%s want=%s/%s", state, reason, got.ref.Stream, c.state, c.winner)
					}
					return
				}
				for i, v := range rest {
					next := append(append([]runtimePosition{}, rest[:i]...), rest[i+1:]...)
					visit(append(prefix, v), next)
				}
			}
			visit(nil, c.rows)
		})
	}
}

func TestRetainedOpenBound(t *testing.T) {
	s := &Store{epoch: "e", sourceClock: newSourceClock(), retainedAtOpen: retainedOpenBound{
		at: 10, through: map[retainedStream]int64{{"a", "stream"}: 3},
	}}
	for _, tc := range []struct {
		node, epoch, stream string
		seq, now, want      int64
	}{
		{"a", "e", "stream", 3, 11, 10},
		{"a", "e", "stream", 4, 11, -1},
		{"a", "e", "stream", 2, 9, -1},
		{"b", "e", "stream", 1, 11, -1},
		{"a", "other", "stream", 1, 11, -1},
		{"a", "e", "other", 1, 11, -1},
	} {
		got := s.runtimePositionAt(retainedScope{tc.node, tc.epoch, "probe:test"}, CounterObservationRef{Stream: tc.stream, Sequence: tc.seq}, evidence.TelemetryIdentity{}, "", tc.now, true)
		if got.after != tc.want || got.before != -1 {
			t.Fatal(tc, got)
		}
	}
}
