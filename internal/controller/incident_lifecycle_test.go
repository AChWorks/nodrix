package controller

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
)

const incidentSecond = int64(time.Second)

type incidentFixture struct {
	edges  []evidence.IncidentEdge
	anchor string
}

func (f incidentFixture) Len() int                         { return len(f.edges) }
func (f incidentFixture) Edge(i int) evidence.IncidentEdge { return f.edges[i] }
func (f incidentFixture) AnchorStatus(ctx context.Context, _ evidence.IncidentEdge) (string, error) {
	if f.anchor != "" {
		return f.anchor, ctx.Err()
	}
	return "retained", ctx.Err()
}
func incidentPoint(seq int64) evidence.IncidentEndpoint {
	return evidence.IncidentEndpoint{
		Reference:    evidence.ObservationRef{Stream: "fixture", Sequence: seq, PayloadSHA256: protocol.Digest([]byte(fmt.Sprint(seq))), ReceivedAt: time.Unix(seq, 0).UTC()},
		Window:       evidence.BootTimeWindow{StartNS: seq * 5 * incidentSecond, EndNS: (seq*5 + 1) * incidentSecond},
		NativeSeries: "native-series", NativeSequence: uint64(seq)}
}
func incidentEdge(from, to int64, state string) evidence.IncidentEdge {
	return evidence.IncidentEdge{From: incidentPoint(from), To: incidentPoint(to), State: state, Reason: state, IdentityKnown: true}
}
func fixtureIncidentID(r IncidentRun) string { return r.ChainSHA256 }

func TestDurableIncidentTransitions(t *testing.T) {
	ctx := context.Background()
	p := evidence.ThresholdPolicy{Direction: "high", Trigger: 10, Recover: 5, OpenFor: 9 * time.Second, RecoverFor: 9 * time.Second, Severity: "fixture"}
	snapshot := time.Unix(100, 0)
	var edges []evidence.IncidentEdge
	var c IncidentCheckpoint
	advance := func(anchor string, want ...string) incidentAdvance {
		t.Helper()
		v, err := advanceIncidents(ctx, c, incidentFixture{edges, anchor}, p, snapshot, fixtureIncidentID)
		if err != nil || len(v.Transitions) != len(want) {
			t.Fatalf("advance err=%v events=%+v want=%v", err, v.Transitions, want)
		}
		for i, state := range want {
			if v.Transitions[i].State != state || v.Transitions[i].EvidenceMode != "historical" || v.Transitions[i].Sequence != c.EventSequence+int64(i)+1 {
				t.Fatal("incorrect durable transition", v.Transitions[i], state)
			}
		}
		c = v.Checkpoint
		return v
	}
	edges = append(edges, incidentEdge(1, 2, "breach"))
	advance("")
	if c.Pending == nil || c.ActiveID != "" || c.Pending.confirms(p.OpenFor) {
		t.Fatal("premature open", c)
	}
	saved := *c.Pending
	edges = append(edges, incidentEdge(2, 3, "breach"))
	v := advance("", "open")
	if v.Transitions[0].Run == nil || v.Transitions[0].Run.Intervals != 2 ||
		evidence.IncidentElapsed(v.Transitions[0].Run.First, v.Transitions[0].Run.Last).MinNS != 9*incidentSecond ||
		saved.Intervals != 1 || c.Pending != nil {
		t.Fatal("duration or detached proof", v)
	}
	id := c.ActiveID
	if id == "" {
		t.Fatal("missing ID")
	}
	v = advance("")
	if v.Processed != 0 || v.ReplayedOrOlder != 2 || c.ActiveID != id {
		t.Fatal("retry duplicated", v)
	}
	edges = append(edges, incidentEdge(3, 4, "hold"), incidentEdge(4, 5, "unknown"))
	advance("", "unconfirmed")
	if c.ActiveID != id || c.ActiveState != "unconfirmed" {
		t.Fatal(c)
	}
	edges = append(edges, incidentEdge(5, 6, "hold"))
	advance("")
	if c.ActiveState != "unconfirmed" {
		t.Fatal("hold falsely confirms", c)
	}
	edges = append(edges, incidentEdge(6, 7, "breach"))
	advance("", "open")
	if c.ActiveID != id {
		t.Fatal("reconfirmation duplicates incident", c)
	}
	edges = append(edges, incidentEdge(7, 8, "clear"))
	advance("")
	if c.Pending == nil || c.Pending.Condition != "clear" {
		t.Fatal("missing recovery pending", c)
	}
	edges = append(edges, incidentEdge(8, 9, "unknown"), incidentEdge(9, 10, "clear"))
	advance("", "unconfirmed")
	if c.Pending == nil || c.Pending.Intervals != 1 {
		t.Fatal("uncertainty joined recovery duration", c)
	}
	edges = append(edges, incidentEdge(10, 11, "clear"))
	v = advance("", "resolved")
	if c.ActiveID != "" || v.Transitions[0].IncidentID != id || v.Transitions[0].Run.Intervals != 2 || c.EventSequence != 5 {
		t.Fatal("recovery identity", v)
	}
	advance("")
}

func TestDurableIncidentGapRetentionAndLateEvidence(t *testing.T) {
	ctx := context.Background()
	p := evidence.ThresholdPolicy{Direction: "high", Trigger: 10, Recover: 5, OpenFor: 0, RecoverFor: 0, Severity: "fixture"}
	now := time.Unix(100, 0)
	open, err := advanceIncidents(ctx, IncidentCheckpoint{}, incidentFixture{edges: []evidence.IncidentEdge{incidentEdge(1, 2, "breach")}}, p, now, fixtureIncidentID)
	if err != nil || open.Checkpoint.ActiveID == "" {
		t.Fatal(open, err)
	}
	id := open.Checkpoint.ActiveID
	for _, tc := range []struct {
		name, anchor string
		edges        []evidence.IncidentEdge
		want         string
	}{
		{"pruned_prefix_exact_anchor", "prefix_not_retained", []evidence.IncidentEdge{incidentEdge(2, 3, "clear")}, "resolved"},
		{"pruned_anchor", "anchor_not_retained", []evidence.IncidentEdge{incidentEdge(3, 4, "clear")}, "unresolved"},
		{"ambiguous_anchor", "anchor_ambiguous", []evidence.IncidentEdge{incidentEdge(2, 3, "clear")}, "unresolved"},
		{"late_overlap", "retained", []evidence.IncidentEdge{incidentEdge(1, 3, "clear")}, "unresolved"},
		{"gap", "retained", []evidence.IncidentEdge{incidentEdge(3, 4, "clear")}, "unresolved"},
		{"metric_unknown", "retained", []evidence.IncidentEdge{{From: incidentPoint(2), To: incidentPoint(3), State: "unknown", Reason: "counter_unavailable"}}, "unresolved"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v, err := advanceIncidents(ctx, open.Checkpoint, incidentFixture{tc.edges, tc.anchor}, p, now, fixtureIncidentID)
			if err != nil || len(v.Transitions) != 1 || v.Transitions[0].State != tc.want || v.Transitions[0].IncidentID != id || v.Checkpoint.ActiveID != "" {
				t.Fatal(v, err)
			}
			if tc.name == "late_overlap" && v.IgnoredOverlap != 1 {
				t.Fatal(v)
			}
			// Even when retention later leaves only new disjoint clear
			// evidence, an unresolved old incident cannot be recovered.
			after, err := advanceIncidents(ctx, v.Checkpoint, incidentFixture{[]evidence.IncidentEdge{incidentEdge(5, 6, "clear")}, "retained"}, p, now, fixtureIncidentID)
			if err != nil || len(after.Transitions) != 0 {
				t.Fatal(after, err)
			}
		})
	}
	// Same timestamps are not identity. An alternate publication at
	// the anchor is not a continuation.
	changed := incidentEdge(2, 3, "clear")
	changed.From.Reference.Stream = "other"
	v, err := advanceIncidents(ctx, open.Checkpoint, incidentFixture{[]evidence.IncidentEdge{changed}, "retained"}, p, now, fixtureIncidentID)
	if err != nil || len(v.Transitions) != 1 || v.Transitions[0].State != "unresolved" {
		t.Fatal(v, err)
	}
}

func TestDurableIncidentPendingRequalification(t *testing.T) {
	ctx := context.Background()
	p := evidence.ThresholdPolicy{Direction: "high", Trigger: 10, Recover: 5, OpenFor: 14 * time.Second, Severity: "fixture"}
	all := []evidence.IncidentEdge{incidentEdge(1, 2, "breach"), incidentEdge(2, 3, "breach")}
	first, err := advanceIncidents(ctx, IncidentCheckpoint{}, incidentFixture{edges: all}, p, time.Now(), fixtureIncidentID)
	if err != nil || first.Checkpoint.Pending == nil || first.Checkpoint.ActiveID != "" {
		t.Fatal(first, err)
	}
	// The pruned prefix is no longer a pending proof. Preserve only the
	// currently qualified exact suffix, not an invented duration.
	suffix := []evidence.IncidentEdge{all[1], incidentEdge(3, 4, "breach")}
	next, err := advanceIncidents(ctx, first.Checkpoint, incidentFixture{suffix, "retained"}, p, time.Now(), fixtureIncidentID)
	if err != nil || !next.PendingInvalidated || len(next.Transitions) != 0 || next.Checkpoint.Pending == nil ||
		next.Checkpoint.Pending.Intervals != 2 || !next.Checkpoint.Pending.First.Same(incidentPoint(2)) {
		t.Fatal(next, err)
	}
	suffix = append(suffix, incidentEdge(4, 5, "breach"))
	final, err := advanceIncidents(ctx, next.Checkpoint, incidentFixture{suffix, "retained"}, p, time.Now(), fixtureIncidentID)
	if err != nil || len(final.Transitions) != 1 || final.Transitions[0].State != "open" || final.Transitions[0].Run.Intervals != 3 {
		t.Fatal(final, err)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err = advanceIncidents(cancelled, next.Checkpoint, incidentFixture{suffix, "retained"}, p, time.Now(), fixtureIncidentID); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

func BenchmarkDurableIncidentPendingReplay(b *testing.B) {
	const n = 10000
	edges := make([]evidence.IncidentEdge, n)
	for i := range edges {
		edges[i] = incidentEdge(int64(i+1), int64(i+2), "breach")
	}
	p := evidence.ThresholdPolicy{Direction: "high", Trigger: 10, Recover: 5, OpenFor: time.Duration(n+1) * 5 * time.Second, Severity: "fixture"}
	f := incidentFixture{edges: edges}
	ctx := context.Background()
	now := time.Now()
	initial, err := advanceIncidents(ctx, IncidentCheckpoint{}, f, p, now, fixtureIncidentID)
	if err != nil || initial.Checkpoint.Pending == nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		v, err := advanceIncidents(ctx, initial.Checkpoint, f, p, now, fixtureIncidentID)
		if err != nil || v.Processed != 0 || v.PendingInvalidated || v.Checkpoint.Pending.Intervals != n {
			b.Fatal(v, err)
		}
	}
}
