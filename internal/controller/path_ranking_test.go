package controller

import (
	"math"
	"reflect"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
)

func rankPtr[T any](v T) *T { return &v }

// Synthetic arithmetic and qualification fixtures. The production read
// path only receives actual retained, independently correlated reports.
func rankFixture(id, plan string, a, b float64, at time.Time) pathRankingRead {
	epA := protocol.PathEndpoint{Node: "node-a", Address: "10.0.0.1"}
	epB := protocol.PathEndpoint{Node: "node-b", Address: "10.0.0.2"}
	dirs := []protocol.PathDirection{
		{Direction: "a_to_b", Sender: epA, Receiver: epB, Port: 5201, Protocol: "udp", DurationSeconds: 2, Streams: 1},
		{Direction: "b_to_a", Sender: epB, Receiver: epA, Port: 5202, Protocol: "udp", DurationSeconds: 2, Streams: 1},
	}
	if plan != "baseline" {
		dirs[0].Sender.Address = "10.1.0.1"
		dirs[0].Receiver.Address = "10.1.0.2"
		dirs[1].Sender.Address = "10.1.0.2"
		dirs[1].Receiver.Address = "10.1.0.1"
	}
	r := protocol.PathRun{ID: id, PlanID: plan, Revision: 1, WindowSeconds: 20, Directions: dirs}
	v := PathRunView{Intent: r, CreatedAt: at.Add(-5 * time.Second), AsOf: at, State: "complete"}
	for i, d := range dirs {
		w := evidence.IPerfWorkload{Version: "iperf 3.18", Protocol: "UDP", Streams: rankPtr(uint64(1)), BlockSize: rankPtr(uint64(1200)), OmitSeconds: rankPtr(float64(0)), DurationSeconds: rankPtr(float64(2)), TargetBytes: rankPtr(uint64(0)), TargetBlocks: rankPtr(uint64(0)), Reverse: rankPtr(uint8(0)), Bidir: rankPtr(uint8(0)), TOS: rankPtr(uint8(0)), TargetBitrate: rankPtr(uint64(1000000)), FQRate: rankPtr(uint64(0)), SocketBuffer: rankPtr(uint64(0))}
		m := &evidence.ReceiverMeasurement{RunID: id, PlannedPair: plan, PairRevision: 1, Direction: evidence.Direction(d.Direction), Sender: evidence.NodeRef{Node: d.Sender.Node, Epoch: "epoch"}, Receiver: evidence.NodeRef{Node: d.Receiver.Node, Epoch: "epoch"}, Source: d.Sender.Address, Destination: d.Receiver.Address, ReportSHA256: protocol.Digest([]byte(id + d.Direction)), CapturedAt: at.Add(-2 * time.Second), Workload: w, GoodputBPS: []float64{a, b}[i], Seconds: 2, Packets: rankPtr(uint64(100)), LostPackets: rankPtr(uint64(1)), JitterMS: rankPtr(float64(2))}
		v.Directions = append(v.Directions, PathDirectionResult{Direction: d.Direction, State: "observed", Receiver: m})
		for _, role := range []string{"receiver", "sender"} {
			task := &protocol.PathTask{RunID: id, Direction: d, Role: role}
			v.Children = append(v.Children, PathRunChild{Job: Job{Command: protocol.Command{Path: task}}, FinishedAt: rankPtr(at.Add(-time.Second))})
		}
	}
	return pathRankingRead{View: v, Scope: "current_nodes_no_managed_dependencies_selected"}
}

func TestPathRankingParetoPairsAndRepeats(t *testing.T) {
	at := time.Now().UTC()
	r := map[string]pathRankingRead{
		"base":       rankFixture("base", "baseline", 100, 100, at),
		"fast-a":     rankFixture("fast-a", "fast-a", 200, 80, at),
		"balanced-1": rankFixture("balanced-1", "balanced", 160, 140, at),
		"balanced-2": rankFixture("balanced-2", "balanced", 140, 160, at),
		"dominated":  rankFixture("dominated", "dominated", 120, 120, at),
		"partial":    rankFixture("partial", "partial", 250, 250, at),
	}
	x := r["partial"]
	x.View.Directions[1].State = "partial"
	x.View.Directions[1].Receiver = nil
	r["partial"] = x
	q := PathRankingQuery{ReferenceRunID: "base", ComparisonContext: "selected matching conditions", Candidates: []PathRankingSelection{
		{"current", []string{"base"}}, {"fast-a", []string{"fast-a"}}, {"balanced", []string{"balanced-1", "balanced-2"}}, {"dominated", []string{"dominated"}}, {"partial", []string{"partial"}},
	}}
	if err := q.Validate(); err != nil {
		t.Fatal(err)
	}
	got := rankRetainedPaths(q, r, at, "epoch", "writer")
	if got.State != "advisory_frontier" || got.BaselineCandidateID != "current" || len(got.Objectives) != 2 {
		t.Fatal(got.State, got.BaselineCandidateID, got.Objectives)
	}
	for i, want := range []bool{false, true, true, false} {
		c := got.Candidates[i]
		if c.State != "qualified" || c.ParetoFront == nil || *c.ParetoFront != want {
			t.Fatal(c.ID, c.State, c.ParetoFront, want)
		}
	}
	b := got.Candidates[2]
	for _, d := range b.Directions {
		if d.QualifiedSamples != 2 || d.Metrics["goodput_median_bps"] != 150 || d.Metrics["goodput_min_bps"] != 140 || d.Metrics["goodput_spread_bps"] != 20 {
			t.Fatal(d)
		}
	}
	if b.Samples[0].Directions[0].Comparison != "matching_workload_distinct_path_endpoints" {
		t.Fatal(b.Samples[0].Directions[0])
	}
	if got.Candidates[4].ParetoFront != nil || got.Candidates[4].Directions[0].ParetoFront == nil || !*got.Candidates[4].Directions[0].ParetoFront || got.Candidates[4].Directions[1].ParetoFront != nil {
		t.Fatal("partial direction manufactured a pair", got.Candidates[4])
	}
	if got.Candidates[1].Directions[0].ParetoFront == nil || *got.Candidates[1].Directions[0].ParetoFront || b.Directions[1].ParetoFront == nil || !*b.Directions[1].ParetoFront {
		t.Fatal("directional frontiers incorrect")
	}
	// Explicit constraints exclude otherwise nondominated candidates
	// without affecting the underlying retained measurement or operation.
	q.Constraints = []PathRankingConstraint{{PathRankingMetric: PathRankingMetric{"b_to_a", "goodput_min_bps"}, Minimum: rankPtr(float64(90))}}
	got = rankRetainedPaths(q, r, at, "epoch", "writer")
	if got.Candidates[1].State != "constraint_not_met" || got.Candidates[1].ParetoFront != nil || got.Candidates[1].Directions[0].Metrics["goodput_median_bps"] != 200 {
		t.Fatal(got.Candidates[1])
	}
	q.Objectives = []PathRankingMetric{{"a_to_b", "goodput_spread_bps"}}
	got = rankRetainedPaths(q, r, at, "epoch", "writer")
	if got.Candidates[0].Directions[0].State != "objective_metric_unknown" || got.Candidates[2].ParetoFront == nil || !*got.Candidates[2].ParetoFront {
		t.Fatal("single measurement was treated as stability proof")
	}
}

func TestPathRankingUnknownAndChangedEvidence(t *testing.T) {
	at := time.Now().UTC()
	base := rankFixture("base", "baseline", 100, 100, at)
	makeRank := func(other pathRankingRead, q PathRankingQuery) PathRankingResult {
		return rankRetainedPaths(q, map[string]pathRankingRead{"base": base, "alt": other}, at, "epoch", "writer")
	}
	q := PathRankingQuery{ReferenceRunID: "base", ComparisonContext: "private fixture", Candidates: []PathRankingSelection{{"current", []string{"base"}}, {"other", []string{"alt"}}}}
	for _, tc := range []struct {
		name, want string
		change     func(*pathRankingRead)
	}{
		{"changed_writer", "historical_or_unverified_scope", func(r *pathRankingRead) { r.Scope = "historical_writer" }},
		{"dependency_changed", "historical_or_unverified_scope", func(r *pathRankingRead) { r.Scope = "dependency_changed_or_unverified" }},
		{"missing_receipt_time", "receipt_time_unknown", func(r *pathRankingRead) { r.View.Children[0].FinishedAt = nil }},
		{"future_receipt", "receipt_time_unknown", func(r *pathRankingRead) { r.View.Children[0].FinishedAt = rankPtr(at.Add(time.Second)) }},
		{"parameters_missing", "unknown_parameters", func(r *pathRankingRead) { r.View.Directions[0].Receiver.Workload.FQRate = nil }},
		{"parameters_changed", "different_parameters", func(r *pathRankingRead) {
			r.View.Directions[0].Receiver.Workload.TargetBitrate = rankPtr(uint64(2000000))
		}},
		{"wrong_node", "different_endpoints", func(r *pathRankingRead) { r.View.Directions[0].Receiver.Receiver.Node = "node-c" }},
		{"wrong_family", "different_endpoints", func(r *pathRankingRead) { r.View.Directions[0].Receiver.Destination = "2001:db8::1" }},
		{"attachment_unknown", "attachment_unknown", func(r *pathRankingRead) { r.View.Children[0].Command.Path.Direction.Receiver.Interface = "lo" }},
		{"duplicate_report", "duplicate_receiver_capture", func(r *pathRankingRead) {
			r.View.Directions[0].Receiver.ReportSHA256 = base.View.Directions[0].Receiver.ReportSHA256
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := rankFixture("alt", "other", 200, 200, at)
			tc.change(&r)
			got := makeRank(r, q)
			c := got.Candidates[1]
			if c.ParetoFront != nil || c.Samples[0].Directions[0].State != tc.want || c.Samples[0].Directions[0].Receiver == nil {
				t.Fatal(c)
			}
		})
	}
	r := rankFixture("alt", "other", 200, 200, at)
	q.ReceiptMaxAgeSeconds = rankPtr(float64(0.5))
	got := makeRank(r, q)
	if got.Candidates[1].Samples[0].Directions[0].State != "receipt_stale" || got.Candidates[1].ParetoFront != nil {
		t.Fatal(got)
	}
	q.ReceiptMaxAgeSeconds = nil
	q.ComparisonContext = ""
	got = makeRank(r, q)
	if got.Candidates[1].Samples[0].Directions[0].State != "comparison_context_unasserted" || got.Candidates[1].ParetoFront != nil {
		t.Fatal(got)
	}
	q.ComparisonContext = "declared"
	got = rankRetainedPaths(q, map[string]pathRankingRead{"base": base}, at, "epoch", "writer")
	if got.Candidates[1].Samples[0].State != "not_found" || got.Candidates[1].ParetoFront != nil {
		t.Fatal(got)
	}
	got = rankRetainedPaths(q, map[string]pathRankingRead{"alt": r}, at, "epoch", "writer")
	if got.State != "reference_unavailable" || got.Candidates[1].ParetoFront != nil {
		t.Fatal(got)
	}
}

func TestPathRankingScopeAndMetricIntegrity(t *testing.T) {
	at := time.Now().UTC()
	base := rankFixture("base", "baseline", 100, 100, at)
	a := rankFixture("alt-1", "alt", 200, 200, at)
	b := rankFixture("alt-2", "alt", 200, 200, at)
	b.View.Intent.Directions[0].Port++
	q := PathRankingQuery{ReferenceRunID: "base", ComparisonContext: "declared", Candidates: []PathRankingSelection{{"current", []string{"base"}}, {"other", []string{"alt-1", "alt-2"}}}}
	reads := map[string]pathRankingRead{"base": base, "alt-1": a, "alt-2": b}
	got := rankRetainedPaths(q, reads, at, "epoch", "writer")
	if got.Candidates[1].State != "mixed_candidate_scope" || len(got.Candidates[1].Directions[0].Metrics) != 0 || got.Candidates[1].ParetoFront != nil {
		t.Fatal(got.Candidates[1])
	}
	b.View.Intent.Directions[0].Port--
	b.View.Intent.Directions[0], b.View.Intent.Directions[1] = b.View.Intent.Directions[1], b.View.Intent.Directions[0]
	if pathRankingScope(a.View.Intent) != pathRankingScope(b.View.Intent) {
		t.Fatal("direction ordering changed path identity")
	}
	// Missing UDP metrics remain unavailable, not zero.
	a.View.Directions[0].Receiver.Packets = nil
	got = rankRetainedPaths(q, map[string]pathRankingRead{"base": base, "alt-1": a, "alt-2": b}, at, "epoch", "writer")
	if _, ok := got.Candidates[1].Directions[0].Metrics["udp_loss_median_percent"]; ok {
		t.Fatal("missing loss converted to zero")
	}
	if !reflect.DeepEqual(got.Candidates[1].Directions[0].Metrics, map[string]float64{"goodput_median_bps": 200, "goodput_min_bps": 200, "goodput_spread_bps": 0, "udp_jitter_median_ms": 2}) {
		t.Fatal(got.Candidates[1].Directions[0])
	}
	if q.Validate() != nil {
		t.Fatal(q.Validate())
	}
	q.Candidates[1].RunIDs = append(q.Candidates[1].RunIDs, "base")
	if q.Validate() == nil {
		t.Fatal("duplicate membership admitted")
	}
	q.Candidates[1].RunIDs = []string{"alt-1", "alt-2"}
	q.ReceiptMaxAgeSeconds = rankPtr(math.Inf(1))
	if q.Validate() == nil {
		t.Fatal("nonfinite constraint admitted")
	}
}

func TestPathRankingAttachmentChangeBetweenRuns(t *testing.T) {
	at := time.Now().UTC()
	a := rankFixture("a", "baseline", 100, 100, at)
	b := rankFixture("b", "baseline", 120, 120, at)
	for i, r := range []*pathRankingRead{&a, &b} {
		r.View.Intent.Directions[0].Receiver.Interface = "lo"
		c := &r.View.Children[0]
		c.Command.Path.Direction.Receiver.Interface = "lo"
		before := &protocol.PathInterfaceObservation{Name: "lo", Index: 1, MTU: 1500 + i, ObservedAt: at.Add(-time.Second)}
		after := *before
		after.ObservedAt = at
		c.Receipt = &protocol.Receipt{PathResult: &protocol.PathAttempt{Native: &protocol.PathNativeContext{Before: before, After: &after}}}
	}
	q := PathRankingQuery{ReferenceRunID: "a", ComparisonContext: "declared", Candidates: []PathRankingSelection{{"current", []string{"a", "b"}}}}
	got := rankRetainedPaths(q, map[string]pathRankingRead{"a": a, "b": b}, at, "epoch", "writer")
	c := got.Candidates[0]
	if c.ParetoFront != nil || c.Directions[0].State != "attachment_changed_between_samples" || len(c.Directions[0].Metrics) != 0 || c.Directions[1].State != "qualified" {
		t.Fatal(c)
	}
	if c.Samples[0].Directions[0].EvidenceState != "observed" || c.Samples[0].Directions[0].AttachmentSHA256 == c.Samples[1].Directions[0].AttachmentSHA256 {
		t.Fatal(c.Samples)
	}
}
