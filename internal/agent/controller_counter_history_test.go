package agent

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"os"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

// Run inside the existing disposable PG/mTLS matrix, after retention
// tests. B is enrolled; A is revoked. All effects are fixture-only.
func testCentralCounterHistory(t *testing.T, ctx context.Context, s *controller.Store, a, b *fixtureNode) {
	t.Helper()
	db, err := pgx.Connect(ctx, os.Getenv("NODRIX_TEST_PG_DSN"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close(ctx)
	resource := "stl:lnk_99999999999999999999999999999999"
	const ns = int64(time.Second)
	q := controller.CounterHistoryQuery{Node: b.id, Resource: resource, Range: evidence.CounterRange{BootID: "fixture-boot", NetworkNamespace: "net:[9]", FromNS: ns, UntilNS: 10 * ns}}
	ptr := func(v uint64) *uint64 { return &v }
	adminUp := false
	sample := func(seq uint64, start, end int64, value uint64) evidence.ManagedLinkEvidence {
		fence := int64(5)
		// Regressed wall clock and submicrosecond precision. These are
		// real stored JSON bytes, but intentionally synthetic counters.
		wall := time.Unix(200-int64(seq), 123456789).UTC()
		return evidence.ManagedLinkEvidence{
			Node: b.id, Epoch: "epoch-a", Resource: resource, Fence: &fence, Backend: "gre",
			Local: "192.0.2.1/30", Peer: "192.0.2.2",
			StartedAt: wall, ObservedAt: wall.Add(time.Millisecond), SpecSHA256: protocol.Digest([]byte("counter-spec")),
			CounterSeries: "native-series", CounterSequence: seq, BootID: q.Range.BootID, NetworkNamespace: q.Range.NetworkNamespace,
			CounterWindow: &evidence.BootTimeWindow{StartNS: start, EndNS: end}, LocalState: "verified", PeerState: "unmeasured",
			Reading: &engine.NativeLinkReading{Source: engine.LinuxStats64Source, ArtifactSHA256: protocol.Digest([]byte("artifact")), Interface: "fixture", IfIndex: 5,
				Ingress: engine.DirectionCounters{Bytes: ptr(value)}, Egress: engine.DirectionCounters{Bytes: ptr(0)}, AdminUp: &adminUp, OperState: "UNKNOWN"},
		}
	}
	publication := func(stream string, seq int64, v evidence.ManagedLinkEvidence) protocol.TelemetryPublication {
		t.Helper()
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return protocol.TelemetryPublication{TelemetryPosition: protocol.TelemetryPosition{Version: protocol.Version, Node: b.id, Epoch: "epoch-a", Stream: stream, Sequence: seq, LastSequence: seq, PayloadSHA256: protocol.Digest(raw)}, Observation: raw}
	}
	publish := func(p protocol.TelemetryPublication, want int) {
		t.Helper()
		var ack protocol.TelemetryPosition
		err := b.sync.request(ctx, "POST", "/v1/telemetry", p, &ack)
		if want == 200 {
			if err != nil || ack != p.TelemetryPosition {
				t.Fatal("publication not exactly ACKed", ack, err)
			}
		} else if !errors.Is(err, httpStatus(want)) {
			t.Fatalf("publication status %v want %d", err, want)
		}
	}
	read := func() controller.CounterHistory {
		t.Helper()
		v, err := s.ReadCounterHistory(ctx, q)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	state := func(v controller.CounterHistory, stream string) controller.TelemetryStreamState {
		t.Helper()
		for _, st := range v.Streams() {
			if st.Stream == stream {
				return st
			}
		}
		t.Fatal("missing stream", stream)
		return controller.TelemetryStreamState{}
	}
	unknown := func(v controller.CounterHistory) {
		t.Helper()
		r := v.Analysis().Ingress.Bytes
		if r.State != "unknown" || r.Delta != "" || r.Elapsed != nil || r.PerSecond != nil {
			t.Fatal("invented counter history", r)
		}
	}
	p3 := publication("counter-history-a", 1, sample(3, 8*ns, 10*ns, math.MaxUint64))
	p1 := publication("counter-history-a", 2, sample(1, ns, 2*ns, math.MaxUint64-900))
	p2 := publication("counter-history-b", 1, sample(2, 4*ns, 5*ns, math.MaxUint64-600))
	unknown(read())
	publish(p3, 200)
	initial := read()
	unknown(initial)
	iv := initial.View()
	if len(iv.Observations) != 1 || iv.Analysis.Samples[0].Predecessor != "not_retained" ||
		iv.Observations[0].Reading == nil || iv.Observations[0].Reading.AdminUp == nil ||
		*iv.Observations[0].Reading.AdminUp || iv.Observations[0].Reading.OperState != "UNKNOWN" {
		t.Fatal(initial)
	}
	publish(p1, 200)
	gap := read()
	unknown(gap)
	gv := gap.View()
	if len(gv.Analysis.Intervals) != 1 || gv.Analysis.Intervals[0].Interval.Reason != "samples_not_adjacent" {
		t.Fatal(gap)
	}
	publish(p2, 200)
	complete := read()
	checkFull := func(h controller.CounterHistory) {
		t.Helper()
		v := h.View()
		r := v.Analysis.Ingress.Bytes
		if r.State != "partial" || r.Delta != "900" || r.Intervals != 2 || r.Elapsed == nil || *r.Elapsed != (evidence.ElapsedBounds{MinNS: 6 * ns, EstimateNS: 7500000000, MaxNS: 9 * ns}) ||
			r.PerSecond == nil || *r.PerSecond != 120 || v.Analysis.Egress.Bytes.Delta != "0" || v.Analysis.Ingress.Packets.State != "unknown" ||
			len(v.References) != 3 || len(v.Analysis.Intervals) != 2 || state(h, p2.Stream).PrunedCount != 0 {
			t.Fatal("incorrect complete retained native history", v)
		}
		for _, interval := range v.Analysis.Intervals {
			if v.Observations[interval.To].CounterSequence-v.Observations[interval.From].CounterSequence != 1 || !interval.Interval.WallClockRegressed {
				t.Fatal("not native order", interval)
			}
		}
	}
	checkFull(complete)
	policy := evidence.ThresholdPolicy{Direction: "high", Trigger: 50, Recover: 25, OpenFor: 6 * time.Second, Severity: "fixture"}
	metric := evidence.CounterMetric{Direction: "ingress", Counter: "bytes"}
	threshold, err := complete.EvaluateIntervalThreshold(ctx, metric, policy)
	if err != nil || len(threshold.Timeline.Episodes) != 1 || threshold.Timeline.Episodes[0].State != "open" ||
		threshold.Timeline.Episodes[0].OpenElapsed.MinNS != 6*ns ||
		refDigest(threshold.Timeline.Provenance(), threshold.Timeline.Episodes[0].OpenedAt) != p3.PayloadSHA256 {
		t.Fatal("retained STL threshold duration/provenance", threshold, err)
	}
	// Detached inspection data cannot change the bound history or provenance.
	view := complete.View()
	view.Query.Range.FromNS++
	view.Query.Range.UntilNS++
	view.Observations[0].CounterWindow.StartNS += ns
	view.References[0], view.References[1] = view.References[1], view.References[0]
	*view.Analysis.Intervals[0].Interval.Ingress.Bytes.Delta = 0
	again, err := complete.EvaluateIntervalThreshold(ctx, metric, policy)
	if err != nil || len(again.Timeline.Episodes) != 1 || refDigest(again.Timeline.Provenance(), again.Timeline.Episodes[0].OpenedAt) != p3.PayloadSHA256 {
		t.Fatal("detached link view contaminated evaluation", again, err)
	}
	expect := evidence.RuntimeExpectation{Node: b.id, Epoch: "epoch-a", Resource: resource, Fence: 5, SpecSHA256: protocol.Digest([]byte("counter-spec"))}
	checkRuntime := func(ctx context.Context) {
		t.Helper()
		v, err := s.ReadRuntimeHealthHistory(ctx, expect, time.Minute)
		if err != nil || v.SnapshotAt.IsZero() || len(v.Observations) != 3 {
			t.Fatal("STL runtime history", v, err)
		}
		for _, row := range v.Observations {
			raw, ok := row.Observation.(evidence.ManagedLinkEvidence)
			if !ok || row.Local.State != "local_not_ready" || row.Local.PeerState != "unmeasured" || row.Local.ServiceState != "unmeasured" ||
				row.Receipt.State != "recent" || !row.Receipt.ReceivedAt.Equal(row.Reference.ReceivedAt) ||
				!row.Receipt.EvaluatedAt.Equal(v.SnapshotAt) || raw.ObservedAt.Year() != 1970 {
				t.Fatal("receipt freshness/local evidence conflated", row)
			}
		}
	}
	checkRuntime(ctx)
	// Exact typed raw evidence, original publication identity and receipt
	// time, including raw nanoseconds not present in PG time indexes.
	pubs := map[string]map[int64]protocol.TelemetryPublication{
		p1.Stream: {p1.Sequence: p1, p3.Sequence: p3}, p2.Stream: {p2.Sequence: p2},
	}
	completeView := complete.View()
	for i, ref := range completeView.References {
		p := pubs[ref.Stream][ref.Sequence]
		var actual time.Time
		if err = db.QueryRow(ctx, "SELECT received_at FROM telemetry_observations WHERE node=$1 AND epoch=$2 AND stream=$3 AND sequence=$4", p.Node, p.Epoch, p.Stream, p.Sequence).Scan(&actual); err != nil ||
			ref.PayloadSHA256 != p.PayloadSHA256 || !ref.ReceivedAt.Equal(actual) || completeView.Observations[i].StartedAt.Nanosecond() != 123456789 {
			t.Fatal("raw provenance not preserved", ref, err)
		}
	}
	publish(p3, 200) // stale exact retained retry, no duplicate interval
	checkFull(read())
	other := q
	other.Node = a.id
	v, err := s.ReadCounterHistory(ctx, other)
	if err != nil || v.Provenance().Len() != 0 {
		t.Fatal("node scope leaked", v, err)
	}
	unknown(v)
	other.Node = "absent-counter-node"
	if _, err = s.ReadCounterHistory(ctx, other); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatal("unknown node", err)
	}

	// Readers must not participate in management or stream row locks.
	hold, err := db.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer hold.Rollback(ctx)
	if _, err = hold.Exec(ctx, "SELECT id FROM nodes WHERE id=$1 FOR UPDATE", b.id); err != nil {
		t.Fatal(err)
	}
	if _, err = hold.Exec(ctx, "SELECT stream FROM telemetry_streams WHERE node=$1 AND epoch=$2 AND stream=$3 FOR UPDATE", b.id, "epoch-a", p2.Stream); err != nil {
		t.Fatal(err)
	}
	rctx, cancel := context.WithTimeout(ctx, time.Second)
	v, err = s.ReadCounterHistory(rctx, q)
	cancel()
	if err != nil {
		t.Fatal("analytics waits for authority/stream row locks", err)
	}
	checkFull(v)
	runtimeCtx, runtimeCancel := context.WithTimeout(ctx, time.Second)
	checkRuntime(runtimeCtx)
	runtimeCancel()
	if err = hold.Rollback(ctx); err != nil {
		t.Fatal(err)
	}

	// Deterministically freeze the second analytical SELECT using a
	// fixture-only table lock. The read has already established its
	// snapshot and read frontiers. Commit an atomic deletion+frontier
	// change before it resumes; one result must not mix the two states.
	hold, err = db.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer hold.Rollback(ctx)
	if _, err = hold.Exec(ctx, "LOCK TABLE telemetry_observations IN ACCESS EXCLUSIVE MODE"); err != nil {
		t.Fatal(err)
	}
	rctx, cancel = context.WithTimeout(ctx, 50*time.Millisecond)
	_, err = s.ReadCounterHistory(rctx, q)
	cancel()
	if err == nil {
		t.Fatal("blocked analytical read ignored deadline")
	}
	type result struct {
		v   controller.CounterHistory
		err error
	}
	var launched time.Time
	if err = hold.QueryRow(ctx, "SELECT clock_timestamp()").Scan(&launched); err != nil {
		t.Fatal(err)
	}
	done := make(chan result, 1)
	go func() { v, e := s.ReadCounterHistory(ctx, q); done <- result{v, e} }()
	deadline := time.Now().Add(3 * time.Second)
	for {
		var waiting bool
		if _, err = hold.Exec(ctx, "SELECT pg_stat_clear_snapshot()"); err != nil {
			t.Fatal(err)
		}
		if err = hold.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE datname=current_database() AND pid<>pg_backend_pid()
AND wait_event_type='Lock' AND query_start >= $1 AND query LIKE 'SELECT stream,sequence,received_at,payload,payload_sha256%')`, launched).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("analytical snapshot did not reach blocked SELECT")
		}
		time.Sleep(5 * time.Millisecond)
	}
	// Advisory analysis must not obstruct real management progress
	// while optional history reads wait on storage.
	cmd := b.command("counter-read-held-management", "inspect", 0)
	if err = s.Enqueue(ctx, cmd, cmd.Actor); err != nil {
		t.Fatal(err)
	}
	if err = b.sync.cycle(ctx); err != nil {
		t.Fatal(err)
	}
	job, err := s.Job(ctx, cmd.ID)
	if err != nil || job.State != "verified" || job.Receipt == nil {
		t.Fatal("management receipt missing", job, err)
	}
	if _, err = hold.Exec(ctx, "DELETE FROM telemetry_observations WHERE node=$1 AND epoch=$2 AND stream=$3 AND sequence=$4", b.id, "epoch-a", p2.Stream, p2.Sequence); err != nil {
		t.Fatal(err)
	}
	// This coordinated SQL fixture models an ordinary retention commit.
	// Unlike compact backup omission, pruning the accepted head also
	// removes its independent retry proof in the same transaction.
	if _, err = hold.Exec(ctx, `UPDATE telemetry_streams SET pruned_count=pruned_count+1,last_pruned_at=clock_timestamp(),
 retained_head_sha256=CASE WHEN accepted_sequence=$4 THEN NULL ELSE retained_head_sha256 END,
 retained_head_sequence=CASE WHEN accepted_sequence=$4 THEN NULL ELSE retained_head_sequence END
WHERE node=$1 AND epoch=$2 AND stream=$3`, b.id, "epoch-a", p2.Stream, p2.Sequence); err != nil {
		t.Fatal(err)
	}
	if err = hold.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	got := <-done
	if got.err != nil {
		t.Fatal(got.err)
	}
	checkFull(got.v)
	still, err := got.v.EvaluateIntervalThreshold(ctx, metric, policy)
	if err != nil || len(still.Timeline.Episodes) != 1 {
		t.Fatal("old consistent snapshot lost threshold evidence", still, err)
	}
	freshThreshold, err := read().EvaluateIntervalThreshold(ctx, metric, policy)
	if err != nil || len(freshThreshold.Timeline.Episodes) != 0 || freshThreshold.Timeline.QualifiedIntervals != 0 {
		t.Fatal("pruned native position fabricated incident", freshThreshold, err)
	}
	if still.Timeline.Provenance().Len() != 3 || freshThreshold.Timeline.Provenance().Len() != 2 ||
		refDigest(still.Timeline.Provenance(), still.Timeline.Episodes[0].OpenedAt) != p3.PayloadSHA256 {
		t.Fatal("refresh/prune changed earlier publication provenance")
	}

	after := read()
	unknown(after)
	if after.Provenance().Len() != 2 || state(after, p2.Stream).PrunedCount != 1 || state(after, p2.Stream).AcceptedSequence != 1 {
		t.Fatal("post-commit snapshot did not expose missing sample/frontier", after)
	}
	publish(p2, 409)

	// A malformed retained digest is an error, not an empty/zero read.
	if _, err = db.Exec(ctx, "UPDATE telemetry_observations SET payload_sha256=$1 WHERE node=$2 AND epoch=$3 AND stream=$4 AND sequence=$5", protocol.Digest([]byte("wrong")), b.id, "epoch-a", p1.Stream, p1.Sequence); err != nil {
		t.Fatal(err)
	}
	if _, err = s.ReadCounterHistory(ctx, q); err == nil {
		t.Fatal("corrupt retained evidence admitted")
	}
	if _, err = db.Exec(ctx, "UPDATE telemetry_observations SET payload_sha256=$1 WHERE node=$2 AND epoch=$3 AND stream=$4 AND sequence=$5", p1.PayloadSHA256, b.id, "epoch-a", p1.Stream, p1.Sequence); err != nil {
		t.Fatal(err)
	}

	// Real production retention, not the coordination fixture above.
	// Age only these remaining observations; existing other streams
	// may have different timestamps and are not targeted.
	cutoff := time.Unix(10, 0).UTC()
	if _, err = db.Exec(ctx, "UPDATE telemetry_observations SET received_at=$1 WHERE node=$2 AND epoch=$3 AND stream=$4", cutoff.Add(-time.Second), b.id, "epoch-a", p1.Stream); err != nil {
		t.Fatal(err)
	}
	if n, err := s.PruneTelemetryBatch(ctx, cutoff, 2); err != nil || n != 2 {
		t.Fatal("actual retention", n, err)
	}
	after = read()
	unknown(after)
	if after.Provenance().Len() != 0 || state(after, p1.Stream).PrunedCount != 2 || state(after, p1.Stream).AcceptedSequence != 2 {
		t.Fatal("fully pruned native history", after)
	}
	publish(p1, 409)
	if err = b.sync.cycle(ctx); err != nil {
		t.Fatal("analysis/pruning blocked management", err)
	}
	t.Log("real PG/mTLS native-sequence analytics: late cross-stream samples, exact provenance, weighted/bounded coverage, consistent snapshot across deletion, row-lock/cancellation/management independence, real retention and replay rejection PASS")

	// F1: a late native observation can contradict an otherwise
	// eligible pair without producing a valid interval of its own.
	// Use a separate resource and actual authenticated publications.
	resource = "stl:lnk_88888888888888888888888888888888"
	q.Resource = resource
	q.Range.UntilNS = 20 * ns
	early := publication("counter-reversed-a", 1, sample(1, ns, 2*ns, 100))
	delayed := publication("counter-reversed-a", 2, sample(2, 7*ns, 8*ns, 200))
	contradiction := publication("counter-reversed-b", 1, sample(3, 3*ns, 4*ns, 10))
	publish(early, 200)
	publish(delayed, 200)
	prior := read().View()
	if r := prior.Analysis.Ingress.Bytes; r.Delta != "100" || r.Intervals != 1 || r.Elapsed == nil ||
		*r.Elapsed != (evidence.ElapsedBounds{MinNS: 5 * ns, EstimateNS: 6 * ns, MaxNS: 7 * ns}) {
		t.Fatal("initial pair not eligible", r)
	}
	publish(contradiction, 200)
	contradictedHistory := read()
	unknown(contradictedHistory)
	contradicted := contradictedHistory.View()
	if len(contradicted.Analysis.Intervals) != 2 ||
		contradicted.Analysis.Intervals[0].RollupExclusion != "intervening_acquisition_evidence" ||
		contradicted.Analysis.Intervals[0].Interval.Ingress.Bytes.Delta == nil ||
		*contradicted.Analysis.Intervals[0].Interval.Ingress.Bytes.Delta != 100 ||
		contradicted.Analysis.Intervals[1].Interval.Reason != "counter_windows_unverified" {
		t.Fatal("contradictory evidence lost or rolled up", contradicted)
	}
	found := false
	for i, ref := range contradicted.References {
		if ref.Stream == contradiction.Stream && ref.Sequence == contradiction.Sequence {
			o := contradicted.Observations[i]
			found = ref.PayloadSHA256 == contradiction.PayloadSHA256 && o.CounterSequence == 3 &&
				o.CounterWindow != nil && o.CounterWindow.StartNS == 3*ns && o.CounterWindow.EndNS == 4*ns &&
				o.Reading != nil && o.Reading.Ingress.Bytes != nil && *o.Reading.Ingress.Bytes == 10
		}
	}
	if !found || prior.Analysis.Ingress.Bytes.Delta != "100" {
		t.Fatal("lost exact contradictory provenance or retroactively changed earlier snapshot")
	}
	// Preserve new, disjoint evidence after the gap. No nonadjacent
	// replacement rate may be inferred across the contradictory span.
	publish(publication("counter-reversed-b", 2, sample(5, 12*ns, 13*ns, 300)), 200)
	publish(publication("counter-reversed-b", 3, sample(6, 16*ns, 17*ns, 400)), 200)
	recovered := read().View()
	if r := recovered.Analysis.Ingress.Bytes; r.Delta != "100" || r.Intervals != 1 || r.Elapsed == nil ||
		*r.Elapsed != (evidence.ElapsedBounds{MinNS: 3 * ns, EstimateNS: 4 * ns, MaxNS: 5 * ns}) ||
		r.PerSecond == nil || *r.PerSecond != 25 {
		t.Fatal("disjoint later pair not independently eligible", recovered)
	}
	t.Log("F1: late cross-stream reversed acquisition invalidates old rollup coverage, preserves exact pair/source evidence and disjoint recovery PASS")
}
