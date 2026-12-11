package agent

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

// Actual authenticated admission/retained PostgreSQL selection, using
// synthetic managed runtime observations, not installed engine evidence.
func testRuntimeSelection(t *testing.T, ctx context.Context, s *controller.Store, b *fixtureNode, link evidence.ManagedLinkEvidence, bh evidence.ManagedBackhaulEvidence) {
	t.Helper()
	db, err := pgx.Connect(ctx, os.Getenv("NODRIX_TEST_PG_DSN"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close(ctx)
	poll := func() protocol.SourceAnchor {
		t.Helper()
		if err := b.sync.scheduledCycle(ctx); err != nil {
			t.Fatal(err)
		}
		p := b.j.sourceAnchor.Load()
		if p == nil || *p == "" {
			t.Fatal("missing poll anchor")
		}
		return *p
	}
	publish := func(stream string, sample any) protocol.TelemetryPublication {
		t.Helper()
		raw, err := json.Marshal(sample)
		if err != nil {
			t.Fatal(err)
		}
		p := protocol.TelemetryPublication{TelemetryPosition: protocol.TelemetryPosition{Version: protocol.Version, Node: b.id, Epoch: "epoch-a", Stream: "runtime-select-" + stream, Sequence: 1, LastSequence: 1, PayloadSHA256: protocol.Digest(raw)}, Observation: raw}
		var ack protocol.TelemetryPosition
		if err = b.sync.request(ctx, "POST", "/v1/telemetry", p, &ack); err != nil || ack != p.TelemetryPosition {
			t.Fatal("admission", stream, err)
		}
		return p
	}
	link.Resource = "stl:lnk_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaab"
	bh.Resource = "backhaul:runtime-selection-fixture"
	e := evidence.RuntimeExpectation{Node: b.id, Epoch: "epoch-a", Resource: link.Resource, Fence: *link.Fence, SpecSHA256: link.SpecSHA256}
	be := evidence.RuntimeExpectation{Node: b.id, Epoch: "epoch-a", Resource: bh.Resource, Fence: *bh.Fence, SpecSHA256: bh.SpecSHA256, BackhaulRole: bh.Reading.Role}
	check := func(store *controller.Store, e evidence.RuntimeExpectation, age time.Duration, state, stream, local string) controller.RuntimeSelection {
		t.Helper()
		v, err := store.ReadRuntimeSelection(ctx, e, age, time.Hour)
		if err != nil || v.State != state || v.SelectedRecentLocalState != local || v.ContinuityState != "unmeasured" {
			t.Fatalf("state=%s reason=%s local=%s continuity=%s want=%s/%s err=%v", v.State, v.Reason, v.SelectedRecentLocalState, v.ContinuityState, state, local, err)
		}
		if stream == "" {
			if v.Candidate != nil {
				t.Fatal("invented candidate", v.Candidate.Reference)
			}
		} else if v.Candidate == nil || v.Candidate.Reference.Stream != "runtime-select-"+stream || v.Candidate.Local.PeerState != "unmeasured" || v.Candidate.Local.ServiceState != "unmeasured" {
			t.Fatal("wrong exact selected publication", stream, v.Candidate)
		}
		return v
	}
	check(s, e, time.Hour, "no_retained", "", "unknown")
	anchor := poll()
	link.SourceAnchor = anchor
	link.RuntimeOrder = protocol.RuntimeOrder{Series: "runtime-fixture-a", Sequence: 1}
	older := link
	older.ObservedAt = older.ObservedAt.Add(time.Hour) // wall order intentionally misleading
	newer := link
	newer.RuntimeOrder.Sequence = 2
	newer.LocalState, newer.Reason, newer.Reading = "unknown", "effect_in_progress", nil
	publish("a-new", newer)
	publish("a-delayed", older)
	selected := check(s, e, time.Hour, "unique_retained", "a-new", "unknown")
	if selected.Reason != "serial_acquisition_order" || selected.RetainedCount != 2 || selected.Candidate.Local.Reason == "observed_local_requirements_met" {
		t.Fatal("delayed healthy history replaced newer partial", selected)
	}
	link.RuntimeOrder.Sequence = 3
	p := publish("a-ready", link)
	selected = check(s, e, time.Hour, "unique_retained", "a-ready", "local_ready")
	if selected.Candidate.Reference.PayloadSHA256 != p.PayloadSHA256 {
		t.Fatal("wrong digest")
	}
	var ack protocol.TelemetryPosition
	if err = b.sync.request(ctx, "POST", "/v1/telemetry", p, &ack); err != nil || ack != p.TelemetryPosition {
		t.Fatal("exact retry", err)
	}
	retry := check(s, e, time.Hour, "unique_retained", "a-ready", "local_ready")
	if !retry.Candidate.Reference.ReceivedAt.Equal(selected.Candidate.Reference.ReceivedAt) || retry.RetainedCount != 3 {
		t.Fatal("replay changed selection")
	}
	check(s, e, time.Nanosecond, "unique_retained", "a-ready", "unknown")
	// A second collector may overlap the first. Receipt order is not
	// acquisition order; only a subsequent disjoint causal bound resolves it.
	link.RuntimeOrder = protocol.RuntimeOrder{Series: "runtime-fixture-b", Sequence: 1}
	publish("b-overlap", link)
	check(s, e, time.Hour, "ambiguous_retained", "", "unknown")
	link.SourceAnchor = poll()
	link.RuntimeOrder.Sequence = 2
	mismatch := link
	foreignFence := *link.Fence + 1
	mismatch.Fence = &foreignFence
	publish("b-mismatch", mismatch)
	selected = check(s, e, time.Hour, "unique_retained", "b-mismatch", "unknown")
	if selected.Candidate.Local.Reason != "managed_intent_mismatch_or_unavailable" {
		t.Fatal("older matching revision substituted", selected)
	}
	link.RuntimeOrder.Sequence = 3
	publish("b-ready", link)
	check(s, e, time.Hour, "unique_retained", "b-ready", "local_ready")
	// Missing/malformed new fields are optional and must not gate intake.
	legacy := link
	legacy.RuntimeOrder = protocol.RuntimeOrder{}
	raw, err := json.Marshal(legacy)
	if err != nil {
		t.Fatal(err)
	}
	var obj map[string]json.RawMessage
	if err = json.Unmarshal(raw, &obj); err != nil {
		t.Fatal(err)
	}
	obj["runtime_order"] = json.RawMessage(`{"series":"future","sequence":"unknown"}`)
	lp := publish("legacy", obj)
	check(s, e, time.Hour, "ambiguous_retained", "", "unknown")
	link.SourceAnchor = poll()
	link.RuntimeOrder.Sequence = 4
	publish("b-after-legacy", link)
	selected = check(s, e, time.Hour, "unique_retained", "b-after-legacy", "local_ready")
	if selected.UnorderedCount != 1 {
		t.Fatal("legacy projection lost", selected.UnorderedCount)
	}
	// A legacy receipt from another Store is not orderable; expose the
	// exact recent candidate, but never claim it supersedes that history.
	var receipt string
	if err = db.QueryRow(ctx, "SELECT receipt_clock FROM telemetry_observations WHERE node=$1 AND epoch='epoch-a' AND stream=$2 AND sequence=1", b.id, lp.Stream).Scan(&receipt); err != nil {
		t.Fatal(err)
	}
	if _, err = db.Exec(ctx, "UPDATE telemetry_observations SET receipt_clock=NULL WHERE node=$1 AND epoch='epoch-a' AND stream=$2 AND sequence=1", b.id, lp.Stream); err != nil {
		t.Fatal(err)
	}
	selected = check(s, e, time.Hour, "partial_retained", "b-after-legacy", "unknown")
	if selected.Candidate.RecentLocalState != "local_ready" {
		t.Fatal("exact recent evidence discarded", selected)
	}
	if _, err = db.Exec(ctx, "UPDATE telemetry_observations SET receipt_clock=$3 WHERE node=$1 AND epoch='epoch-a' AND stream=$2 AND sequence=1", b.id, lp.Stream, receipt); err != nil {
		t.Fatal(err)
	}
	check(s, e, time.Hour, "unique_retained", "b-after-legacy", "local_ready")
	// A duplicate highest native position is ambiguous even across streams.
	publish("b-duplicate", link)
	check(s, e, time.Hour, "ambiguous_retained", "", "unknown")
	link.SourceAnchor = poll()
	link.RuntimeOrder = protocol.RuntimeOrder{Series: "runtime-fixture-c", Sequence: 1}
	last := publish("c-later", link)
	check(s, e, time.Hour, "unique_retained", "c-later", "local_ready")
	// Ordinary read-only snapshot selection does not wait on row writers.
	lock, err := db.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Rollback(ctx)
	if _, err = lock.Exec(ctx, "SELECT id FROM nodes WHERE id=$1 FOR UPDATE", b.id); err != nil {
		t.Fatal(err)
	}
	if _, err = lock.Exec(ctx, "SELECT stream FROM telemetry_observations WHERE node=$1 AND epoch='epoch-a' AND stream=$2 FOR UPDATE", b.id, last.Stream); err != nil {
		t.Fatal(err)
	}
	check(s, e, time.Hour, "unique_retained", "c-later", "local_ready")
	if err = lock.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	// The same serial ordering applies to Backhaul partial observations;
	// a same-domain Store preserves freshness and raw serial order.
	bh.SourceAnchor = poll()
	bh.RuntimeOrder = protocol.RuntimeOrder{Series: "runtime-fixture-backhaul", Sequence: 1}
	publish("bh-old", bh)
	bh.RuntimeOrder.Sequence = 2
	bh.Reading = nil
	bh.Reason = "effect_in_progress"
	publish("bh-new", bh)
	check(s, be, time.Hour, "unique_retained", "bh-new", "unknown")
	reopened, err := controller.Open(ctx, os.Getenv("NODRIX_TEST_PG_DSN"), "epoch-a")
	if err != nil {
		t.Fatal(err)
	}
	v := check(reopened, be, time.Hour, "unique_retained", "bh-new", "unknown")
	if v.Candidate.Source.State != "recent" {
		t.Fatal("same-domain Store lost source proof", v.Candidate.Source)
	}
	// The earlier multi-series frontier remains causally comparable;
	// the same-boot reopen does not fall back to publication ordering.
	check(reopened, e, time.Hour, "unique_retained", "c-later", "local_ready")
	// Bind a newer collector to a causal anchor from the reopened
	// Store, then admit there using the existing authenticated Store
	// boundary. A delayed exact retry on the original Store cannot
	// replace the new head. The suite's mTLS paths were already tested.
	polled, err := reopened.Poll(ctx, b.id, protocol.PollRequest{Version: protocol.Version, Node: b.id, Epoch: "epoch-a", ConfiguredAdapters: b.j.adapterRegistry().Configured()})
	if err != nil || polled.SourceAnchor == "" {
		t.Fatal("reopened poll", err)
	}
	link.SourceAnchor = polled.SourceAnchor
	link.RuntimeOrder = protocol.RuntimeOrder{Series: "runtime-after-reopen", Sequence: 1}
	raw, err = json.Marshal(link)
	if err != nil {
		t.Fatal(err)
	}
	next := last
	next.Stream = "runtime-select-after-reopen"
	next.Observation, next.PayloadSHA256 = raw, protocol.Digest(raw)
	if ack, err := reopened.AcceptTelemetry(ctx, b.id, next); err != nil || ack != next.TelemetryPosition {
		t.Fatal("reopened telemetry", err)
	}
	check(reopened, e, time.Hour, "unique_retained", "after-reopen", "local_ready")
	check(s, e, time.Hour, "unique_retained", "after-reopen", "local_ready")
	if ack, err := reopened.AcceptTelemetry(ctx, b.id, last); err != nil || ack != last.TelemetryPosition {
		t.Fatal("reopened old exact retry", err)
	}
	check(reopened, e, time.Hour, "unique_retained", "after-reopen", "local_ready")
	reopened.Close()
	// Revocation at the snapshot boundary cannot promote a recent local state.
	if _, err = db.Exec(ctx, "UPDATE nodes SET revoked=true WHERE id=$1", b.id); err != nil {
		t.Fatal(err)
	}
	revoked, readErr := s.ReadRuntimeSelection(ctx, e, time.Hour, time.Hour)
	if _, err = db.Exec(ctx, "UPDATE nodes SET revoked=false WHERE id=$1", b.id); err != nil {
		t.Fatal(err)
	}
	if readErr != nil || !revoked.NodeRevoked || revoked.SelectedRecentLocalState != "unknown" || revoked.SelectedRecentLocalReason != "node_revoked" {
		t.Fatal("revoked node recent selection", revoked, readErr)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err = s.ReadRuntimeSelection(cancelled, e, time.Hour, time.Hour); !errors.Is(err, context.Canceled) {
		t.Fatal("cancellation not preserved", err)
	}
	// Prune only these disposable resource histories. Frontier and absence
	// remain distinct: no surviving sample or inferred continuity.
	cutoff := time.Date(1999, 1, 1, 0, 0, 0, 0, time.UTC)
	var count int64
	if err = db.QueryRow(ctx, "SELECT count(*) FROM telemetry_observations WHERE received_at<$1", cutoff).Scan(&count); err != nil || count != 0 {
		t.Fatal("fixture cutoff overlap", count, err)
	}
	tag, err := db.Exec(ctx, "UPDATE telemetry_observations SET received_at=$1 WHERE node=$2 AND epoch='epoch-a' AND resource IN ($3,$4)", cutoff.Add(-time.Hour), b.id, e.Resource, be.Resource)
	if err != nil {
		t.Fatal(err)
	}
	var total int64
	for total < tag.RowsAffected() {
		n, err := s.PruneTelemetryBatch(ctx, cutoff, 100)
		if err != nil || n == 0 {
			t.Fatal("prune runtime selection fixtures", n, err)
		}
		total += n
	}
	if total != tag.RowsAffected() {
		t.Fatal("unexpected extra pruning", total, tag.RowsAffected())
	}
	check(s, e, time.Hour, "no_retained", "", "unknown")
	check(s, be, time.Hour, "no_retained", "", "unknown")
	if err = b.sync.request(ctx, "POST", "/v1/telemetry", last, &ack); !errors.Is(err, httpStatus(409)) {
		t.Fatal("pruned replay resurrected", err)
	}
	if err = b.sync.cycle(ctx); err != nil {
		t.Fatal("runtime selection blocked management", err)
	}
	t.Log("runtime selection: serial cross-stream delayed order, partial and mismatched revisions, causal cross-incarnation ordering, legacy/duplicate ambiguity, exact replay, row-lock independence, revocation, restart, retention and cancellation PASS")
}
