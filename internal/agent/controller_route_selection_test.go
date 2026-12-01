package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

// Actual authenticated intake and PostgreSQL, reusing the original route
// fixture's native capture through the production scheduler and spool.
func testDirectedRouteSelection(t *testing.T, ctx context.Context, s *controller.Store, a, b *fixtureNode, q controller.BackhaulMonitoringQuery, capture *evidence.PairedServiceCapture, forward, reverse evidence.ManagedRouteEvidence) {
	t.Helper()
	db, err := pgx.Connect(ctx, os.Getenv("NODRIX_TEST_PG_DSN"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close(ctx)
	want := q.Path.Pair.AtoB
	poll := func(n *fixtureNode) protocol.SourceAnchor {
		t.Helper()
		if err := n.sync.scheduledCycle(ctx); err != nil {
			t.Fatal(err)
		}
		anchor := n.j.sourceAnchor.Load()
		if anchor == nil || *anchor == "" {
			t.Fatal("missing poll anchor")
		}
		return *anchor
	}
	publish := func(n *fixtureNode, stream string, sample evidence.ManagedRouteEvidence) protocol.TelemetryPublication {
		t.Helper()
		raw, err := json.Marshal(sample)
		if err != nil {
			t.Fatal(err)
		}
		p := protocol.TelemetryPublication{TelemetryPosition: protocol.TelemetryPosition{Version: protocol.Version, Node: n.id, Epoch: sample.Epoch, Stream: "route-head-" + stream, Sequence: 1, LastSequence: 1, PayloadSHA256: protocol.Digest(raw)}, Observation: raw}
		var ack protocol.TelemetryPosition
		if err = n.sync.request(ctx, "POST", "/v1/telemetry", p, &ack); err != nil || ack != p.TelemetryPosition {
			t.Fatal("admission", stream, err, ack)
		}
		return p
	}
	check := func(store *controller.Store, intent evidence.DirectedRouteIntent, age time.Duration, state, digest, local string) controller.RetainedRouteSelection {
		t.Helper()
		got, err := store.ReadRouteSelection(ctx, intent, age, time.Hour)
		if err != nil || got.State != state || got.SelectedRecentRouteState != local || got.ContinuityState != "unmeasured" {
			t.Fatalf("selection state=%s reason=%s recent=%s want=%s/%s err=%v", got.State, got.Reason, got.SelectedRecentRouteState, state, local, err)
		}
		if digest == "" {
			if got.Candidate != nil || got.CandidateAssessment.State != "unknown" {
				t.Fatal("invented candidate", got)
			}
		} else if got.Candidate == nil || got.Candidate.Reference.PayloadSHA256 != digest {
			t.Fatal("wrong retained candidate", got)
		}
		return got
	}
	check(s, want, time.Hour, "unique_retained", q.Path.ForwardRef.PayloadSHA256, "selected")
	check(s, q.Path.Pair.BtoA, time.Hour, "unique_retained", q.Path.ReverseRef.PayloadSHA256, "selected")
	empty := want
	empty.Resource.Instance = "absent-route-history"
	check(s, empty, time.Hour, "no_retained", "", "unknown")
	// Explicit selection preserves both directions and exact existing sources.
	auto := q
	path := *q.Path
	auto.Path = &path
	path.ForwardRef, path.ReverseRef = nil, nil
	path.SelectForward, path.SelectReverse = true, true
	report, err := s.ReadBackhaulMonitoring(ctx, auto, capture)
	if err != nil || report.Path == nil || report.Path.ForwardSelection == nil || report.Path.ReverseSelection == nil ||
		report.Path.ForwardSource != nil || report.Path.ReverseSource != nil || report.Path.Routes.AtoB.State != "selected" ||
		report.Path.Routes.BtoA.State != "selected" || report.Path.ForwardSelection.SelectedRecentRouteState != "selected" ||
		report.Path.ReverseSelection.SelectedRecentRouteState != "selected" || report.Path.Control.SessionState != "unmeasured" ||
		report.Path.Routes.PayloadState != "unmeasured" || report.Service.State != "failed_attempt" || report.ContinuityState != "unmeasured" {
		t.Fatal("combined selection", report, err)
	}
	rawQuery, err := json.Marshal(map[string]any{"query": auto, "capture": capture})
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	s.Local(5*time.Second).ServeHTTP(w, httptest.NewRequestWithContext(ctx, "POST", "/v1/monitoring/backhaul", bytes.NewReader(rawQuery)))
	var decoded struct {
		Path struct {
			Routes           evidence.PairRouteAssessment
			ForwardSelection struct{ State, SelectedRecentRouteState string }
		}
		Server struct {
			Runtime struct {
				State           string
				ContinuityState string
				RetainedCount   int64
			}
		}
	}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &decoded) != nil || decoded.Path.ForwardSelection.State != "unique_retained" ||
		decoded.Path.ForwardSelection.SelectedRecentRouteState != "selected" || decoded.Path.Routes.AtoB.State != "selected" ||
		decoded.Server.Runtime.State == "" || decoded.Server.Runtime.ContinuityState != "unmeasured" || decoded.Server.Runtime.RetainedCount == 0 {
		t.Fatal("owner-local route selection or existing flattened runtime JSON", w.Code, w.Body.String())
	}
	// One direction can request selection while the reverse preserves an
	// explicitly addressed observation. No implicit selection/fallback.
	path.SelectReverse = false
	path.ReverseRef = q.Path.ReverseRef
	report, err = s.ReadBackhaulMonitoring(ctx, auto, capture)
	if err != nil || report.Path.ForwardSelection == nil || report.Path.ReverseSelection != nil || report.Path.ReverseSource == nil ||
		report.Path.ReverseSource.Query != *q.Path.ReverseRef || report.Path.Routes.BtoA.State != "selected" {
		t.Fatal("mixed exact/selected directions", report, err)
	}
	path.SelectReverse = true
	path.ReverseRef = nil
	path.ForwardRef = q.Path.ForwardRef
	if _, err = s.ReadBackhaulMonitoring(ctx, auto, capture); err == nil {
		t.Fatal("ambiguous selection/exact input accepted")
	}
	path.ForwardRef = nil
	path.Forward = &forward
	if _, err = s.ReadBackhaulMonitoring(ctx, auto, capture); err == nil {
		t.Fatal("ambiguous selection/inline input accepted")
	}
	path.Forward = nil
	// A later incomplete sample beats an older positive even with
	// misleading wall and publication order.
	old := forward
	old.ObservedAt = old.ObservedAt.Add(time.Hour)
	forward.SourceAnchor = poll(a)
	forward.RuntimeOrder.Sequence += 2
	partial := forward
	partial.Reading = nil
	partial.Reason = "effect_in_progress"
	p := publish(a, "partial", partial)
	// Use a previously unoccupied serial position below the new head.
	old.RuntimeOrder.Sequence++
	publish(a, "delayed-old", old)
	got := check(s, want, time.Hour, "unique_retained", p.PayloadSHA256, "unknown")
	if got.CandidateAssessment.Reason != "effect_in_progress" || got.Reason != "serial_acquisition_order" {
		t.Fatal("older positive superseded partial", got)
	}
	// A newer, wrong managed revision must not be filtered from history.
	forward.RuntimeOrder.Sequence++
	mismatch := forward
	fence := want.Fence + 1
	mismatch.Fence = &fence
	p = publish(a, "wrong-fence", mismatch)
	got = check(s, want, time.Hour, "unique_retained", p.PayloadSHA256, "unknown")
	if got.CandidateAssessment.Reason != "observation_identity_unverified" {
		t.Fatal("wrong revision promoted", got)
	}
	forward.RuntimeOrder.Sequence++
	unbound := forward
	unbound.SpecSHA256 = ""
	p = publish(a, "unbound", unbound)
	got = check(s, want, time.Hour, "unique_retained", p.PayloadSHA256, "unknown")
	raw, ok := got.Candidate.Observation.(evidence.ManagedRouteEvidence)
	if !ok || raw.SpecSHA256 != "" || raw.Reason != "" || got.CandidateAssessment.Reason != "route_specification_digest_unqualified" {
		t.Fatal("unbound evidence rewritten or promoted", got)
	}
	forward.RuntimeOrder.Sequence++
	wrongSpec := forward
	wrongSpec.SpecSHA256 = protocol.Digest([]byte("different managed spec"))
	p = publish(a, "wrong-spec", wrongSpec)
	check(s, want, time.Hour, "unique_retained", p.PayloadSHA256, "unknown")
	forward.RuntimeOrder.Sequence++
	p = publish(a, "ready", forward)
	got = check(s, want, time.Hour, "unique_retained", p.PayloadSHA256, "selected")
	// Receipt age is independent; an old source never gets promoted by a recent receipt.
	stale := check(s, want, time.Nanosecond, "unique_retained", p.PayloadSHA256, "unknown")
	if stale.CandidateAssessment.State != "selected" || stale.Candidate.Receipt.State != "recent" {
		t.Fatal("historical state or receipt lost", stale)
	}
	// Exact replay must not change the retained frontier.
	var ack protocol.TelemetryPosition
	if err = a.sync.request(ctx, "POST", "/v1/telemetry", p, &ack); err != nil || ack != p.TelemetryPosition {
		t.Fatal("replay", err)
	}
	replay := check(s, want, time.Hour, "unique_retained", p.PayloadSHA256, "selected")
	if replay.RetainedCount != got.RetainedCount || !replay.Candidate.Reference.ReceivedAt.Equal(got.Candidate.Reference.ReceivedAt) {
		t.Fatal("replay changed selection", replay)
	}
	// Incomparable series cannot be selected by arrival; a strictly later
	// verified poll anchor can establish a unique retained head.
	forward.RuntimeOrder = protocol.RuntimeOrder{Series: "route-head-restart", Sequence: 1}
	publish(a, "overlap", forward)
	check(s, want, time.Hour, "ambiguous_retained", "", "unknown")
	forward.SourceAnchor = poll(a)
	forward.RuntimeOrder.Sequence++
	p = publish(a, "causal", forward)
	check(s, want, time.Hour, "unique_retained", p.PayloadSHA256, "selected")
	// Missing receipt proof for an earlier series keeps an exact positive
	// inspectable, but prohibits a unique retained head claim.
	if _, err = db.Exec(ctx, "UPDATE telemetry_observations SET receipt_clock=NULL WHERE node=$1 AND epoch=$2 AND resource=$3 AND stream=$4", a.id, want.Node.Epoch, want.Resource.Key(), q.Path.ForwardRef.Stream); err != nil {
		t.Fatal(err)
	}
	got = check(s, want, time.Hour, "partial_retained", p.PayloadSHA256, "unknown")
	if got.CandidateAssessment.State != "selected" || got.Candidate.Source.State != "recent" {
		t.Fatal("partial discarded exact candidate", got)
	}
	report, err = s.ReadBackhaulMonitoring(ctx, auto, capture)
	if err != nil || report.Path.Routes.AtoB.State != "unknown" || report.Path.Routes.BtoA.State != "selected" ||
		report.Path.ForwardSelection.State != "partial_retained" || report.Path.ForwardSelection.CandidateAssessment.State != "selected" ||
		report.Service.State != "failed_attempt" || report.ExactPeer == nil {
		t.Fatal("partial route erased independent evidence", report, err)
	}
	// Same-domain Controller reopen retains the original causal proof.
	// A missing earlier receipt still prevents a unique route head.
	reopened, err := controller.Open(ctx, os.Getenv("NODRIX_TEST_PG_DSN"), want.Node.Epoch)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	got = check(reopened, q.Path.Pair.BtoA, time.Hour, "unique_retained", q.Path.ReverseRef.PayloadSHA256, "selected")
	if got.Candidate.Source.State != "recent" || got.CandidateAssessment.State != "selected" {
		t.Fatal("same-domain reopen lost original route proof", got)
	}
	check(reopened, q.Path.Pair.BtoA, time.Nanosecond, "unique_retained", q.Path.ReverseRef.PayloadSHA256, "unknown")
	check(reopened, want, time.Hour, "partial_retained", p.PayloadSHA256, "unknown")
	// Revoked enrollment may retain historical evidence but not recent qualification.
	if _, err = db.Exec(ctx, "UPDATE nodes SET revoked=true WHERE id=$1", b.id); err != nil {
		t.Fatal(err)
	}
	got = check(s, q.Path.Pair.BtoA, time.Hour, "unique_retained", q.Path.ReverseRef.PayloadSHA256, "unknown")
	if _, err = db.Exec(ctx, "UPDATE nodes SET revoked=false WHERE id=$1", b.id); err != nil {
		t.Fatal(err)
	}
	if !got.NodeRevoked || got.SelectedRecentRouteReason != "node_revoked" || got.CandidateAssessment.State != "selected" {
		t.Fatal("revoked node promoted", got)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err = s.ReadRouteSelection(cancelled, want, time.Hour, time.Hour); !errors.Is(err, context.Canceled) {
		t.Fatal("cancellation lost", err)
	}
	// Even an old/unselected corrupted row is an integrity error, not
	// filtered away because its specification or ordinal cannot win.
	original := q.Path.ForwardRef
	var payload []byte
	if err = db.QueryRow(ctx, "SELECT payload FROM telemetry_observations WHERE node=$1 AND epoch=$2 AND stream=$3 AND sequence=$4", a.id, want.Node.Epoch, original.Stream, original.Sequence).Scan(&payload); err != nil {
		t.Fatal(err)
	}
	if _, err = db.Exec(ctx, "UPDATE telemetry_observations SET payload=$5 WHERE node=$1 AND epoch=$2 AND stream=$3 AND sequence=$4", a.id, want.Node.Epoch, original.Stream, original.Sequence, []byte(`{}`)); err != nil {
		t.Fatal(err)
	}
	_, readErr := s.ReadRouteSelection(ctx, want, time.Hour, time.Hour)
	if _, err = db.Exec(ctx, "UPDATE telemetry_observations SET payload=$5 WHERE node=$1 AND epoch=$2 AND stream=$3 AND sequence=$4", a.id, want.Node.Epoch, original.Stream, original.Sequence, payload); err != nil {
		t.Fatal(err)
	}
	if readErr == nil {
		t.Fatal("corrupt old history ignored")
	}
	t.Log("route heads: native capture, serial/delayed/partial/wrong revision, independent source/receipt, replay, causal/ambiguous, restart, revocation, integrity, cancellation PASS")
}
