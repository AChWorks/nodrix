package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"net/url"
	"os"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

// Actual authenticated intake, durable PostgreSQL state and independent
// management; native STL counters here are deterministic test fixtures.
func testDurableIncidentHistory(t *testing.T, ctx context.Context, s *controller.Store, b *fixtureNode) {
	t.Helper()
	dsn := os.Getenv("NODRIX_TEST_PG_DSN")
	db, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close(ctx)
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := db.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	const ns = int64(time.Second)
	q := controller.CounterHistoryQuery{Node: b.id, Resource: "stl:lnk_77777777777777777777777777777777", Range: evidence.CounterRange{BootID: "incident-boot", NetworkNamespace: "net:[77]", FromNS: 0, UntilNS: 100 * ns}}
	metric := evidence.CounterMetric{Direction: "ingress", Counter: "bytes"}
	p := controller.IncidentPolicy{ID: "durable-fixture", Revision: "r1", Threshold: evidence.ThresholdPolicy{Direction: "high", Trigger: 50, Recover: 20, OpenFor: 6 * time.Second, RecoverFor: 4 * time.Second, Severity: "fixture"}}
	ptr := func(v uint64) *uint64 { return &v }
	sample := func(seq uint64, start int64, value uint64, series string) evidence.ManagedLinkEvidence {
		fence := int64(5)
		wall := time.Unix(200-int64(seq), 123456789).UTC()
		return evidence.ManagedLinkEvidence{Node: b.id, Epoch: "epoch-a", Resource: q.Resource, Fence: &fence, Backend: "gre",
			Local: "192.0.2.1/30", Peer: "192.0.2.2", StartedAt: wall, ObservedAt: wall.Add(time.Millisecond), SpecSHA256: protocol.Digest([]byte("incident-spec")),
			CounterSeries: series, CounterSequence: seq, BootID: q.Range.BootID, NetworkNamespace: q.Range.NetworkNamespace,
			CounterWindow: &evidence.BootTimeWindow{StartNS: start, EndNS: start + ns}, LocalState: "verified", PeerState: "unmeasured",
			Reading: &engine.NativeLinkReading{Source: engine.LinuxStats64Source, ArtifactSHA256: protocol.Digest([]byte("artifact")), Interface: "fixture", IfIndex: 5, Ingress: engine.DirectionCounters{Bytes: ptr(value)}, Egress: engine.DirectionCounters{Bytes: ptr(0)}}}
	}
	publish := func(stream string, seq int64, v evidence.ManagedLinkEvidence) protocol.TelemetryPublication {
		t.Helper()
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		pub := protocol.TelemetryPublication{TelemetryPosition: protocol.TelemetryPosition{Version: protocol.Version, Node: b.id, Epoch: "epoch-a", Stream: stream, Sequence: seq, LastSequence: seq, PayloadSHA256: protocol.Digest(raw)}, Observation: raw}
		var ack protocol.TelemetryPosition
		if err = b.sync.request(ctx, "POST", "/v1/telemetry", pub, &ack); err != nil || ack != pub.TelemetryPosition {
			t.Fatal("fixture publication", ack, err)
		}
		return pub
	}
	reconcile := func(store *controller.Store) controller.IncidentReconciliation {
		t.Helper()
		v, err := store.ReconcileLinkIncidents(ctx, p, q, metric, time.Minute)
		if err != nil || v.SourceFreshness != "unknown" {
			t.Fatal("incident reconciliation", v, err)
		}
		return v
	}
	// Escaped NUL is legal in the retained JSON source. It must not be
	// silently normalized, rejected by a JSONB storage accident or aliased.
	series := "incident-native\x00series"
	p1 := publish("incident-a", 1, sample(1, 0, 0, series))
	publish("incident-a", 2, sample(2, 4*ns, 400, series))
	first := reconcile(s)
	if first.Checkpoint.Pending == nil || first.Checkpoint.Pending.Intervals != 1 || len(first.Transitions) != 0 || first.Coverage != "unobserved_tail" {
		t.Fatal("opening prematurely", first)
	}
	reopened, err := controller.Open(ctx, dsn, "epoch-a")
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	exec(`CREATE FUNCTION fixture_incident_durable() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN IF current_setting('synchronous_commit')='off' THEN RAISE EXCEPTION 'incident write not durable'; END IF; RETURN NEW; END $$;
CREATE TRIGGER fixture_incident_durable BEFORE INSERT ON incident_transitions FOR EACH ROW EXECUTE FUNCTION fixture_incident_durable()`)
	p3 := publish("incident-b", 1, sample(3, 8*ns, 800, series))
	q.Range.UntilNS = 9 * ns
	opened := reconcile(reopened)
	if len(opened.Transitions) != 1 {
		t.Fatal("opening not durable", opened)
	}
	event := opened.Transitions[0]
	id, key := event.IncidentID, opened.DomainKey
	if event.State != "open" || event.Sequence != 1 || event.EvidenceMode != "historical" || event.Run == nil ||
		event.Run.Intervals != 2 || event.Run.First.NativeSeries != series || event.Run.First.Reference.PayloadSHA256 != p1.PayloadSHA256 ||
		event.Run.Last.Reference.PayloadSHA256 != p3.PayloadSHA256 || !protocol.ValidDigest(event.Run.ChainSHA256) ||
		opened.LastProcessedReceipt.State != "recent" {
		t.Fatal("opening proof", opened)
	}
	read := func(after int64, n int) []controller.IncidentTransition {
		t.Helper()
		v, err := reopened.ReadIncidentTransitions(ctx, p.ID, p.Revision, key, after, n)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	rows := read(0, 1)
	if len(rows) != 1 || rows[0].IncidentID != id || rows[0].Run.ChainSHA256 != event.Run.ChainSHA256 || !rows[0].Run.Last.Same(event.Run.Last) {
		t.Fatal("ledger readback", rows)
	}
	retry := reconcile(s)
	if len(retry.Transitions) != 0 || retry.Checkpoint.ActiveID != id || retry.ReplayedOrOlder != 2 {
		t.Fatal("duplicate opening", retry)
	}
	changed := p
	changed.Threshold.Trigger = 60
	if _, err = s.ReconcileLinkIncidents(ctx, changed, q, metric, time.Minute); !errors.Is(err, controller.ErrConflict) {
		t.Fatal("revision redefined", err)
	}
	q.Range.UntilNS = 5 * ns
	var oldVersion, newVersion int64
	if err := db.QueryRow(ctx, "SELECT version FROM incident_domains WHERE policy_id=$1 AND revision=$2 AND domain_key=$3", p.ID, p.Revision, key).Scan(&oldVersion); err != nil {
		t.Fatal(err)
	}
	// A definitively obsolete request must not access retained history.
	// Holding this fixture-only table lock makes any such scan block.
	func() {
		hold, err := db.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer hold.Rollback(ctx)
		if _, err = hold.Exec(ctx, "LOCK TABLE telemetry_observations IN ACCESS EXCLUSIVE MODE"); err != nil {
			t.Fatal(err)
		}
		short, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		v, err := s.ReconcileLinkIncidents(short, p, q, metric, time.Minute)
		if err != nil || v.Coverage != "horizon_behind_checkpoint" || v.AnchorStatus != "not_reconciled" ||
			v.Checkpoint.ActiveID != id || len(v.Transitions) != 0 || v.Processed != 0 || v.SourceFreshness != "unknown" ||
			!v.LastProcessedReceipt.ReceivedAt.Equal(opened.LastProcessedReceipt.ReceivedAt) ||
			!v.LastProcessedReceipt.EvaluatedAt.Equal(v.SnapshotAt) || v.SnapshotAt.Before(opened.SnapshotAt) {
			t.Fatal("obsolete request read history or changed contract", v, err)
		}
		bad := metric
		bad.Counter = "drops"
		if _, err := s.ReconcileLinkIncidents(short, p, q, bad, time.Minute); err == nil {
			t.Fatal("invalid metric bypassed validation")
		}
		if _, err := s.ReconcileLinkIncidents(short, changed, q, metric, time.Minute); !errors.Is(err, controller.ErrConflict) {
			t.Fatal("obsolete revision redefined", err)
		}
	}()
	if err := db.QueryRow(ctx, "SELECT version FROM incident_domains WHERE policy_id=$1 AND revision=$2 AND domain_key=$3", p.ID, p.Revision, key).Scan(&newVersion); err != nil || newVersion != oldVersion {
		t.Fatal("obsolete checkpoint advanced", oldVersion, newVersion, err)
	}
	// Mixed obsolete and active requests share the successful snapshot,
	// but only the active request may advance its own policy.
	newPolicy := p
	newPolicy.ID = "incident-short-mixed"
	mixedHorizon := s.ReconcileLinkIncidentBatch(ctx, q, []controller.IncidentRequest[evidence.CounterMetric]{
		{Policy: p, Metric: metric, ReceiptMaxAge: time.Minute},
		{Policy: newPolicy, Metric: metric, ReceiptMaxAge: time.Minute},
	})
	if len(mixedHorizon) != 2 || mixedHorizon[0].Err != nil || mixedHorizon[1].Err != nil ||
		mixedHorizon[0].Reconciliation.Coverage != "horizon_behind_checkpoint" ||
		mixedHorizon[1].Reconciliation.Processed != 1 ||
		!mixedHorizon[0].Reconciliation.SnapshotAt.Equal(mixedHorizon[1].Reconciliation.SnapshotAt) {
		t.Fatal("mixed horizon batch", mixedHorizon)
	}
	if err := db.QueryRow(ctx, "SELECT version FROM incident_domains WHERE policy_id=$1 AND revision=$2 AND domain_key=$3", p.ID, p.Revision, key).Scan(&newVersion); err != nil || newVersion != oldVersion {
		t.Fatal("mixed batch advanced obsolete checkpoint", oldVersion, newVersion, err)
	}
	// A shared retained-read integrity failure affects active requests
	// only; an obsolete result explicitly attests no raw-history integrity.
	badDigest := protocol.Digest([]byte("fixture-corrupt-digest"))
	exec("UPDATE telemetry_observations SET payload_sha256=$1 WHERE node=$2 AND epoch=$3 AND stream=$4 AND sequence=$5", badDigest, b.id, "epoch-a", p1.Stream, p1.Sequence)
	broken := s.ReconcileLinkIncidentBatch(ctx, q, []controller.IncidentRequest[evidence.CounterMetric]{
		{Policy: p, Metric: metric, ReceiptMaxAge: time.Minute},
		{Policy: newPolicy, Metric: metric, ReceiptMaxAge: time.Minute},
	})
	exec("UPDATE telemetry_observations SET payload_sha256=$1 WHERE node=$2 AND epoch=$3 AND stream=$4 AND sequence=$5", p1.PayloadSHA256, b.id, "epoch-a", p1.Stream, p1.Sequence)
	if len(broken) != 2 || broken[0].Err != nil || broken[0].Reconciliation.AnchorStatus != "not_reconciled" ||
		broken[0].Reconciliation.Coverage != "horizon_behind_checkpoint" || broken[1].Err == nil {
		t.Fatal("shared integrity failure or obsolete fallback", broken)
	}
	// Initial request ended at 100s, but processing reached 5s;
	// the shorter 9s horizon above was allowed to open the incident.
	// Equal-horizon late contradiction is exercised below.
	t.Log("watermark-relative shorter-forward/equal/obsolete semantics and lock-independent obsolete read PASS")
	q.Range.UntilNS = 9 * ns
	// Age only this fixture's prefix. Real retention keeps the exact
	// anchor and the independent incident decision.
	exec("UPDATE telemetry_observations SET received_at=$1 WHERE node=$2 AND epoch=$3 AND stream='incident-a'", time.Unix(10, 0), b.id, "epoch-a")
	if n, err := s.PruneTelemetryBatch(ctx, time.Unix(11, 0), 10); err != nil || n != 2 {
		t.Fatal("fixture prune", n, err)
	}
	if v := reconcile(s); v.AnchorStatus != "prefix_not_retained" || v.Coverage != "anchor_only_prefix_not_retained" || v.Checkpoint.ActiveID != id || len(v.Transitions) != 0 {
		t.Fatal("retained anchor", v)
	}
	publish("incident-b", 2, sample(4, 12*ns, 800, series))
	q.Range.UntilNS = 13 * ns
	if v := reconcile(s); v.Checkpoint.Pending == nil || v.Checkpoint.Pending.Condition != "clear" || len(v.Transitions) != 0 {
		t.Fatal("premature recovery", v)
	}
	p5 := publish("incident-b", 3, sample(5, 16*ns, 800, series))
	q.Range.UntilNS = 17 * ns
	exec(`CREATE FUNCTION fixture_incident_fail() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN RAISE EXCEPTION 'fixture checkpoint failure'; END $$;
CREATE TRIGGER fixture_incident_fail BEFORE UPDATE ON incident_domains FOR EACH ROW
WHEN (NEW.policy_id='durable-fixture' AND NEW.revision='r1') EXECUTE FUNCTION fixture_incident_fail()`)
	if _, err = s.ReconcileLinkIncidents(ctx, p, q, metric, time.Minute); err == nil {
		t.Fatal("fault did not roll back")
	}
	if len(read(0, 10)) != 1 {
		t.Fatal("transition survived failed checkpoint")
	}
	exec("DROP TRIGGER fixture_incident_fail ON incident_domains; DROP FUNCTION fixture_incident_fail()")

	// Two reconcilers derive from the same version. Freeze their commits
	// on the exact checkpoint and verify unrelated management progress.
	hold, err := db.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer hold.Rollback(ctx)
	if _, err = hold.Exec(ctx, "SELECT version FROM incident_domains WHERE policy_id=$1 AND revision=$2 AND domain_key=$3 FOR UPDATE", p.ID, p.Revision, key); err != nil {
		t.Fatal(err)
	}
	var launched time.Time
	if err = hold.QueryRow(ctx, "SELECT clock_timestamp()").Scan(&launched); err != nil {
		t.Fatal(err)
	}
	type result struct {
		v   controller.IncidentReconciliation
		err error
	}
	done := make(chan result, 2)
	for _, store := range []*controller.Store{s, reopened} {
		go func(store *controller.Store) {
			v, e := store.ReconcileLinkIncidents(ctx, p, q, metric, time.Minute)
			done <- result{v, e}
		}(store)
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		if _, err = hold.Exec(ctx, "SELECT pg_stat_clear_snapshot()"); err != nil {
			t.Fatal(err)
		}
		var waiting int
		if err = hold.QueryRow(ctx, `SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() AND pid<>pg_backend_pid() AND wait_event_type='Lock' AND query_start >= $1 AND query LIKE 'SELECT version,origin_ns FROM incident_domains%'`, launched).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting == 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("concurrent incident commits did not reach checkpoint lock", waiting)
		}
		time.Sleep(5 * time.Millisecond)
	}
	cmd := b.command("incidents-held-management", "inspect", 0)
	if err = s.Enqueue(ctx, cmd, cmd.Actor); err != nil {
		t.Fatal(err)
	}
	if err = b.sync.cycle(ctx); err != nil {
		t.Fatal(err)
	}
	if job, err := s.Job(ctx, cmd.ID); err != nil || job.State != "verified" || job.Receipt == nil {
		t.Fatal("management blocked", job, err)
	}
	if err = hold.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	var success, conflicts int
	for i := 0; i < 2; i++ {
		r := <-done
		if errors.Is(r.err, controller.ErrConflict) {
			conflicts++
			continue
		}
		if r.err != nil || len(r.v.Transitions) != 1 {
			t.Fatal("concurrent reconciliation", r)
		}
		e := r.v.Transitions[0]
		if e.State != "resolved" || e.IncidentID != id || e.Sequence != 2 || e.Run == nil || e.Run.Last.Reference.PayloadSHA256 != p5.PayloadSHA256 {
			t.Fatal("recovery proof", e)
		}
		success++
	}
	if success != 1 || conflicts != 1 || len(reconcile(s).Transitions) != 0 {
		t.Fatal("concurrent checkpoint", success, conflicts)
	}
	publish("incident-b", 4, sample(6, 20*ns, 1200, series))
	dup := sample(7, 24*ns, 1600, series)
	publish("incident-b", 5, dup)
	q.Range.UntilNS = 25 * ns
	second := reconcile(s)
	if len(second.Transitions) != 1 || second.Transitions[0].State != "open" || second.Checkpoint.ActiveID == id {
		t.Fatal("second incident", second)
	}
	id2 := second.Checkpoint.ActiveID
	publish("incident-c", 1, dup)
	ambiguous := reconcile(s)
	if len(ambiguous.Transitions) != 1 || ambiguous.Transitions[0].State != "unresolved" || ambiguous.Transitions[0].IncidentID != id2 || ambiguous.Checkpoint.ActiveID != "" {
		t.Fatal("ambiguity mistaken for recovery", ambiguous)
	}
	publish("incident-c", 2, sample(1, 28*ns, 0, "new-run"))
	publish("incident-c", 3, sample(2, 32*ns, 0, "new-run"))
	q.Range.UntilNS = 33 * ns
	if v := reconcile(s); len(v.Transitions) != 0 || v.Checkpoint.ActiveID != "" {
		t.Fatal("unrelated clear resolved prior incident", v)
	}
	if v := read(1, 2); len(v) != 2 || v[0].Sequence != 2 || v[1].Sequence != 3 {
		t.Fatal("keyset pagination", v)
	}
	if v := read(3, 10); len(v) != 1 || v[0].State != "unresolved" {
		t.Fatal("unresolved ledger", v)
	}
	// Exercise the actual owner-local consumer after native history pruning,
	// multiple transitions and concurrent durable reconciliation.
	handler := reopened.Local(time.Second * 5)
	call := func(method, path string, body any) *httptest.ResponseRecorder {
		t.Helper()
		raw, _ := json.Marshal(body)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest(method, path, bytes.NewReader(raw)))
		return w
	}
	browse := url.Values{"node": {b.id}, "resource": {q.Resource}, "policy": {p.ID}, "limit": {"1"}}
	w := call("GET", "/v1/monitoring/incidents?"+browse.Encode(), nil)
	var domains controller.BrowsePage[controller.IncidentDomainReport]
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &domains) != nil || len(domains.Items) != 1 || domains.Items[0].DomainKey != key || domains.Items[0].Checkpoint.EventSequence != 4 || domains.Items[0].DeliveryEligible || domains.Items[0].EvidenceMode != "historical" {
		t.Fatal("incident browse", w.Code, w.Body.String())
	}
	params := url.Values{"policy": {p.ID}, "revision": {p.Revision}, "domain": {key}, "limit": {"2"}}
	w = call("GET", "/v1/monitoring/incident-transitions?"+params.Encode(), nil)
	var page controller.IncidentTimeline
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &page) != nil || len(page.Events) != 2 || page.Events[0].Sequence != 1 || page.Events[1].Sequence != 2 || page.NextAfterSequence == nil || *page.NextAfterSequence != 2 {
		t.Fatal("incident page", w.Code, w.Body.String())
	}
	params.Set("after_sequence", "2")
	w = call("GET", "/v1/monitoring/incident-transitions?"+params.Encode(), nil)
	page = controller.IncidentTimeline{}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &page) != nil || len(page.Events) != 2 || page.Events[0].Sequence != 3 || page.Events[1].Sequence != 4 || page.NextAfterSequence != nil {
		t.Fatal("incident continuation", w.Code, w.Body.String())
	}
	w = call("POST", "/v1/monitoring/incidents/reconcile", controller.IncidentEvaluationRequest{Policy: p, Link: &q, LinkMetric: &metric, ReceiptMaxAge: time.Minute})
	var evaluated controller.IncidentEvaluationResult
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &evaluated) != nil || evaluated.DomainKey != key || len(evaluated.Transitions) != 0 || evaluated.Checkpoint.EventSequence != 4 {
		t.Fatal("incident reconcile API replay", w.Code, w.Body.String())
	}
	// A fixture-only generation change simulates retirement between
	// evaluation and persistence without touching any installed writer.
	func() {
		var writer string
		if err := db.QueryRow(ctx, "SELECT writer_generation FROM controller_identity WHERE singleton").Scan(&writer); err != nil {
			t.Fatal(err)
		}
		exec("UPDATE controller_identity SET writer_generation=$1 WHERE singleton", protocol.Digest([]byte("fixture-replacement-writer")))
		defer exec("UPDATE controller_identity SET writer_generation=$1 WHERE singleton", writer)
		retiredPolicy := p
		retiredPolicy.ID = "retired-writer-fixture"
		if _, err := reopened.ReconcileLinkIncidents(ctx, retiredPolicy, q, metric, time.Minute); !errors.Is(err, controller.ErrConflict) {
			t.Fatal("retired writer reconciled incident", err)
		}
		var count int
		if err := db.QueryRow(ctx, "SELECT count(*) FROM incident_policy_revisions WHERE policy_id=$1", retiredPolicy.ID).Scan(&count); err != nil || count != 0 {
			t.Fatal("retired writer persisted revision", count, err)
		}
		if got := read(0, 10); len(got) != 4 {
			t.Fatal("retired writer changed retained history", got)
		}
	}()
	t.Log("INCIDENT_RETIRED_WRITER_PASS no new revision, retained timeline preserved")
	t.Log("INCIDENT_OWNER_API_PASS historical exact scope, transition pagination, pruning, replay without delivery")
	exec("DROP TRIGGER fixture_incident_durable ON incident_transitions; DROP FUNCTION fixture_incident_durable()")
	t.Log("durable incidents: real mTLS intake, retained proof, restart, revision identity, replay, retention, atomic rollback, synchronous commit, competing checkpoints, independent management, ambiguity and recovery PASS")

	// Representative retained history: synthetic bytes inserted as a
	// database fixture (not an mTLS throughput claim), real query and
	// analysis, first persistence and replay on the same history.
	q.Resource = "stl:lnk_66666666666666666666666666666666"
	const intervals = 10000
	q.Range.UntilNS = (4*intervals + 1) * ns
	p.ID = "incident-long-history"
	exec("INSERT INTO telemetry_streams(node,epoch,stream,last_sequence,accepted_sequence) VALUES($1,$2,$3,$4,$4)", b.id, "epoch-a", "incident-volume", intervals+1)
	received := time.Now().UTC()
	n, err := db.CopyFrom(ctx, pgx.Identifier{"telemetry_observations"}, []string{"node", "epoch", "stream", "sequence", "resource", "started_at", "observed_at", "received_at", "payload", "payload_sha256"}, pgx.CopyFromSlice(intervals+1, func(i int) ([]any, error) {
		v := sample(uint64(i+1), int64(i)*4*ns, uint64(i)*400, "long-native")
		raw, e := json.Marshal(v)
		return []any{b.id, "epoch-a", "incident-volume", i + 1, q.Resource, v.StartedAt, v.ObservedAt, received, raw, protocol.Digest(raw)}, e
	}))
	if err != nil || n != intervals+1 {
		t.Fatal("volume fixture", n, err)
	}
	start := time.Now()
	h, err := s.ReadCounterHistory(ctx, q)
	if err != nil {
		t.Fatal(err)
	}
	retro, err := h.EvaluateIntervalThreshold(ctx, metric, p.Threshold)
	if err != nil || len(retro.Timeline.Episodes) != 1 {
		t.Fatal("retrospective volume", err)
	}
	baseline := time.Since(start)
	start = time.Now()
	large := reconcile(s)
	initial := time.Since(start)
	start = time.Now()
	repeat := reconcile(s)
	replay := time.Since(start)
	if large.Processed != intervals || len(large.Transitions) != 1 || repeat.ReplayedOrOlder != intervals || len(repeat.Transitions) != 0 {
		t.Fatal("volume reconciliation", large.Processed, repeat.ReplayedOrOlder)
	}
	var checkpointBytes, eventBytes, count, rawCount int
	if err = db.QueryRow(ctx, `SELECT octet_length(d.checkpoint),octet_length(e.event),(SELECT count(*) FROM incident_transitions WHERE policy_id=$1),(SELECT count(*) FROM telemetry_observations WHERE node=$3 AND resource=$4) FROM incident_domains d JOIN incident_transitions e USING(policy_id,revision,domain_key) WHERE d.policy_id=$1 AND d.domain_key=$2`, p.ID, large.DomainKey, b.id, q.Resource).Scan(&checkpointBytes, &eventBytes, &count, &rawCount); err != nil || count != 1 || rawCount != intervals+1 {
		t.Fatal("volume storage", err, count, rawCount)
	}
	// Reuse one sealed source for independently committed policies.
	// A failed policy and a competing duplicate do not undo successes.
	other := p
	other.ID = "incident-long-clear"
	other.Threshold.Trigger, other.Threshold.Recover = 200, 150
	egress := p
	egress.ID = "incident-long-egress"
	egress.Threshold.Trigger, egress.Threshold.Recover = 0, 0
	reqs := []controller.IncidentRequest[evidence.CounterMetric]{
		{Policy: p, Metric: metric, ReceiptMaxAge: time.Minute},
		{Policy: other, Metric: metric, ReceiptMaxAge: time.Hour},
		{Policy: egress, Metric: evidence.CounterMetric{Direction: "egress", Counter: "bytes"}, ReceiptMaxAge: time.Minute},
	}
	invalid := reqs[0]
	invalid.Metric.Counter = "drops"
	failing := reqs[0]
	failing.Policy.ID = "incident-long-fail"
	exec(`CREATE FUNCTION fixture_batch_fail() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN IF NEW.policy_id='incident-long-fail' THEN RAISE EXCEPTION 'fixture batch checkpoint failure'; END IF; RETURN NEW; END $$;
CREATE TRIGGER fixture_batch_fail BEFORE UPDATE ON incident_domains FOR EACH ROW EXECUTE FUNCTION fixture_batch_fail()`)
	mixed := append(append([]controller.IncidentRequest[evidence.CounterMetric]{}, reqs[:1]...), failing, invalid)
	mixed = append(mixed, reqs[1:]...)
	mixed = append(mixed, reqs[0])
	firstBatch := s.ReconcileLinkIncidentBatch(ctx, q, mixed)
	if len(firstBatch) != 6 || firstBatch[0].Err != nil || firstBatch[1].Err == nil || firstBatch[2].Err == nil ||
		firstBatch[3].Err != nil || firstBatch[4].Err != nil || !errors.Is(firstBatch[5].Err, controller.ErrConflict) {
		t.Fatal("independent batch outcomes", firstBatch)
	}
	var failedCount int
	if err := db.QueryRow(ctx, "SELECT count(*) FROM incident_domains WHERE policy_id='incident-long-fail'").Scan(&failedCount); err != nil || failedCount != 0 {
		t.Fatal("failed batch item partially committed", failedCount, err)
	}
	exec("DROP TRIGGER fixture_batch_fail ON incident_domains; DROP FUNCTION fixture_batch_fail()")
	if v := firstBatch[0].Reconciliation; len(v.Transitions) != 0 || v.Checkpoint.ActiveID != large.Checkpoint.ActiveID {
		t.Fatal("batch replay", v)
	}
	if v := firstBatch[3].Reconciliation; len(v.Transitions) != 0 || v.Checkpoint.ActiveID != "" || v.Processed != intervals {
		t.Fatal("batch independent clear policy", v)
	}
	if v := firstBatch[4].Reconciliation; len(v.Transitions) != 1 || v.Processed != intervals || v.Transitions[0].Run == nil {
		t.Fatal("batch independent egress policy", v)
	}
	for _, idx := range []int{0, 3, 4} {
		if v := firstBatch[idx].Reconciliation; !v.SnapshotAt.Equal(firstBatch[0].Reconciliation.SnapshotAt) || v.SourceFreshness != "unknown" {
			t.Fatal("batch did not bind one snapshot clock", v)
		}
	}
	start = time.Now()
	singles := make([]controller.IncidentReconciliation, len(reqs))
	for i, r := range reqs {
		singles[i], err = s.ReconcileLinkIncidents(ctx, r.Policy, q, r.Metric, r.ReceiptMaxAge)
		if err != nil {
			t.Fatal(err)
		}
	}
	sequential := time.Since(start)
	start = time.Now()
	batch := s.ReconcileLinkIncidentBatch(ctx, q, reqs)
	batched := time.Since(start)
	for i, v := range batch {
		single := singles[i]
		if v.Err != nil || len(v.Reconciliation.Transitions) != 0 || v.Reconciliation.DomainKey != single.DomainKey ||
			v.Reconciliation.ReplayedOrOlder != intervals || v.Reconciliation.Checkpoint.ActiveID != single.Checkpoint.ActiveID ||
			v.Reconciliation.Checkpoint.EventSequence != single.Checkpoint.EventSequence ||
			!v.Reconciliation.Checkpoint.Last.To.Same(single.Checkpoint.Last.To) ||
			v.Reconciliation.LastProcessedReceipt.MaxAge != reqs[i].ReceiptMaxAge ||
			!v.Reconciliation.SnapshotAt.Equal(batch[0].Reconciliation.SnapshotAt) {
			t.Fatal("batch equivalent replay", i, v)
		}
	}
	t.Logf("retained multi-policy replay %d policies x %d intervals: separate=%s shared=%s; exact policy state, partial failure, conflict and common snapshot PASS", len(reqs), intervals, sequential, batched)
	t.Logf("retained volume %d intervals: retrospective=%s first-durable=%s replay=%s checkpoint=%dB event=%dB event-count=%d raw-count=%d", intervals, baseline, initial, replay, checkpointBytes, eventBytes, count, rawCount)
}
