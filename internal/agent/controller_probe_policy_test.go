package agent

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

// A real Agent scheduler, real HTTP response, durable SQLite spool and
// authenticated PostgreSQL intake. The policy worker consumes the same
// evidence without running probes itself.
func testSampledProbePolicyMTLS(t *testing.T, ctx context.Context, s *controller.Store, b *fixtureNode, cert tls.Certificate, pool *x509.CertPool) {
	t.Helper()
	var status atomic.Int64
	var calls atomic.Int64
	status.Store(http.StatusServiceUnavailable)
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(int(status.Load()))
	}))
	defer target.Close()
	port := uint16(target.Listener.Addr().(*net.TCPAddr).Port)
	def := protocol.ProbeDefinition{Spec: protocol.NativeProbeSpec{ID: "sampled-http", Kind: "http", Layer: "application", Address: "127.0.0.1", Port: port, Path: "/", ExpectedStatus: 200}, Interval: "2ms"}
	selection := &ReachabilitySelection{Probes: []ProbeSchedule{def}}
	b.j.ConfigureProbeControl(selection, true, true)
	sp, err := OpenTelemetrySpool(ctx, filepath.Join(t.TempDir(), "sampled-spool"), b.id, b.j.epoch, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	defer sp.Close()
	no := false
	collector, err := NewTelemetryCollector(b.j, sp, time.Millisecond, time.Second, TelemetrySources{STLLinks: &no})
	if err != nil {
		t.Fatal(err)
	}
	var pos string
	var prev protocol.TelemetryPosition
	collect := func(code int) protocol.TelemetryPosition {
		t.Helper()
		status.Store(int64(code))
		publishFixtureProbeCatalog(t, ctx, b)
		budget, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		for budget.Err() == nil {
			pos, _, _, err = collector.step(budget, pos)
			if err != nil {
				t.Fatal(err)
			}
			pub, err := sp.publication(budget)
			if err != nil {
				t.Fatal(err)
			}
			if pub.Sequence > 0 {
				var v evidence.ProbeEvidence
				if json.Unmarshal(pub.Observation, &v) != nil || v.Spec.ID != def.Spec.ID || v.HTTPStatus != code || v.ConfigurationRevision != def.Digest() || !v.RuntimeOrder.Valid() {
					t.Fatal("unexpected actual scheduled measurement", v)
				}
				prev, err = b.sync.publishTelemetry(budget, sp, prev)
				if err != nil {
					t.Fatal(err)
				}
				return prev
			}
			time.Sleep(time.Millisecond)
		}
		t.Fatal("native scheduled probe did not complete", budget.Err())
		return protocol.TelemetryPosition{}
	}
	p := controller.ProbeHealthPolicy{ID: "sampled-fixture", Revision: "r1", Rule: controller.ProbeHealthRule{
		Selection: controller.ProbeHealthSelection{Node: b.id, ID: def.Spec.ID, Origin: "local", Revision: def.Digest()},
		Freshness: controller.DefaultDiscoveryPolicy(), OpenSamples: 2, RecoverySamples: 2, MaxGap: time.Minute, Severity: "warning",
	}}
	evaluate := func(store *controller.Store, p controller.ProbeHealthPolicy) controller.ProbeHealthEvaluation {
		t.Helper()
		v, err := store.EvaluateProbeHealthPolicy(ctx, p)
		if err != nil || v.Checkpoint.Probe == nil || v.DeliveryEligible || v.EvidenceMode != "sampled_probe_health" {
			t.Fatal("sampled evaluation", v, err)
		}
		return v
	}
	// Verify the actual owner-local API and no prior-head backfill.
	a := collect(503)
	raw, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	s.Local(5*time.Second).ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/v1/monitoring/probe-health/evaluate", bytes.NewReader(raw)))
	var first controller.ProbeHealthEvaluation
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &first) != nil || first.Checkpoint.Probe == nil || first.Checkpoint.Probe.Last.Reference.PayloadSHA256 != a.PayloadSHA256 || first.Checkpoint.Probe.Pending != nil || len(first.Transitions) != 0 || first.DeliveryEligible || !first.Advanced {
		t.Fatal("sampled baseline", w.Code, w.Body.String())
	}
	key := first.DomainKey
	read := func(store *controller.Store, id string, after int64, limit int64) controller.IncidentTimeline {
		t.Helper()
		v, err := store.ReadIncidentTimeline(ctx, controller.IncidentTimelineQuery{PolicyID: id, Revision: p.Revision, DomainKey: key, AfterSequence: after, Limit: limit})
		if err != nil || v.Domain.EvidenceMode != "sampled_probe_health" || v.Domain.DeliveryEligible || v.Domain.Definition.ProbeHealth == nil {
			t.Fatal("sampled timeline", v, err)
		}
		return v
	}
	initialVersion := read(s, p.ID, 0, 10).Domain.Version
	for i := 0; i < 3; i++ {
		if v := evaluate(s, p); v.Advanced || len(v.Transitions) != 0 || v.Checkpoint.Probe.Pending != nil {
			t.Fatal("same observation advanced", v)
		}
	}
	if v := read(s, p.ID, 0, 10); v.Domain.Version != initialVersion {
		t.Fatal("duplicate read wrote checkpoint", v.Domain.Version)
	}
	firstIssue := collect(503)
	secondary := p
	secondary.ID = "sampled-secondary"
	secondary.Rule.OpenSamples = 3
	wrong := p
	wrong.ID = "sampled-wrong-revision"
	wrong.Rule.Selection.Revision = protocol.Digest([]byte("wrong"))
	batch := s.EvaluateProbeHealthPolicies(ctx, []controller.ProbeHealthPolicy{p, secondary, wrong})
	for _, v := range batch {
		if v.Err != nil {
			t.Fatal("batch failed", v.Err)
		}
	}
	v0, v1, v2 := batch[0].Evaluation, batch[1].Evaluation, batch[2].Evaluation
	if !v0.SnapshotAt.Equal(v1.SnapshotAt) || !v0.SnapshotAt.Equal(v2.SnapshotAt) || v0.Checkpoint.Probe.Pending == nil || v0.Checkpoint.Probe.Pending.Samples != 1 || v0.Checkpoint.Probe.Pending.Last.Reference.PayloadSHA256 != firstIssue.PayloadSHA256 || v1.Checkpoint.Probe.Pending != nil || v2.Member.State != "unknown" || v2.Member.Health.RetainedProbe != nil {
		t.Fatal("shared policy evidence or revision", v0.Checkpoint, v1.Checkpoint, v2.Member)
	}
	reopened, err := controller.Open(ctx, os.Getenv("NODRIX_TEST_PG_DSN"), b.j.epoch)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	secondIssue := collect(503)
	result := make(chan controller.ProbeHealthPolicyResult, 2)
	for _, store := range []*controller.Store{s, reopened} {
		go func(store *controller.Store) {
			v, e := store.EvaluateProbeHealthPolicy(ctx, p)
			result <- controller.ProbeHealthPolicyResult{Evaluation: v, Err: e}
		}(store)
	}
	opened := 0
	for i := 0; i < 2; i++ {
		r := <-result
		if r.Err != nil {
			if !errors.Is(r.Err, controller.ErrConflict) {
				t.Fatal("concurrent evaluation", r.Err)
			}
			continue
		}
		for _, ev := range r.Evaluation.Transitions {
			if ev.Event.State != "open" || ev.Sequence != 1 || ev.Event.Probe == nil || ev.Event.Probe.Samples != 2 || ev.Event.Probe.First.Reference.PayloadSHA256 != firstIssue.PayloadSHA256 || ev.Event.Probe.Last.Reference.PayloadSHA256 != secondIssue.PayloadSHA256 {
				t.Fatal("opening evidence", ev)
			}
			opened++
		}
	}
	ledger := read(reopened, p.ID, 0, 10)
	if opened != 1 || len(ledger.Events) != 1 || ledger.Domain.Checkpoint.ActiveID == "" {
		t.Fatal("concurrent opening", opened, ledger)
	}
	id := ledger.Domain.Checkpoint.ActiveID
	changed := p
	changed.Rule.OpenSamples = 4
	if _, err = s.EvaluateProbeHealthPolicy(ctx, changed); !errors.Is(err, controller.ErrConflict) {
		t.Fatal("immutable revision changed", err)
	}
	// An unavailable catalog does not become another issue or a recovery.
	b.j.ConfigureProbeControl(nil, false, false)
	publishFixtureProbeCatalog(t, ctx, b)
	v := evaluate(reopened, p)
	if len(v.Transitions) != 1 || v.Transitions[0].Event.State != "unresolved" || v.Transitions[0].Event.ProbePrevious == nil || v.Checkpoint.ActiveID != id {
		t.Fatal("missing observer", v)
	}
	if v := evaluate(s, p); v.Advanced || len(v.Transitions) != 0 {
		t.Fatal("duplicate unresolved", v)
	}
	b.j.ConfigureProbeControl(selection, true, true)
	publishFixtureProbeCatalog(t, ctx, b)
	v = evaluate(s, p)
	if v.Member.State != "response_issue_observed" || v.Advanced || v.Checkpoint.ActiveState != "unresolved" {
		t.Fatal("old head reconfirmed after unknown", v)
	}
	recoveryA := collect(200)
	v = evaluate(reopened, p)
	if len(v.Transitions) != 0 || v.Checkpoint.ActiveID != id || v.Checkpoint.Probe.Pending == nil || v.Checkpoint.Probe.Pending.Samples != 1 || v.Checkpoint.Probe.Pending.Last.Reference.PayloadSHA256 != recoveryA.PayloadSHA256 {
		t.Fatal("recovery pending", v)
	}
	if v := evaluate(s, p); v.Advanced || v.Checkpoint.Probe.Pending.Samples != 1 {
		t.Fatal("replayed recovery", v)
	}
	recoveryB := collect(200)
	v = evaluate(s, p)
	if len(v.Transitions) != 1 || v.Transitions[0].Event.State != "resolved" || v.Transitions[0].Event.IncidentID != id || v.Transitions[0].Event.Probe.Last.Reference.PayloadSHA256 != recoveryB.PayloadSHA256 || v.Checkpoint.ActiveID != "" {
		t.Fatal("confirmed recovery", v)
	}
	page := read(s, p.ID, 0, 2)
	if len(page.Events) != 2 || page.NextAfterSequence == nil || *page.NextAfterSequence != 2 {
		t.Fatal("timeline pagination", page)
	}
	page = read(reopened, p.ID, 2, 2)
	if len(page.Events) != 1 || page.Events[0].Event.State != "resolved" || page.NextAfterSequence != nil {
		t.Fatal("timeline continuation", page)
	}
	// Exercise the real optional worker with no network acquisitions
	// initiated by the evaluator and observable cancellation.
	workerPolicy := p
	workerPolicy.ID = "sampled-worker"
	workerPolicy.Rule.OpenSamples = 1
	stop, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.RunProbeHealthPoliciesUntil(ctx, stop, []controller.ProbeHealthPolicy{workerPolicy}, 10*time.Millisecond, 2*time.Second)
	}()
	defer func() { cancel(); <-done }()
	await := func(state string) controller.IncidentDomainReport {
		t.Helper()
		budget, finish := context.WithTimeout(ctx, 5*time.Second)
		defer finish()
		for budget.Err() == nil {
			v, e := s.ListIncidentDomains(budget, controller.IncidentBrowseQuery{PolicyID: workerPolicy.ID, Revision: p.Revision, Limit: 1})
			if e != nil {
				t.Fatal(e)
			}
			if len(v.Items) == 1 && v.Items[0].Checkpoint.Probe != nil && v.Items[0].Checkpoint.Probe.State == state {
				return v.Items[0]
			}
			time.Sleep(5 * time.Millisecond)
		}
		t.Fatal("worker did not reach", state, budget.Err())
		return controller.IncidentDomainReport{}
	}
	beforeCalls := calls.Load()
	baseline := await("awaiting_observation")
	time.Sleep(30 * time.Millisecond)
	if calls.Load() != beforeCalls || await("awaiting_observation").Version != baseline.Version {
		t.Fatal("worker reran traffic or rewrote baseline")
	}
	collect(503)
	active := await("condition_confirmed")
	if active.Checkpoint.EventSequence != 1 {
		t.Fatal("worker incident", active)
	}
	cancel()
	select {
	case <-done:
	case <-ctx.Done():
		t.Fatal("worker did not stop")
	}
	collect(200)
	// The stopped worker must not consume the new recovery observation.
	time.Sleep(20 * time.Millisecond)
	if v := read(s, workerPolicy.ID, 0, 10); v.Domain.Version != active.Version || len(v.Events) != 1 {
		t.Fatal("stopped worker advanced", v)
	}
	testAlertingMTLS(t, ctx, s, reopened, p, collect)
	testAlertInvocationIsolation(t, ctx, b, p, collect, cert, pool)
	// Scoped raw pruning must preserve sampled decision history.
	db, err := pgx.Connect(ctx, os.Getenv("NODRIX_TEST_PG_DSN"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close(ctx)
	if _, err = db.Exec(ctx, "DELETE FROM telemetry_observations WHERE node=$1 AND resource=$2", b.id, def.Spec.Resource()); err != nil {
		t.Fatal(err)
	}
	if v := read(reopened, p.ID, 0, 10); len(v.Events) != 3 || v.Events[2].Event.Probe == nil || v.Events[2].Event.Probe.Last.Reference.PayloadSHA256 != recoveryB.PayloadSHA256 {
		t.Fatal("pruned sampled proof lost", v)
	}
	if v := evaluate(s, p); v.Member.State != "unknown" || v.Checkpoint.ActiveID != "" || len(v.Transitions) != 0 {
		t.Fatal("pruning manufactured incident", v)
	}
	// Retired writer cannot create or update sampled policy state.
	func() {
		var writer string
		if err := db.QueryRow(ctx, "SELECT writer_generation FROM controller_identity WHERE singleton").Scan(&writer); err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(ctx, "UPDATE controller_identity SET writer_generation=$1 WHERE singleton", protocol.Digest([]byte("fixture-new-writer"))); err != nil {
			t.Fatal(err)
		}
		defer func() {
			if _, err := db.Exec(ctx, "UPDATE controller_identity SET writer_generation=$1 WHERE singleton", writer); err != nil {
				t.Fatal(err)
			}
		}()
		retired := p
		retired.ID = "sampled-retired"
		if _, err := s.EvaluateProbeHealthPolicy(ctx, retired); !errors.Is(err, controller.ErrConflict) {
			t.Fatal("retired writer evaluated", err)
		}
		var n int
		if err := db.QueryRow(ctx, "SELECT count(*) FROM incident_policy_revisions WHERE policy_id=$1", retired.ID).Scan(&n); err != nil || n != 0 {
			t.Fatal("retired revision persisted", n, err)
		}
	}()
	t.Log("SAMPLED_PROBE_POLICY_MTLS_PASS native HTTP 503/200, baseline/replay, shared policy snapshot, concurrent durable opening, unknown observer, exact recovery, worker cancellation, pruning and writer fence")
}
