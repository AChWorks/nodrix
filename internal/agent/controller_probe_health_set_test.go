package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// Actual separately authenticated Agent identities and native scheduled
// observations; all sockets are fixture-local, not WAN or independent
// physical failure domains. The same application returns different
// responses based on the actual bound source address.
func testConfiguredProbeHealthSet(t *testing.T, ctx context.Context, s *controller.Store, a, b *fixtureNode) {
	t.Helper()
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, _, err := net.SplitHostPort(r.RemoteAddr)
		if err != nil || host != "127.0.0.1" {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()
	u, err := url.Parse(target.URL)
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.ParseUint(u.Port(), 10, 16)
	if err != nil {
		t.Fatal(err)
	}
	service := protocol.ProbeObjectRef{ID: "fixture-service", Revision: "revision-a"}
	missingDep := protocol.ProbeDependency{Node: b.id, Epoch: b.j.epoch, Resource: "route:fixture-missing", Fence: 0, SpecSHA256: protocol.Digest([]byte("fixture-missing"))}
	makeDef := func(id, bind, kind, layer string) protocol.ProbeDefinition {
		spec := protocol.NativeProbeSpec{ID: id, TargetID: "fixture-endpoint", Kind: kind, Layer: layer, Address: u.Hostname(), Port: uint16(port), BindAddress: bind, Service: &service}
		spec.SourceLocation = protocol.ProbeLocation{Group: "fixture-" + bind}
		if kind == "http" {
			spec.ExpectedStatus = 200
			spec.Path = "/"
		}
		return protocol.ProbeDefinition{Spec: spec, Interval: "1h"}
	}
	httpA := makeDef("app", "127.0.0.1", "http", "application")
	httpB := makeDef("app", "127.0.0.2", "http", "application")
	tcpB := makeDef("tcp", "127.0.0.2", "tcp", "endpoint")
	missing := makeDef("missing-dependency", "127.0.0.1", "http", "application")
	missing.Spec.Dependency = &missingDep
	paused := makeDef("paused", "127.0.0.1", "http", "application")
	paused.Paused = true
	// Same target/test and source node, distinct configurations: do not
	// count a second probe on that node as a second independent source.
	sameNode := makeDef("same-node", "127.0.0.1", "http", "application")
	otherService := makeDef("other-service", "127.0.0.1", "http", "application")
	otherRef := service
	otherRef.Revision = "revision-b"
	otherService.Spec.Service = &otherRef
	stale := makeDef("stale", "127.0.0.1", "http", "application")
	sel := func(n *fixtureNode, d protocol.ProbeDefinition) controller.ProbeHealthSelection {
		return controller.ProbeHealthSelection{Node: n.id, ID: d.Spec.ID, Origin: "local", Revision: d.Digest()}
	}
	acksA := measureConfiguredProbeFixture(t, ctx, a, []ProbeSchedule{httpA, missing, paused, sameNode, otherService, stale}, 5)
	acksB := measureConfiguredProbeFixture(t, ctx, b, []ProbeSchedule{httpB, tcpB}, 2)
	// Select the old configuration, after a same-spec schedule change.
	changed := stale.Clone()
	changed.Interval = "2h"
	a.j.ConfigureProbeControl(&ReachabilitySelection{Probes: []ProbeSchedule{httpA, missing, paused, sameNode, otherService, changed}}, true, true)
	publishFixtureProbeCatalog(t, ctx, a)
	q := controller.ProbeHealthSetQuery{Service: &service, Selections: []controller.ProbeHealthSelection{
		sel(a, httpA), sel(b, httpB), sel(b, tcpB), sel(a, missing), sel(a, paused), sel(a, sameNode), sel(a, otherService), sel(a, stale),
		{Node: "missing-fixture-node", ID: "app", Origin: "local", Revision: httpA.Digest()},
	}}
	read := func(q controller.ProbeHealthSetQuery) controller.ProbeHealthSetReport {
		t.Helper()
		raw, err := json.Marshal(q)
		if err != nil {
			t.Fatal(err)
		}
		w := httptest.NewRecorder()
		s.Local(5*time.Second).ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/v1/monitoring/probe-health-set", bytes.NewReader(raw)))
		var v controller.ProbeHealthSetReport
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &v) != nil {
			t.Fatal("health set response", w.Code, w.Body.String())
		}
		return v
	}
	got := read(q)
	if len(got.Members) != len(q.Selections) || len(got.Groups) != 2 || got.Coverage != "partial" || got.Ungrouped != 3 || got.Counts.Selected != 9 || got.Counts.ResponseObserved != 3 || got.Counts.ResponseIssueObserved != 1 || got.Counts.Unknown != 5 || got.ContinuityState != "unmeasured" {
		t.Fatal("health set counts", got.Counts, got.Coverage, got.Ungrouped, got.Groups)
	}
	g := got.Groups[0]
	if g.Target.Layer != "application" || g.Target.Kind != "http" || g.Pattern != "mixed_observed_outcomes" || g.SelectedNodes != 2 || g.ObservedNodes != 2 || g.Counts.Selected != 5 || g.Counts.Unknown != 2 || g.Coverage != "partial" || g.NextCheck != "compare_source_context_and_retest" {
		t.Fatal("application group", g)
	}
	if g := got.Groups[1]; g.Target.Kind != "tcp" || g.Target.Layer != "endpoint" || g.Pattern != "responses_observed" || g.Coverage != "complete_selected_observations" {
		t.Fatal("endpoint group", g)
	}
	for i, m := range got.Members {
		if m.Selection != q.Selections[i] || !m.Health.AsOf.Equal(got.AsOf) || !m.Health.Management.EvaluatedAt.Equal(got.AsOf) {
			t.Fatal("member scope/snapshot", i, m)
		}
	}
	if got.Members[0].Health.RetainedProbe.Reference.PayloadSHA256 != acksA["app"].PayloadSHA256 || got.Members[1].Health.RetainedProbe.Reference.PayloadSHA256 != acksB["app"].PayloadSHA256 || got.Members[1].Finding.Code != "probe_http_issue" || got.Members[1].Health.RetainedProbe.Observation.HTTPStatus != 503 || !got.Members[1].Health.RetainedProbe.Observation.Connected {
		t.Fatal("exact native HTTP evidence", got.Members[:2])
	}
	if got.Members[3].State != "unknown" || got.Members[3].Health.State != "response_observed" || got.Members[3].Reason != "dependency_records_unqualified" || got.Members[3].Health.Composition.State != "unresolved" {
		t.Fatal("unverified composition counted", got.Members[3])
	}
	for i, want := range map[int]string{4: "schedule_paused", 6: "selected_service_or_path_changed", 7: "selected_configuration_changed", 8: "node_unknown"} {
		if got.Members[i].State != "unknown" || got.Members[i].Reason != want {
			t.Fatal("unknown reason", i, got.Members[i])
		}
	}
	// Both native acquisitions used the same authenticated poll anchor.
	// The shared elapsed evaluation instant must produce the same age
	// bound; iteration order cannot move a member across a threshold.
	firstAge := got.Members[0].Health.RetainedProbe.Source.UpperAge
	secondAge := got.Members[5].Health.RetainedProbe.Source.UpperAge
	if firstAge == nil || secondAge == nil || *firstAge != *secondAge {
		t.Fatal("different source evaluation instants", firstAge, secondAge)
	}
	for _, i := range []int{6, 7} {
		if got.Members[i].Health.RetainedProbe != nil {
			t.Fatal("unrelated configuration selected history", i)
		}
	}
	// A native resource filter is exact and does not use a similar
	// service label as proof of the selected dependency.
	scoped := q
	scoped.Dependencies = []protocol.ProbeDependency{missingDep}
	vScoped := read(scoped)
	if len(vScoped.Groups) != 1 || vScoped.Counts.Unknown != 9 || vScoped.Members[0].Reason != "selected_dependency_not_declared" || vScoped.Members[0].Health.RetainedProbe != nil || vScoped.Members[3].ScopeState != "declared_exact" || vScoped.Members[3].Reason != "dependency_records_unqualified" {
		t.Fatal("native dependency scope", vScoped.Counts, vScoped.Groups)
	}
	// Distinct selected identity, same existing node but no catalog row.
	q.Selections = append(q.Selections, controller.ProbeHealthSelection{Node: a.id, ID: "never-reported", Origin: "local", Revision: httpA.Digest()})
	if v := read(q); v.Members[9].Reason != "probe_not_in_reported_catalog" || v.Counts.Unknown != 6 {
		t.Fatal("never reported probe", v.Members[9])
	}
	// Revocation is observer loss, not a target outage. Retained
	// observations must not turn it into a failure or a success.
	if err := s.Revoke(ctx, b.id); err != nil {
		t.Fatal(err)
	}
	v := read(q)
	if v.Members[1].Health.Management.State != "revoked" || v.Members[1].State != "unknown" || v.Members[2].State != "unknown" || v.Counts.ResponseIssueObserved != 0 || v.Counts.ResponseObserved != 2 || v.Counts.Unknown != 8 {
		t.Fatal("revoked observer promoted", v.Counts, v.Members[1])
	}
	t.Log("PROBE_HEALTH_SET_MTLS_PASS actual source-bound HTTP 200/503, separate TCP success, selected scope/revision, unknown dependency, duplicate-source accounting, pause/absence/revocation and coherent snapshot")
}

func publishFixtureProbeCatalog(t *testing.T, ctx context.Context, n *fixtureNode) {
	t.Helper()
	if err := n.sync.scheduledCycle(ctx); err != nil {
		t.Fatal(err)
	}
	if err := n.sync.publishProbeCatalog(ctx, n.sync.catalogTicket); err != nil {
		t.Fatal(err)
	}
}

func measureConfiguredProbeFixture(t *testing.T, ctx context.Context, n *fixtureNode, defs []ProbeSchedule, want int) map[string]protocol.TelemetryPosition {
	t.Helper()
	n.j.ConfigureProbeControl(&ReachabilitySelection{Probes: defs}, true, true)
	publishFixtureProbeCatalog(t, ctx, n)
	sp, err := OpenTelemetrySpool(ctx, filepath.Join(t.TempDir(), "health-spool"), n.id, n.j.epoch, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	defer sp.Close()
	no := false
	c, err := NewTelemetryCollector(n.j, sp, time.Millisecond, time.Second, TelemetrySources{STLLinks: &no})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]protocol.TelemetryPosition{}
	var after string
	var prev protocol.TelemetryPosition
	budget, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	for len(got) < want {
		after, _, _, err = c.step(budget, after)
		if err != nil {
			t.Fatal(err)
		}
		p, err := sp.publication(budget)
		if err != nil {
			t.Fatal(err)
		}
		if p.Sequence > 0 {
			var sample evidence.ProbeEvidence
			if err = json.Unmarshal(p.Observation, &sample); err != nil {
				t.Fatal(err)
			}
			if _, duplicate := got[sample.Spec.ID]; duplicate {
				t.Fatal("repeated scheduled acquisition", sample.Spec.ID)
			}
			prev, err = n.sync.publishTelemetry(budget, sp, prev)
			if err != nil {
				t.Fatal(err)
			}
			got[sample.Spec.ID] = prev
		}
		if budget.Err() != nil {
			t.Fatal(budget.Err())
		}
		time.Sleep(time.Millisecond)
	}
	return got
}
