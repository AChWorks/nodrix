package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// Real scheduler, SQLite spool, authenticated HTTPS publication/ACK,
// PostgreSQL exact source reader and owner-local monitoring consumer.
// Native route adapter results are fixtures, not installed FIB evidence.
func testRetainedRouteMonitoring(t *testing.T, ctx context.Context, s *controller.Store, a, b *fixtureNode, q controller.BackhaulMonitoringQuery, capture *evidence.PairedServiceCapture) {
	t.Helper()
	type captured struct {
		intent evidence.DirectedRouteIntent
		ref    controller.SourceObservationQuery
		sample evidence.ManagedRouteEvidence
	}
	acquire := func(n *fixtureNode, source, dest string) captured {
		t.Helper()
		if err := n.sync.scheduledCycle(ctx); err != nil {
			t.Fatal(err)
		}
		j, linkSpec, _, _ := typedTelemetryJournal(t, n.id)
		anchor := n.j.sourceAnchor.Load()
		if anchor == nil || *anchor == "" {
			t.Fatal("missing poll anchor")
		}
		j.sourceAnchor.Store(anchor)
		adapter := &routeEvidenceEngine{routeFixtureEngine: routeFixtureEngine{state: map[string]bool{}}}
		j.adapterRegistry()["route"] = adapter
		spec := fixtureBinding("monitor-route", linkSpec.Instance, 100)
		spec.Route.Source, spec.Route.Destination = source, dest
		c := cmd("route-monitor-fixture", "ensure", spec, 0)
		c.Node = n.id
		execute(t, j, c, "remote", "verified")
		sp, err := OpenTelemetrySpool(ctx, filepath.Join(t.TempDir(), "spool"), n.id, "epoch-a", 1<<20)
		if err != nil {
			t.Fatal(err)
		}
		defer sp.Close()
		off := false
		collector, err := NewTelemetryCollector(j, sp, time.Millisecond, time.Second, TelemetrySources{STLLinks: &off, RouteSelection: true})
		if err != nil {
			t.Fatal(err)
		}
		key, _, lost, err := collector.step(ctx, "")
		if err != nil || lost || key != spec.Key() || adapter.reads != 1 {
			t.Fatal("route collection", key, lost, err)
		}
		pub, err := sp.publication(ctx)
		if err != nil {
			t.Fatal(err)
		}
		var sample evidence.ManagedRouteEvidence
		if err = json.Unmarshal(pub.Observation, &sample); err != nil || sample.Reading == nil || sample.Reading.Selection.State != "selected" || sample.SourceAnchor != *anchor {
			t.Fatal("native source projection", sample, err)
		}
		ack, err := n.sync.publishTelemetry(ctx, sp, protocol.TelemetryPosition{})
		if err != nil || ack != pub.TelemetryPosition {
			t.Fatal("route ACK", ack, err)
		}
		if _, ok, err := sp.Peek(ctx); err != nil || ok {
			t.Fatal("ACK did not clear exact row", ok, err)
		}
		ref := controller.SourceObservationQuery{Node: n.id, Epoch: "epoch-a", Resource: key, Stream: pub.Stream, Sequence: pub.Sequence, PayloadSHA256: pub.PayloadSHA256}
		w := httptest.NewRecorder()
		path := "/v1/nodes/" + n.id + "/telemetry/history?" + url.Values{"resource": {key}, "stream": {pub.Stream}}.Encode()
		s.Local(5*time.Second).ServeHTTP(w, httptest.NewRequestWithContext(ctx, "GET", path, nil))
		var page controller.TelemetryHistoryPage
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &page) != nil || len(page.Observations) != 1 || !bytes.Equal(page.Observations[0].Payload, pub.Observation) || page.Observations[0].PayloadSHA256 != pub.PayloadSHA256 {
			t.Fatal("exact route history", w.Code, w.Body.String())
		}
		return captured{evidence.DirectedRouteIntent{Node: evidence.NodeRef{Node: n.id, Epoch: "epoch-a"}, Resource: spec, Fence: 0}, ref, sample}
	}
	f := acquire(a, "192.0.2.31", "192.0.2.32")
	r := acquire(b, "192.0.2.32", "192.0.2.31")
	f.intent.PeerLinkID = r.intent.Resource.Route.LinkID
	r.intent.PeerLinkID = f.intent.Resource.Route.LinkID
	pair := evidence.NativeL3Pair{ID: "monitor-pair", Revision: 1, AtoB: f.intent, BtoA: r.intent}
	q.Path = &controller.MonitoringPath{Pair: pair, ForwardRef: &f.ref, ReverseRef: &r.ref}
	read := func(query controller.BackhaulMonitoringQuery) controller.BackhaulMonitoringReport {
		t.Helper()
		report, err := s.ReadBackhaulMonitoring(ctx, query, capture)
		if err != nil || report.Path == nil || report.Service.State != "failed_attempt" || report.Path.Routes.PayloadState != "unmeasured" || report.Path.Routes.ControlState != "unmeasured" || report.Path.Control.SessionState != "unmeasured" {
			t.Fatal("route monitoring composition", report, err)
		}
		return report
	}
	report := read(q)
	if report.Path.Routes.AtoB.State != "selected" || report.Path.Routes.BtoA.State != "selected" || report.Path.Control.BindingState != "intent_matches" || report.Path.Routes.TopologyIntent != "symmetric" {
		t.Fatal("pair qualification", report.Path)
	}
	for _, source := range []*controller.ExactRouteSource{report.Path.ForwardSource, report.Path.ReverseSource} {
		if source == nil || source.State != "exact_retained" || source.Observation == nil || source.Observation.Source.State != "recent" || source.Observation.Receipt.State != "recent" || !source.Observation.NodeEnrolled || source.Observation.NodeRevoked {
			t.Fatal("source freshness and identity", source)
		}
	}
	t.Run("retained_head_selection", func(t *testing.T) {
		testDirectedRouteSelection(t, ctx, s, a, b, q, capture, f.sample, r.sample)
	})
	t.Run("composed_probe_associations", func(t *testing.T) {
		testComposedProbeAssociations(t, ctx, s, a, q, capture)
	})
	// Exact retained selection remains historical when the acquisition is stale.
	stale := q
	stale.SourceMaxAge = time.Nanosecond
	report = read(stale)
	if report.Path.ForwardSource.Observation.Source.State == "recent" || report.Path.Routes.AtoB.State != "selected" {
		t.Fatal("freshness conflated with historical fact", report.Path)
	}
	// Missing retained forward publication does not suppress the reverse or workload.
	missing := q
	path := *q.Path
	missing.Path = &path
	ref := f.ref
	ref.Sequence += 1000
	path.ForwardRef = &ref
	report = read(missing)
	if report.Path.ForwardSource.State != "exact_not_retained" || report.Path.ForwardSource.Observation != nil || report.Path.Routes.AtoB.State != "unknown" || report.Path.Routes.BtoA.State != "selected" || report.ExactPeer == nil {
		t.Fatal("missing route erased independent evidence", report.Path)
	}
	// Matching publication address cannot substitute a different revision.
	different := q
	changed := *q.Path
	changed.Pair.AtoB.Fence++
	different.Path = &changed
	report = read(different)
	if report.Path.Routes.AtoB.State != "unknown" || report.Path.Routes.BtoA.State != "selected" {
		t.Fatal("wrong route fence admitted", report.Path)
	}
	// An exact publication address cannot establish a revision when its
	// native observation omits or contradicts the specification digest.
	for _, digest := range []string{"", protocol.Digest([]byte("different managed spec"))} {
		sample := f.sample
		sample.SpecSHA256 = digest
		raw, err := json.Marshal(sample)
		if err != nil {
			t.Fatal(err)
		}
		stream := "route-no-spec"
		if digest != "" {
			stream = "route-wrong-spec"
		}
		pub := protocol.TelemetryPublication{TelemetryPosition: protocol.TelemetryPosition{Version: protocol.Version, Node: a.id, Epoch: "epoch-a", Stream: stream, Sequence: 1, LastSequence: 1, PayloadSHA256: protocol.Digest(raw)}, Observation: raw}
		var ack protocol.TelemetryPosition
		if err = a.sync.request(ctx, "POST", "/v1/telemetry", pub, &ack); err != nil || ack != pub.TelemetryPosition {
			t.Fatal("partial evidence admission", err, ack)
		}
		ref := f.ref
		ref.Stream, ref.Sequence, ref.PayloadSHA256 = pub.Stream, pub.Sequence, pub.PayloadSHA256
		unbound := q
		copyPath := *q.Path
		unbound.Path = &copyPath
		copyPath.ForwardRef = &ref
		report = read(unbound)
		original, ok := report.Path.ForwardSource.Observation.Observation.(evidence.ManagedRouteEvidence)
		if report.Path.ForwardSource.State != "exact_retained" || !ok || original.SpecSHA256 != digest || original.Reason != "" || report.Path.Routes.AtoB.State != "unknown" || report.Path.Routes.BtoA.State != "selected" {
			t.Fatal("unbound revision promoted or raw observation rewritten", report.Path)
		}
	}
	// Wrong raw digest is an integrity error, not ordinary missing history.
	bad := q
	badPath := *q.Path
	bad.Path = &badPath
	wrong := f.ref
	wrong.PayloadSHA256 = protocol.Digest([]byte("different"))
	badPath.ForwardRef = &wrong
	if _, err := s.ReadBackhaulMonitoring(ctx, bad, capture); err == nil {
		t.Fatal("wrong raw digest admitted")
	}
	wrong = f.ref
	wrong.Node = b.id
	if _, err := s.ReadBackhaulMonitoring(ctx, bad, capture); err == nil {
		t.Fatal("foreign route scope admitted")
	}
	// The pre-existing trusted inline observation path remains available,
	// even without a new native publication digest.
	inline := q
	inlinePath := *q.Path
	inline.Path = &inlinePath
	legacy := f.sample
	legacy.SpecSHA256 = ""
	inlinePath.ForwardRef = nil
	inlinePath.Forward = &legacy
	report = read(inline)
	if report.Path.ForwardSource != nil || report.Path.Routes.AtoB.State != "selected" {
		t.Fatal("legacy inline observation changed", report.Path)
	}
	inlinePath.ForwardRef = &f.ref
	if _, err := s.ReadBackhaulMonitoring(ctx, inline, capture); err == nil {
		t.Fatal("ambiguous dual source accepted")
	}
	raw, err := json.Marshal(map[string]any{"query": q, "capture": capture})
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	s.Local(5*time.Second).ServeHTTP(w, httptest.NewRequestWithContext(ctx, "POST", "/v1/monitoring/backhaul", bytes.NewReader(raw)))
	// Only decode the stable public projection, not the internal interface value.
	var result struct {
		Path struct {
			Routes        evidence.PairRouteAssessment
			ForwardSource struct{ State string }
		}
	}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &result) != nil || result.Path.Routes.AtoB.State != "selected" || result.Path.ForwardSource.State != "exact_retained" {
		t.Fatal("owner-local retained route report", w.Code, w.Body.String())
	}
	t.Log("actual route scheduler/spool/mTLS/PG/history/exact paired monitoring, independent freshness/missing/digest/revision/inline PASS")
}

// Ensure the fixture still implements the production adapter capability.
var _ engine.RouteSelectionObserver = (*routeEvidenceEngine)(nil)
