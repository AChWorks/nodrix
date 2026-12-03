package agent

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
)

func testComposedProbeAssociations(t *testing.T, ctx context.Context, s *controller.Store, a *fixtureNode, q controller.BackhaulMonitoringQuery, capture *evidence.PairedServiceCapture) {
	t.Helper()
	scope, err := q.Intent.Scope()
	if err != nil {
		t.Fatal(err)
	}
	deps := []protocol.ProbeDependency{evidence.DependencyFor(scope.Server), evidence.DependencyFor(scope.Client)}
	for _, d := range []evidence.DirectedRouteIntent{q.Path.Pair.AtoB, q.Path.Pair.BtoA} {
		raw, _ := json.Marshal(d.Resource)
		deps = append(deps, protocol.ProbeDependency{Node: d.Node.Node, Epoch: d.Node.Epoch, Resource: d.Resource.Key(), Fence: d.Fence, SpecSHA256: protocol.Digest(raw)})
	}
	service := &protocol.ProbeObjectRef{ID: scope.ID, Revision: "1"}
	path := &protocol.ProbeObjectRef{ID: q.Path.Pair.ID, Revision: "1"}
	spec := protocol.NativeProbeSpec{ID: "composition-a", Kind: "tcp", Layer: "endpoint", Address: "192.0.2.31", Port: 443, Service: service, PathRef: path, Dependency: &deps[0], Dependencies: append([]protocol.ProbeDependency(nil), deps[1:]...)}
	if err = a.sync.scheduledCycle(ctx); err != nil {
		t.Fatal(err)
	}
	anchor := a.j.sourceAnchor.Load()
	if anchor == nil {
		t.Fatal("no anchor")
	}
	var seq int64
	publish := func(p protocol.NativeProbeSpec, order uint64) {
		t.Helper()
		seq++
		now := time.Now().UTC()
		sample := evidence.ProbeEvidence{TelemetryIdentity: evidence.TelemetryIdentity{Node: a.id, Epoch: "epoch-a", Resource: p.Resource(), StartedAt: now, ObservedAt: now, SourceAnchor: *anchor, RuntimeOrder: protocol.RuntimeOrder{Series: "composition-series", Sequence: order}}, Spec: p, SpecSHA256: p.Revision(), Outcome: "success", Stage: "connect", Reason: "observed_response", Connected: true, LocalEndpoint: "192.0.2.31:40000"}
		raw, err := json.Marshal(sample)
		if err != nil {
			t.Fatal(err)
		}
		publication := protocol.TelemetryPublication{TelemetryPosition: protocol.TelemetryPosition{Version: protocol.Version, Node: a.id, Epoch: "epoch-a", Stream: "composition-stream", Sequence: seq, LastSequence: seq, PayloadSHA256: protocol.Digest(raw)}, Observation: raw}
		var ack protocol.TelemetryPosition
		if err = a.sync.request(ctx, "POST", "/v1/telemetry", publication, &ack); err != nil || ack != publication.TelemetryPosition {
			t.Fatal("typed composed publication", err, ack)
		}
	}
	publish(spec, 1)
	// An additional-only declaration must be found via the shared index.
	partial := spec.Clone()
	partial.ID = "composition-b"
	partial.Dependency = nil
	partial.Dependencies = []protocol.ProbeDependency{deps[3]}
	publish(partial, 2)
	read := func(query controller.ProbeQuery) controller.ProbePage {
		t.Helper()
		q.RelatedProbes = &query
		r, err := s.ReadBackhaulMonitoring(ctx, q, capture)
		if err != nil || r.RelatedProbes == nil || r.Service.State != "failed_attempt" || r.Path.Routes.PayloadState != "unmeasured" {
			t.Fatal("composed read", err, r)
		}
		return *r.RelatedProbes
	}
	page := read(controller.ProbeQuery{Node: a.id, Limit: 1})
	if len(page.Items) != 1 || page.NextCursor == "" || page.Items[0].ID != spec.ID || page.Items[0].Correlation != "declared_exact" || page.Items[0].Association.Matched != 4 {
		t.Fatal("first composed page", page)
	}
	next := read(controller.ProbeQuery{Node: a.id, Limit: 1, Cursor: page.NextCursor})
	if len(next.Items) != 1 || next.NextCursor != "" || next.Items[0].ID != partial.ID || next.Items[0].Correlation != "declared_partial" || next.Items[0].Association.Matched != 1 {
		t.Fatal("additional-only partial page", next)
	}
	// A newer revision that no longer matches must not disappear or be
	// replaced with a matching historical observation.
	changed := spec.Clone()
	changed.Dependency = nil
	changed.Dependencies = nil
	publish(changed, 3)
	oldPage := read(controller.ProbeQuery{Node: a.id, ID: spec.ID})
	if len(oldPage.Items) != 1 || oldPage.Items[0].Correlation != "different_revision" || oldPage.Items[0].Observation == nil || oldPage.Items[0].Observation.SpecSHA256 != changed.Revision() {
		t.Fatal("selected revision substituted", oldPage)
	}
	// A delayed acquisition on the original revision is not a new head.
	publish(spec, 2)
	oldPage = read(controller.ProbeQuery{Node: a.id, ID: spec.ID})
	if len(oldPage.Items) != 1 || oldPage.Items[0].Correlation != "different_revision" {
		t.Fatal("delayed observation changed head", oldPage)
	}
	association := controller.ProbeAssociationScope{Service: service, Path: path, Dependencies: deps}
	association.Dependencies = append([]protocol.ProbeDependency(nil), deps...)
	association.Dependencies[3].Fence++
	query := controller.ProbeQuery{Node: a.id, Limit: 1, Cursor: page.NextCursor, Policy: controller.DiscoveryPolicy{SourceMaxAge: q.SourceMaxAge, ReceiptMaxAge: q.ReceiptMaxAge, ContactMaxAge: q.ManagementMaxAge}}
	if _, err = s.ReadAssociatedProbes(ctx, query, association); err == nil {
		t.Fatal("cross-composition cursor accepted")
	}
	t.Log("COMPOSED_PROBE_MTLS_PASS exact four-component service/route scope, additional-only partial association, retained changed and delayed revision, exact cursor and no inferred workload path")
}
