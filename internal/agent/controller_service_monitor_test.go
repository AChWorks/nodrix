package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// Authenticated synthetic observations through production mTLS intake,
// PostgreSQL retention and the same owner-local consumer as installation.
// Mapped numeric intent is retained exactly; native tuples/capture stay IPv4.
func testBackhaulMonitoring(t *testing.T, ctx context.Context, s *controller.Store, a, b *fixtureNode) {
	t.Helper()
	intent := evidence.BackhaulServiceIntent{ID: "monitor-service", Revision: 1,
		Server: evidence.BackhaulServiceEnd{Node: evidence.NodeRef{Node: a.id, Epoch: "epoch-a"}, Fence: 0, Resource: protocol.Resource{Engine: "backhaul", Instance: "server", Backhaul: &protocol.Backhaul{Role: "server", Transport: "tcp", Tunnel: "192.0.2.31:19000", Entry: "192.0.2.31:19001", Backend: "[::ffff:127.0.0.1]:19002", Credential: "fixture"}}},
		Client: evidence.BackhaulServiceEnd{Node: evidence.NodeRef{Node: b.id, Epoch: "epoch-a"}, Fence: 0, Resource: protocol.Resource{Engine: "backhaul", Instance: "client", Backhaul: &protocol.Backhaul{Role: "client", Transport: "tcp", Tunnel: "[::ffff:192.0.2.31]:19000", Credential: "fixture"}}}}
	scope, err := intent.Scope()
	if err != nil {
		t.Fatal(err)
	}
	q := controller.BackhaulMonitoringQuery{Intent: intent, ManagementMaxAge: time.Minute, SourceMaxAge: time.Minute, ReceiptMaxAge: time.Minute}
	publish := func(n *fixtureNode, stream, resource string, sample any) controller.SourceObservationQuery {
		t.Helper()
		raw, err := json.Marshal(sample)
		if err != nil {
			t.Fatal(err)
		}
		p := protocol.TelemetryPublication{TelemetryPosition: protocol.TelemetryPosition{Version: protocol.Version, Node: n.id, Epoch: "epoch-a", Stream: stream, Sequence: 1, LastSequence: 1, PayloadSHA256: protocol.Digest(raw)}, Observation: raw}
		var ack protocol.TelemetryPosition
		if err = n.sync.request(ctx, "POST", "/v1/telemetry", p, &ack); err != nil || ack != p.TelemetryPosition {
			t.Fatal("admission", err, ack)
		}
		return controller.SourceObservationQuery{Node: n.id, Epoch: "epoch-a", Resource: resource, Stream: stream, Sequence: 1, PayloadSHA256: p.PayloadSHA256}
	}
	socket := engine.PeerSocket{Local: netip.MustParseAddrPort("192.0.2.31:19000"), Remote: netip.MustParseAddrPort("192.0.2.32:32100")}
	collect := func(n *fixtureNode, e evidence.RuntimeExpectation, socket engine.PeerSocket) (evidence.ManagedBackhaulEvidence, controller.SourceObservationQuery) {
		t.Helper()
		if err := n.sync.scheduledCycle(ctx); err != nil {
			t.Fatal(err)
		}
		anchor := n.j.sourceAnchor.Load()
		if anchor == nil || *anchor == "" {
			t.Fatal("missing poll anchor")
		}
		pid := 123
		now := time.Now()
		r := &engine.BackhaulRuntimeReading{Role: e.BackhaulRole, UnitActiveState: "active", ConfigurationState: "verified", ProcessState: "verified", MainPID: &pid,
			Peers: &engine.BackhaulPeerReading{Source: engine.BackhaulPeerSocketSource, Complete: true, Sockets: []engine.PeerSocket{socket}}}
		if e.BackhaulRole == "server" {
			owned := engine.ListenerEvidence{State: "verified", OwnedMatch: true}
			r.Listeners = &engine.BackhaulListenerEvidence{Complete: true, Control: owned, EntryTCP: owned, EntryUDP: engine.ListenerEvidence{State: "not_applicable"}}
		}
		sample := evidence.ManagedBackhaulEvidence{Node: n.id, Epoch: "epoch-a", Resource: e.Resource, Fence: &e.Fence, SpecSHA256: e.SpecSHA256, StartedAt: now, ObservedAt: now, SourceAnchor: *anchor, RuntimeOrder: protocol.RuntimeOrder{Series: "monitoring-fixture", Sequence: 2}, PeerState: "unmeasured", ServiceState: "unmeasured", Reading: r}
		ref := publish(n, "monitoring-runtime", e.Resource, sample)
		node, err := n.j.ObserveNodeResources(ctx, []string{})
		if err != nil {
			t.Fatal(err)
		}
		node.SourceAnchor = *anchor
		q.NodeResources = append(q.NodeResources, publish(n, "monitoring-node", protocol.TelemetryNodeResource, node))
		return sample, ref
	}
	server, sref := collect(a, scope.Server, socket)
	_, cref := collect(b, scope.Client, engine.PeerSocket{Local: socket.Remote, Remote: socket.Local})
	q.ExactPeer = &controller.ExactPeerQuery{Server: sref, Client: cref}
	capture := &evidence.PairedServiceCapture{Origin: intent.Server.Node, BackendNode: intent.Client.Node, Scope: scope, AttemptID: "failed-run", Entry: netip.MustParseAddrPort("192.0.2.31:19001"), Backend: netip.MustParseAddrPort("127.0.0.1:19002"), CapturedAt: time.Now(), ExitKnown: true, ExitCode: 1, ClientJSON: []byte(`{"event":"pair_failed","error":"backend unavailable"}`)}
	check := func(wantRecent string) {
		t.Helper()
		r, err := s.ReadBackhaulMonitoring(ctx, q, capture)
		if err != nil {
			t.Fatal(err)
		}
		if r.SelectedRecentPeerState != wantRecent || r.ExactPeer == nil || r.ExactPeer.Assessment.State != "matching_tcp_observations" ||
			r.ExactPeer.Assessment.HandshakeState != "unmeasured" || r.Service.State != "failed_attempt" || r.Service.Forward != nil ||
			r.ContinuityState != "unmeasured" || r.Server.Resources == nil || r.Client.Resources == nil ||
			r.Server.Management.State != "recent" || r.Client.Management.State != "recent" {
			t.Fatalf("unexpected composed report: %+v", r)
		}
		if r.ExactPeer.Server.Local.State != "local_ready" || r.ExactPeer.Client.Local.State != "local_ready" {
			t.Fatal("local runtime facts lost")
		}
	}
	check("matching_tcp_observations")
	q.SourceMaxAge = time.Nanosecond
	check("unknown")
	q.SourceMaxAge = time.Minute
	server.RuntimeOrder.Sequence = 1
	server.Reason = "effect_in_progress"
	server.Reading = nil
	publish(a, "monitoring-delayed", scope.Server.Resource, server)
	check("matching_tcp_observations")
	server.RuntimeOrder = protocol.RuntimeOrder{}
	publish(a, "monitoring-unordered", scope.Server.Resource, server)
	check("unknown")
	// Missing optional retained rows must not erase the independent
	// runtime, service or other exact observation. Never substitute a
	// retained head for the caller's missing exact identity.
	absent := q
	missingPeer := *q.ExactPeer
	missingPeer.Server.Sequence += 1000
	absent.ExactPeer = &missingPeer
	absent.NodeResources = append([]controller.SourceObservationQuery(nil), q.NodeResources...)
	absent.NodeResources[1].Sequence += 1000
	r, err := s.ReadBackhaulMonitoring(ctx, absent, capture)
	if err != nil || r.ExactPeer == nil || r.ExactPeer.Server != nil || r.ExactPeer.Client == nil ||
		r.ExactPeer.ServerState != "exact_not_retained" || r.ExactPeer.ClientState != "exact_retained" ||
		r.ExactPeer.Query.Server != missingPeer.Server || r.ExactPeer.Assessment.State != "unknown" ||
		r.Client.Resources != nil || r.Client.ResourceState != "exact_not_retained" ||
		r.Client.ResourceQuery == nil || *r.Client.ResourceQuery != absent.NodeResources[1] ||
		r.Server.ResourceState != "exact_retained" || r.Service.State != "failed_attempt" {
		t.Fatal("missing optional observation destroyed independent evidence", r, err)
	}
	bad := q
	badPeer := *q.ExactPeer
	badPeer.Server.PayloadSHA256 = protocol.Digest([]byte("different"))
	bad.ExactPeer = &badPeer
	if _, err = s.ReadBackhaulMonitoring(ctx, bad, capture); err == nil {
		t.Fatal("digest integrity failure demoted to absence")
	}
	raw, err := json.Marshal(map[string]any{"query": q, "capture": capture})
	if err != nil {
		t.Fatal(err)
	}
	request := func(h interface {
		ServeHTTP(http.ResponseWriter, *http.Request)
	}, path string, body []byte) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequestWithContext(ctx, "POST", path, bytes.NewReader(body)))
		return w
	}
	path := "/v1/monitoring/backhaul"
	w := request(s.Local(5*time.Second), path, raw)
	var result struct {
		SelectedRecentPeerState string
		Service                 evidence.ServiceWorkloadAssessment
	}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &result) != nil || result.SelectedRecentPeerState != "unknown" || result.Service.State != "failed_attempt" {
		t.Fatal(w.Code, w.Body.String())
	}
	if w = request(s.Remote(5*time.Second), path, raw); w.Code != 404 {
		t.Fatal("consumer exposed remotely", w.Code)
	}
	if w = request(s.Local(5*time.Second), path, []byte("{}")); w.Code != 400 {
		t.Fatal("invalid scope accepted", w.Code)
	}
	t.Run("retained_route_sources", func(t *testing.T) { testRetainedRouteMonitoring(t, ctx, s, a, b, q, capture) })

}
