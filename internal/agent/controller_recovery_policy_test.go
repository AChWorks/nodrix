package agent

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
)

func testRecoveryPolicyNative(t *testing.T, ctx context.Context, s *controller.Store, a, b *fixtureNode, primary, repeat, alternate protocol.PathRun) {
	t.Helper()
	service := protocol.ProbeObjectRef{ID: "recovery-fixture-service", Revision: "1"}
	p := controller.RecoveryPolicy{ID: "recovery-fixture", Revision: "1", Service: service, ActiveID: "primary", PrimaryID: "primary", MaxAge: time.Minute, MinimumSamples: 1, Failback: true}
	nodes := map[string]*fixtureNode{a.id: a, b.id: b}
	defs := map[string][]ProbeSchedule{}
	policies := map[string]controller.ProbeHealthPolicy{}
	statuses := map[string]*atomic.Int64{}
	for _, v := range []struct {
		id   string
		run  protocol.PathRun
		runs []string
		code int
	}{{"primary", primary, []string{primary.ID, repeat.ID}, 503}, {"alternate", alternate, []string{alternate.ID}, 200}} {
		c := controller.RecoveryPolicyCandidate{Path: controller.RecoveryPathSelection{ID: v.id, Expected: v.run, RunIDs: v.runs}}
		for _, d := range v.run.Directions {
			// Explicit loopback-only listeners, separate from workload ports.
			l, e := net.Listen("tcp4", net.JoinHostPort(d.Receiver.Address, "0"))
			if e != nil {
				t.Fatal(e)
			}
			status := new(atomic.Int64)
			status.Store(int64(v.code))
			statuses[v.id+":"+d.Direction] = status
			server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(int(status.Load())) })}
			go func() { _ = server.Serve(l) }()
			defer server.Close()
			id := v.id + "-" + d.Direction
			ref := protocol.ProbeObjectRef{ID: v.run.PlanID, Revision: strconv.FormatUint(v.run.Revision, 10)}
			def := protocol.ProbeDefinition{Spec: protocol.NativeProbeSpec{ID: id, Kind: "http", Layer: "application", Address: d.Receiver.Address, BindAddress: d.Sender.Address, Interface: d.Sender.Interface, Port: uint16(l.Addr().(*net.TCPAddr).Port), Path: "/", ExpectedStatus: 200, PathRef: &ref, Service: &service}, Interval: "2ms"}
			policy := controller.ProbeHealthPolicy{ID: "recovery-fixture-" + id, Revision: "1", Rule: controller.ProbeHealthRule{Selection: controller.ProbeHealthSelection{Node: d.Sender.Node, ID: id, Origin: "local", Revision: def.Digest()}, Freshness: controller.DefaultDiscoveryPolicy(), OpenSamples: 2, RecoverySamples: 2, MaxGap: time.Minute, Severity: "warning"}}
			c.Health = append(c.Health, controller.RecoveryHealthBinding{Direction: d.Direction, Policy: policy})
			defs[d.Sender.Node] = append(defs[d.Sender.Node], def)
			policies[id] = policy
		}
		p.Candidates = append(p.Candidates, c)
	}
	type source struct {
		node      *fixtureNode
		collector *TelemetryCollector
		spool     *TelemetrySpool
		after     string
		prev      protocol.TelemetryPosition
	}
	sources := []*source{}
	for _, id := range []string{a.id, b.id} {
		n := nodes[id]
		n.j.ConfigureProbeControl(&ReachabilitySelection{Probes: defs[id]}, true, true)
		publishFixtureProbeCatalog(t, ctx, n)
		sp, e := OpenTelemetrySpool(ctx, filepath.Join(t.TempDir(), "recovery-spool"), n.id, n.j.epoch, 1<<20)
		if e != nil {
			t.Fatal(e)
		}
		defer sp.Close()
		no := false
		col, e := NewTelemetryCollector(n.j, sp, time.Millisecond, time.Second, TelemetrySources{STLLinks: &no})
		if e != nil {
			t.Fatal(e)
		}
		sources = append(sources, &source{node: n, collector: col, spool: sp})
	}
	defer func() {
		for _, n := range []*fixtureNode{a, b} {
			n.j.ConfigureProbeControl(nil, false, false)
		}
	}()
	// A fresh observation is evaluated once by the existing incident consumer.
	// Count distinct samples, not polling iterations; preserve collector order.
	collect := func(want int) {
		t.Helper()
		for _, src := range sources {
			counts := map[string]int{}
			budget, cancel := context.WithTimeout(ctx, 5*time.Second)
			for {
				complete := true
				for _, d := range defs[src.node.id] {
					if counts[d.Spec.ID] < want {
						complete = false
						break
					}
				}
				if complete {
					break
				}
				if budget.Err() != nil {
					cancel()
					t.Fatal("recovery probes did not complete", counts, budget.Err())
				}
				var e error
				src.after, _, _, e = src.collector.step(budget, src.after)
				if e != nil {
					cancel()
					t.Fatal(e)
				}
				pub, e := src.spool.publication(budget)
				if e != nil {
					cancel()
					t.Fatal(e)
				}
				if pub.Sequence > 0 {
					var sample evidence.ProbeEvidence
					if e = json.Unmarshal(pub.Observation, &sample); e != nil {
						cancel()
						t.Fatal(e)
					}
					pol, ok := policies[sample.Spec.ID]
					if !ok {
						cancel()
						t.Fatal("unexpected probe", sample.Spec.ID)
					}
					src.prev, e = src.node.sync.publishTelemetry(budget, src.spool, src.prev)
					if e != nil {
						cancel()
						t.Fatal(e)
					}
					ev, e := s.EvaluateProbeHealthPolicy(budget, pol)
					if e != nil || ev.Member.State == "unknown" {
						cancel()
						t.Fatalf("native scoped probe %s: %v %+v", sample.Spec.ID, e, ev.Member)
					}
					counts[sample.Spec.ID]++
				}
				time.Sleep(time.Millisecond)
			}
			cancel()
		}
	}
	decide := func(want, selected string) controller.RecoveryDecision {
		t.Helper()
		d, e := s.EvaluateRecoveryPolicy(ctx, p)
		if e != nil || d.State != want || d.SelectedID != selected {
			raw, _ := json.Marshal(d)
			t.Fatalf("recovery policy %s/%s: %v %s", want, selected, e, raw)
		}
		return d
	}
	decide("unqualified", "")
	collect(3)
	d := decide("candidate_selected_for_review", "alternate")
	if d.Candidates[0].HealthState != "directed_issue_confirmed" || d.Candidates[1].HealthState != "responses_confirmed" || d.Candidates[1].Payload.State != "payload_qualified" {
		t.Fatal(d)
	}
	// No actual route effect is admitted; this is explicitly a new declared
	// active selection to assess independent failback evidence.
	p.ActiveID = "alternate"
	decide("retain_active", "")
	for key, status := range statuses {
		if key == "primary:a_to_b" || key == "primary:b_to_a" {
			status.Store(200)
		}
	}
	// One response per direction is not enough for recovery. The fixture
	// may have an extra sample when collectors interleave, so test the
	// deterministic count boundary in unit tests and the full confirmation here.
	collect(3)
	decide("candidate_selected_for_review", "primary")
	p.Failback = false
	decide("retain_active", "")
	p.Failback = true
	// Changed declared service identity invalidates all selected probe scopes.
	p.Service.Revision = "different"
	decide("unqualified", "")
	p.Service = service
	p.Maintenance = []controller.RecoveryMaintenance{{From: time.Now().Add(-time.Minute), Until: time.Now().Add(time.Minute)}}
	decide("paused", "")
	for _, n := range []*fixtureNode{a, b} {
		out, e := n.j.Outbox(ctx)
		if e != nil || len(out) != 0 {
			t.Fatal("recovery evaluation admitted effects", n.id, e, len(out))
		}
	}
	t.Log("RECOVERY_POLICY_NATIVE_DECISION_PASS independently confirmed primary/alternate, actual scoped HTTP and receiver UDP, explicit failback, changed scope and maintenance, no effects")
}
