package controller

import (
	"github.com/AChWorks/nodrix/internal/protocol"
	"testing"
	"time"
)

func TestRecoveryPlanExactDirectedBinding(t *testing.T) {
	metricA, metricB := uint32(20), uint32(100)
	primary := protocol.Resource{Engine: "route", Instance: "primary", Route: &protocol.RouteBinding{LinkID: "lnk_11111111111111111111111111111111", Source: "192.0.2.1", Destination: "192.0.2.2", Metric: &metricA}}
	guard := protocol.Resource{Engine: "route", Instance: "guard", Route: &protocol.RouteBinding{LinkID: "lnk_22222222222222222222222222222222", Source: "192.0.2.1", Destination: "192.0.2.2", Metric: &metricB}}
	dir := protocol.PathDirection{Direction: "a_to_b", Sender: protocol.PathEndpoint{Node: "a", Address: primary.Route.Source, Interface: "gre0", Dependencies: []protocol.ProbeDependency{recoveryRouteDependency("a", "epoch", primary, 0)}}, Receiver: protocol.PathEndpoint{Node: "b", Address: primary.Route.Destination}, Port: 5001, Protocol: "udp", Streams: 1, DurationSeconds: 1}
	reverse := protocol.PathDirection{Direction: "b_to_a", Sender: protocol.PathEndpoint{Node: "b", Address: dir.Receiver.Address, Interface: "other"}, Receiver: protocol.PathEndpoint{Node: "a", Address: dir.Sender.Address}, Port: 5002, Protocol: "udp", Streams: 1, DurationSeconds: 1}
	alt := dir
	alt.Sender.Interface = "ipip0"
	alt.Sender.Dependencies = []protocol.ProbeDependency{recoveryRouteDependency("a", "epoch", guard, 0)}
	p := RecoveryPolicy{Candidates: []RecoveryPolicyCandidate{{Path: RecoveryPathSelection{ID: "primary", Expected: protocol.PathRun{Directions: []protocol.PathDirection{dir, reverse}}}}, {Path: RecoveryPathSelection{ID: "alternate", Expected: protocol.PathRun{Directions: []protocol.PathDirection{alt, reverse}}}}}}
	d := RecoveryDecision{State: "candidate_selected_for_review", ActiveID: "primary", SelectedID: "alternate", Epoch: "epoch"}
	plan := RoutePlan{ID: "plan", Directions: []RoutePlanDirection{{Node: "a", PeerNode: "b", Primary: primary, Standby: guard, Mode: "withdraw"}}}
	if e := bindRecoveryPlan(p, d, plan); e != nil {
		t.Fatal("asymmetric switch with unchanged reverse", e)
	}
	for _, tc := range []struct {
		name string
		edit func(*RecoveryPolicy, *RoutePlan)
	}{
		{"uncovered reverse", func(p *RecoveryPolicy, _ *RoutePlan) {
			p.Candidates[1].Path.Expected.Directions[1].Sender.Interface = "wrong"
		}},
		{"wrong exact route", func(p *RecoveryPolicy, _ *RoutePlan) {
			p.Candidates[1].Path.Expected.Directions[0].Sender.Dependencies = nil
		}},
		{"wrong fence", func(_ *RecoveryPolicy, v *RoutePlan) { v.Directions[0].StandbyFence++ }},
		{"same attachment", func(p *RecoveryPolicy, _ *RoutePlan) {
			p.Candidates[1].Path.Expected.Directions[0].Sender.Interface = "gre0"
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			q := p
			q.Candidates = append([]RecoveryPolicyCandidate(nil), p.Candidates...)
			for i := range q.Candidates {
				q.Candidates[i].Path.Expected.Directions = append([]protocol.PathDirection(nil), p.Candidates[i].Path.Expected.Directions...)
			}
			v := plan
			v.Directions = append([]RoutePlanDirection(nil), plan.Directions...)
			tc.edit(&q, &v)
			if bindRecoveryPlan(q, d, v) == nil {
				t.Fatal("unrelated binding accepted")
			}
		})
	}
	d.ActiveID, d.SelectedID = "alternate", "primary"
	plan.Directions[0].Mode = "restore"
	if bindRecoveryPlan(p, d, plan) == nil {
		t.Fatal("withdrawn route reused as independent primary proof")
	}
	p.Candidates[0].Path.Expected.Directions[0].Sender.Dependencies = []protocol.ProbeDependency{{Node: "a", Epoch: "epoch", Resource: "stl:" + primary.Route.LinkID, SpecSHA256: protocol.Digest([]byte("verified-link"))}}
	if e := bindRecoveryPlan(p, d, plan); e != nil {
		t.Fatal("selected independent primary link", e)
	}
}
func TestRecoveryRunAttachmentExactNativeBoundary(t *testing.T) {
	now := time.Now().UTC()
	o := protocol.PathInterfaceObservation{Name: "gre0", Index: 5, MTU: 1400, ObservedAt: now}
	d := protocol.PathDirection{Direction: "a_to_b", Sender: protocol.PathEndpoint{Interface: o.Name}}
	n := protocol.PathNativeContext{Before: &o, After: &o}
	v := PathRunView{Children: []PathRunChild{{Job: Job{Command: protocol.Command{Path: &protocol.PathTask{Direction: d, Role: "sender"}}, Receipt: &protocol.Receipt{PathResult: &protocol.PathAttempt{Native: &n}}}}}}
	if !recoveryRunAttachment(v, d.Direction, &o) {
		t.Fatal("exact boundary unqualified")
	}
	changed := o
	changed.Index++
	if recoveryRunAttachment(v, d.Direction, &changed) {
		t.Fatal("reused interface name accepted")
	}
	changed = o
	changed.MTU++
	if recoveryRunAttachment(v, d.Direction, &changed) {
		t.Fatal("changed MTU accepted")
	}
}
