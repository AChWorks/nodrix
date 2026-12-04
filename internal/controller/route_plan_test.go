package controller

import (
	"encoding/json"
	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
	"testing"
	"time"
)

func TestRoutePlanPayloadMatchesExactPostEffectDirection(t *testing.T) {
	fixture := func() (RoutePlanView, PathRunView) {
		now := time.Now().UTC()
		metric := uint32(100)
		guard := protocol.Resource{Engine: "route", Instance: "standby", Route: &protocol.RouteBinding{LinkID: "lnk_22222222222222222222222222222222", Source: "192.0.2.1", Destination: "192.0.2.2", Metric: &metric}}
		c := protocol.Command{Node: "a", Epoch: "epoch", Action: protocol.RouteSwitchAction, RouteTransition: &protocol.RouteTransition{Mode: "withdraw", Guard: guard, GuardFence: 3, PeerNode: "b"}}
		effect := RoutePlanChild{Job: Job{Command: c, Receipt: &protocol.Receipt{RouteTransition: &protocol.RouteTransitionResult{Selected: "guard", SelectedDevice: "ipip0"}}}, FinishedAt: &now}
		raw, _ := json.Marshal(guard)
		ep := protocol.PathEndpoint{Node: "a", Address: guard.Route.Source, Interface: "ipip0", Dependencies: []protocol.ProbeDependency{{Node: "a", Epoch: "epoch", Resource: guard.Key(), Fence: 3, SpecSHA256: protocol.Digest(raw)}}}
		dir := protocol.PathDirection{Direction: "a_to_b", Sender: ep, Receiver: protocol.PathEndpoint{Node: "b", Address: guard.Route.Destination}}
		sample := &protocol.PathInterfaceObservation{Name: "ipip0", Index: 7, MTU: 1480, ObservedAt: now.Add(time.Second)}
		run := PathRunView{CreatedAt: now.Add(time.Second), Intent: protocol.PathRun{Directions: []protocol.PathDirection{dir}}, Children: []PathRunChild{{Job: Job{Command: protocol.Command{Path: &protocol.PathTask{Role: "sender", Direction: dir}}, Receipt: &protocol.Receipt{PathResult: &protocol.PathAttempt{Native: &protocol.PathNativeContext{Before: sample, After: sample}}}}}}, Directions: []PathDirectionResult{{Direction: dir.Direction, State: "observed", Receiver: &evidence.ReceiverMeasurement{Bytes: 1024}}}}
		return RoutePlanView{Effects: []RoutePlanChild{effect}}, run
	}
	v, run := fixture()
	if !routePlanPayloadMatches(v, run) {
		t.Fatal("exact correlated post-effect direction not qualified")
	}
	for _, tc := range []struct {
		name   string
		change func(*RoutePlanView, *PathRunView)
	}{
		{"pre-effect", func(v *RoutePlanView, r *PathRunView) { r.CreatedAt = v.Effects[0].FinishedAt.Add(-time.Second) }},
		{"wrong-peer", func(_ *RoutePlanView, r *PathRunView) { r.Intent.Directions[0].Receiver.Node = "c" }},
		{"wrong-interface", func(_ *RoutePlanView, r *PathRunView) { r.Intent.Directions[0].Sender.Interface = "gre0" }},
		{"missing-dependency", func(_ *RoutePlanView, r *PathRunView) { r.Intent.Directions[0].Sender.Dependencies = nil }},
		{"missing-native", func(_ *RoutePlanView, r *PathRunView) { r.Children[0].Receipt.PathResult.Native = nil }},
		{"changed-ifindex", func(_ *RoutePlanView, r *PathRunView) {
			n := r.Children[0].Receipt.PathResult.Native
			a := *n.After
			a.Index++
			n.After = &a
		}},
		{"no-receiver", func(_ *RoutePlanView, r *PathRunView) { r.Directions[0].Receiver = nil }},
		{"no-payload", func(_ *RoutePlanView, r *PathRunView) { r.Directions[0].Receiver.Bytes = 0 }},
		{"partial-pair", func(v *RoutePlanView, _ *PathRunView) {
			e := v.Effects[0]
			e.Command.Node = "b"
			v.Effects = append(v.Effects, e)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v, r := fixture()
			tc.change(&v, &r)
			if routePlanPayloadMatches(v, r) {
				t.Fatal("unqualified evidence accepted")
			}
		})
	}
}
