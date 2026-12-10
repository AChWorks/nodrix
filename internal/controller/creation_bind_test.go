package controller

import (
	"errors"
	"strings"
	"testing"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
)

func TestCreationSelectedBindConflicts(t *testing.T) {
	frp := func(node, id, endpoint string) protocol.Command {
		return protocol.Command{ID: id, Node: node, Action: "ensure", Resource: protocol.Resource{
			Engine: "frp", Instance: id, FRP: &protocol.FRP{Credential: "fixture", Server: &protocol.FRPServer{Control: endpoint}},
		}}
	}
	backhaul := func(node, id, endpoint, transport string) protocol.Command {
		return protocol.Command{ID: id, Node: node, Action: "ensure", Resource: protocol.Resource{
			Engine: "backhaul", Instance: id, Backhaul: &protocol.Backhaul{Role: "server", Transport: transport, Tunnel: endpoint, Credential: "fixture", Native: &protocol.BackhaulNativeConfig{}},
		}}
	}
	a := frp("node-a", "first", "0.0.0.0:21001")
	for _, tc := range []struct {
		name          string
		first, second protocol.Command
		conflict      bool
	}{
		{"same-node-wildcard", a, frp("node-a", "second", "127.0.0.1:21001"), true},
		{"different-addresses", frp("node-a", "first", "127.0.0.1:21001"), frp("node-a", "second", "127.0.0.2:21001"), false},
		{"different-node", a, frp("node-b", "second", "0.0.0.0:21001"), false},
		{"different-port", a, frp("node-a", "second", "0.0.0.0:21002"), false},
		{"cross-engine", a, backhaul("node-a", "second", "127.0.0.1:21001", "tcp"), true},
		{"udp-control-is-also-tcp", a, backhaul("node-a", "second", "127.0.0.1:21001", "udp"), true},
		{"same-resource-replay", a, a, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, c := range []protocol.Command{tc.first, tc.second} {
				if err := c.Resource.Validate(); err != nil {
					t.Fatal(err)
				}
			}
			plan := CreationPlanRecord{Pair: &CreationPair{"node-a", "node-b"}, Stages: []CreationPlannedStage{
				{ID: "first-stage", Commands: []protocol.Command{tc.first}},
				{ID: "second-stage", Commands: []protocol.Command{tc.second}},
			}}
			err := validateCreationBindSelections(plan)
			if errors.Is(err, errCreationBindSelection) != tc.conflict || (err != nil && !tc.conflict) {
				t.Fatal(err)
			}
			if tc.conflict {
				d := diagnostic.Describe(err)
				if d.Stage != "creation.preview.bind_conflict" || d.Class != "validation" ||
					!strings.Contains(d.Cause, "node-a") || !strings.Contains(d.Cause, "21001") ||
					!strings.Contains(d.Cause, "second-stage") {
					t.Fatal(d)
				}
				if !IsCreationBindConflictDiagnostic(d.Cause) || IsCreationBindConflictDiagnostic(d.Cause+" secret") ||
					IsCreationBindConflictDiagnostic(strings.Replace(d.Cause, "21001", "21003", 1)) {
					t.Fatal("diagnostic recognition is not exact", d.Cause)
				}
				code, response := accessResultError("request", err, false)
				if code != 400 || response.Error.Message != d.Cause || response.Outcome != "request_rejected" {
					t.Fatal("scoped actionable error not preserved", response)
				}
				// General sequences may intentionally remove/reuse a binding.
				plan.Pair = nil
				if err = validateCreationBindSelections(plan); err != nil {
					t.Fatal("general plan was narrowed", err)
				}
			}
		})
	}
}
