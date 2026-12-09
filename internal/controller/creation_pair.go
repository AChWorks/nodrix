package controller

import (
	"context"
	"errors"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// CreationPair is the explicitly selected operator task context, not an
// engine role, host topology, new authorization or independent resource.
// Preserve it across corrected remaining-stage reviews. The general plan
// primitive remains independent of node/stage/engine counts.
type CreationPair struct {
	NodeA string `json:"node_a"`
	NodeB string `json:"node_b"`
}

func (p CreationPair) valid() bool {
	return protocol.ValidID(p.NodeA) && protocol.ValidID(p.NodeB) && p.NodeA != p.NodeB
}

func (p CreationPair) contains(node string) bool {
	return node == p.NodeA || node == p.NodeB
}

func equalCreationPair(a, b *CreationPair) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

func invalidCreationPair() error {
	return diagnostic.Known("creation.pair.selection", "validation", errors.New("select two distinct servers and native resources belonging to that selection"))
}

func validateCreationPair(pair *CreationPair, stages []CreationPlannedStage) error {
	if pair == nil {
		return nil
	}
	if !pair.valid() {
		return invalidCreationPair()
	}
	for _, stage := range stages {
		for _, c := range stage.Commands {
			if !pair.contains(c.Node) {
				return invalidCreationPair()
			}
		}
		for _, dep := range stage.Dependencies {
			if !pair.contains(dep.Node) {
				return invalidCreationPair()
			}
		}
	}
	return nil
}

func checkCreationPairNodes(ctx context.Context, reader rowReader, pair *CreationPair) error {
	if pair == nil {
		return nil
	}
	if !pair.valid() {
		return invalidCreationPair()
	}
	var found int
	if err := reader.QueryRow(ctx, "SELECT count(*) FROM nodes WHERE id IN ($1,$2)", pair.NodeA, pair.NodeB).Scan(&found); err != nil {
		return diagnostic.Wrap("creation.pair.nodes", err)
	}
	if found != 2 {
		return creationConflict("pair_node_selection")
	}
	return nil
}

func validateCreationPairContinuation(plan CreationPlanRecord, previous []retainedCreationPlan, history CreationWorkflowView) error {
	if len(previous) == 0 {
		if plan.Pair != nil && history.Revision != 0 {
			return creationConflict("pair_history")
		}
		return nil
	}
	if !equalCreationPair(plan.Pair, previous[len(previous)-1].Pair) {
		return creationConflict("pair_changed")
	}
	return nil
}

// PairEndpoint uses the ordinary native resource codec verbatim. The
// selected phase determines ordering, not a classification of the engine.
// Credentials remain existing local material references.
type PairEndpoint struct {
	Node     string            `json:"node"`
	Resource protocol.Resource `json:"resource"`
}

// PairCreationDraft is the ordinary two-server creation task: optional
// new connectivity, explicit reuse, optional transfer. With no managed
// connectivity selection the native endpoints can use external addresses
// directly. It is a convenience input for the same general plan, not a
// new maximum layer count or a requirement for a managed underlay.
type PairCreationDraft struct {
	WorkflowID   string             `json:"workflow_id"`
	Pair         CreationPair       `json:"pair"`
	Connectivity []PairEndpoint     `json:"connectivity,omitempty"`
	Reuse        []InspectSelection `json:"reuse,omitempty"`
	Transfer     []PairEndpoint     `json:"transfer,omitempty"`
}

func (p PairCreationDraft) submission() (CreationPlanSubmission, error) {
	out := CreationPlanSubmission{WorkflowID: p.WorkflowID, Pair: &p.Pair}
	if !protocol.ValidID(p.WorkflowID) || !p.Pair.valid() {
		return out, invalidCreationPair()
	}
	deps := append([]InspectSelection{}, p.Reuse...)
	makeStage := func(id string, endpoints []PairEndpoint) (CreationPlannedStage, error) {
		stage := CreationPlannedStage{ID: id, Commands: []protocol.Command{}, Dependencies: append([]InspectSelection{}, deps...)}
		for _, ep := range endpoints {
			if !p.Pair.contains(ep.Node) {
				return stage, invalidCreationPair()
			}
			if err := ep.Resource.Validate(); err != nil {
				return stage, diagnostic.Known("creation.pair.native_resource", "validation", err)
			}
			// Stable IDs are based on the explicit task, phase and native
			// resource identity, not array position or a random retry.
			operation := creationPairOperationID(p.WorkflowID, id, ep.Node, ep.Resource.Key())
			stage.Commands = append(stage.Commands, protocol.Command{ID: operation, Node: ep.Node, Action: "ensure", Resource: ep.Resource})
		}
		return stage, nil
	}
	if len(p.Connectivity) != 0 {
		stage, err := makeStage("connectivity", p.Connectivity)
		if err != nil {
			return out, err
		}
		out.Stages = append(out.Stages, orderPairedFRPClients(stage)...)
		for _, c := range stage.Commands {
			deps = append(deps, InspectSelection{Node: c.Node, Resource: c.Resource.Key(), Source: "central", OperationID: c.ID})
		}
	}
	if len(p.Transfer) != 0 {
		stage, err := makeStage("transfer", p.Transfer)
		if err != nil {
			return out, err
		}
		out.Stages = append(out.Stages, orderPairedFRPClients(stage)...)
	}
	if len(out.Stages) == 0 {
		// Existing-only selection requires no native effect. Do not
		// synthesize an Ensure, dummy Job or new connectivity to group it.
		return out, diagnostic.Known("creation.pair.no_effects", "validation", errors.New("select native creation effects; existing resources can be managed or bound without creating them again"))
	}
	return out, validateCreationPair(out.Pair, out.Stages)
}

func creationPairOperationID(workflow, phase, node, key string) string {
	return "pair-" + protocol.Digest([]byte(workflow+"\x00"+phase+"\x00"+node+"\x00"+key))
}

// The ordinary pair form assigns the same instance to its complementary
// FRP endpoints. If the reviewed client uses native omission or exit on
// login failure, admit its selected server first. The existing verified
// Job and dependency gate is sufficient; no network probe, extra grant,
// forced retry setting or dependency for standalone/external clients.
// Explicit retry clients keep their independently supervised admission.
// Match the selected role pair and control port (bind and advertised dial
// addresses can legitimately differ, including DNS/wildcard/NAT).
func orderPairedFRPClients(stage CreationPlannedStage) []CreationPlannedStage {
	front := CreationPlannedStage{ID: stage.ID, Dependencies: append([]InspectSelection{}, stage.Dependencies...), Commands: []protocol.Command{}}
	later := CreationPlannedStage{ID: stage.ID + "-frp-client", Dependencies: append([]InspectSelection{}, stage.Dependencies...), Commands: []protocol.Command{}}
	seen := map[string]bool{}
	for _, c := range stage.Commands {
		var peer *protocol.Command
		if c.Resource.FRP != nil && c.Resource.FRP.Client != nil {
			client := c.Resource.FRP.Client
			if client.LoginFailExit == nil || *client.LoginFailExit {
				_, port := protocol.SplitFRPEndpoint(client.Server)
				for i := range stage.Commands {
					s := &stage.Commands[i]
					if s.Node == c.Node || s.Resource.Instance != c.Resource.Instance || s.Resource.FRP == nil || s.Resource.FRP.Server == nil {
						continue
					}
					_, serverPort := protocol.SplitFRPEndpoint(s.Resource.FRP.Server.Control)
					if port == serverPort {
						peer = s
						break
					}
				}
			}
		}
		if peer == nil {
			front.Commands = append(front.Commands, c)
			continue
		}
		later.Commands = append(later.Commands, c)
		if !seen[peer.ID] {
			seen[peer.ID] = true
			later.Dependencies = append(later.Dependencies, InspectSelection{Node: peer.Node, Resource: peer.Resource.Key(), Source: "central", OperationID: peer.ID})
		}
	}
	if len(later.Commands) == 0 {
		return []CreationPlannedStage{stage}
	}
	return []CreationPlannedStage{front, later}
}
