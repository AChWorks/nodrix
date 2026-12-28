package controller

import (
	"encoding/json"
	"errors"
	"slices"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// Scoped browsing applies the predicate before sorting/paging in the
// existing SQL query; a foreign row cannot populate a cursor or result.
type accessPair struct {
	Node     string `json:"node"`
	Resource string `json:"resource"`
}

func accessSQLScope(scope []accessPair) any {
	if scope == nil {
		return nil
	}
	return scope
}
func (p accessPrincipal) browse(op string, q BrowseQuery, nodeWide bool) (BrowseQuery, error) {
	return p.browseActions(op, q, nodeWide, "", "")
}

// Project the same conjunctive grants for a task-specific selection.
// The purpose binds its cursor separately from ordinary inventory reads.
func (p accessPrincipal) browseActions(op string, q BrowseQuery, nodeWide bool, purpose string, actions ...string) (BrowseQuery, error) {
	q.accessScope = []accessPair{}
	if op == "nodes" {
		q.capabilityScope = []accessPair{}
		for _, g := range p.Grants {
			if accessMatch(g.Operation, "capabilities") && g.Resource == "*" && accessMatch(g.Action, "") {
				q.capabilityScope = append(q.capabilityScope, accessPair{g.Node, g.Resource})
			}
		}
	}
	for _, g := range p.Grants {
		if !accessMatch(g.Operation, op) || !slices.ContainsFunc(actions, func(action string) bool { return accessMatch(g.Action, action) }) || nodeWide && g.Resource != "*" || q.Node != "" && !accessMatch(g.Node, q.Node) {
			continue
		}
		q.accessScope = append(q.accessScope, accessPair{g.Node, g.Resource})
	}
	if len(q.accessScope) == 0 {
		return q, accessDenied()
	}
	// A cursor is not authority, and is bound to the current principal
	// revision as well as the existing query/writer/epoch.
	raw, _ := json.Marshal(struct {
		ID, Revision string
		Scope        []accessPair
		Purpose      string `json:",omitempty"`
	}{p.ID, p.Revision, q.accessScope, purpose})
	q.accessBinding = protocol.Digest(raw)
	return q, nil
}
func (p accessPrincipal) dependencies(op, action string, deps []protocol.ProbeDependency) error {
	for _, d := range deps {
		if err := p.require(op, d.Node, d.Resource, action); err != nil {
			return err
		}
	}
	return nil
}

// One projection owns the exact resource and workload dependency scope.
// The service catalog retains this projection with immutable references.
func resourceAccessPairs(node string, r protocol.Resource) []accessPair {
	pairs := []accessPair{{node, r.Key()}}
	if r.Route != nil {
		pairs = append(pairs, accessPair{node, r.Route.Attachment().Key()})
	}
	if r.Probe != nil {
		for _, d := range r.Probe.Spec.NativeDependencies() {
			pairs = append(pairs, accessPair{d.Node, d.Resource})
		}
	}
	return pairs
}
func directionAccessPairs(d protocol.PathDirection) []accessPair {
	var pairs []accessPair
	for _, end := range []protocol.PathEndpoint{d.Sender, d.Receiver} {
		pairs = append(pairs, accessPair{end.Node, "*"})
		for _, dep := range end.Dependencies {
			pairs = append(pairs, accessPair{dep.Node, dep.Resource})
		}
	}
	return pairs
}
func (p accessPrincipal) requirePairs(op, action string, pairs []accessPair) error {
	for _, pair := range pairs {
		if err := p.require(op, pair.Node, pair.Resource, action); err != nil {
			return err
		}
	}
	return nil
}
func (p accessPrincipal) resource(op, node, action string, r protocol.Resource) error {
	return p.requirePairs(op, action, resourceAccessPairs(node, r))
}
func (p accessPrincipal) direction(op, action string, d protocol.PathDirection) error {
	return p.requirePairs(op, action, directionAccessPairs(d))
}
func (p accessPrincipal) path(op, action string, v protocol.PathRun) error {
	for _, d := range v.Directions {
		if err := p.direction(op, action, d); err != nil {
			return err
		}
	}
	return nil
}
func (p accessPrincipal) command(op string, c protocol.Command, byAction bool) error {
	action := ""
	if byAction {
		action = c.Action
	}
	if c.Path != nil {
		return p.direction(op, action, c.Path.Direction)
	}
	if err := p.resource(op, c.Node, action, c.Resource); err != nil {
		return err
	}
	if c.QuickPairing != nil && (!byAction || c.Action == "ensure") {
		// Reviewed pairing selects both participants; no new grant
		// type or independent approval. Reconciliation of a local
		// admitted effect keeps its ordinary local scope.
		other := c.QuickPairing.Selection.Handoff.Sender
		if other == c.Node {
			other = c.QuickPairing.Selection.Handoff.Recipient
		}
		if err := p.require(op, other, c.Resource.Key(), action); err != nil {
			return err
		}
	}
	// A native tuning request can explicitly affect other selected STL
	// members. These are participants in the existing command authority,
	// not an implied grant from the primary resource.
	if byAction && c.STLTuning != nil {
		for _, instance := range c.STLTuning.ExpectedDependents {
			if err := p.require(op, c.Node, "stl:"+instance, action); err != nil {
				return err
			}
		}
	}
	if target := c.ConfigurationTarget(); target != nil {
		if err := p.resource(op, c.Node, action, *target); err != nil {
			return err
		}
		if byAction && c.ConfigurationRecovery != nil {
			if err := p.resource(op, c.Node, protocol.NativeConfigurationAction, c.Resource); err != nil {
				return err
			}
			if err := p.resource(op, c.Node, protocol.NativeConfigurationAction, *target); err != nil {
				return err
			}
		}
	}
	if byAction && c.CertificateRecovery != nil {
		if err := p.resource(op, c.Node, protocol.CertificateApplyAction, c.Resource); err != nil {
			return err
		}
	}
	if c.RouteTransition != nil {
		if err := p.resource(op, c.Node, action, c.RouteTransition.Guard); err != nil {
			return err
		}
		if c.RouteTransition.PeerNode != "" {
			return p.require(op, c.RouteTransition.PeerNode, "*", action)
		}
	}
	return nil
}
func (p accessPrincipal) routePlan(op string, v RoutePlan) error {
	for _, d := range v.Directions {
		if err := p.resource(op, d.Node, "", d.Primary); err != nil {
			return err
		}
		if err := p.resource(op, d.Node, "", d.Standby); err != nil {
			return err
		}
		// A peer is an independently selected participant.
		if err := p.require(op, d.PeerNode, "*", ""); err != nil {
			return err
		}
	}
	return nil
}
func (p accessPrincipal) authorityResult(op, node string, v map[string]any) error {
	for _, k := range []string{"central_desired", "returned_state"} {
		if state, ok := v[k]; ok {
			m, ok := state.(map[string]any)
			if !ok {
				return diagnostic.Known("access.authority", "integrity", errors.New("invalid authority projection"))
			}
			r, ok := m["spec"].(protocol.Resource)
			if !ok {
				return diagnostic.Known("access.authority", "integrity", errors.New("invalid resource projection"))
			}
			if err := p.resource(op, node, "", r); err != nil {
				return err
			}
		}
	}
	return nil
}

// A service selection by dependency Node still needs the service and all
// other participants' grants; filter the catalog, not the grants.
func (p accessPrincipal) serviceBrowse(q BrowseQuery) (BrowseQuery, error) {
	node := q.Node
	q.Node = ""
	q, err := p.browse("services", q, false)
	q.Node = node
	return q, err
}
