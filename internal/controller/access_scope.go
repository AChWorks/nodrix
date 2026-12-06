package controller

import (
	"encoding/json"
	"errors"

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
	q.accessScope = []accessPair{}
	for _, g := range p.Grants {
		if !accessMatch(g.Operation, op) || !accessMatch(g.Action, "") || nodeWide && g.Resource != "*" || q.Node != "" && !accessMatch(g.Node, q.Node) {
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
	}{p.ID, p.Revision, q.accessScope})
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
func (p accessPrincipal) resource(op, node, action string, r protocol.Resource) error {
	if err := p.require(op, node, r.Key(), action); err != nil {
		return err
	}
	if r.Route != nil {
		if err := p.require(op, node, r.Route.Attachment().Key(), action); err != nil {
			return err
		}
	}
	if r.Probe != nil {
		return p.dependencies(op, action, r.Probe.Spec.NativeDependencies())
	}
	return nil
}
func (p accessPrincipal) direction(op, action string, d protocol.PathDirection) error {
	for _, end := range []protocol.PathEndpoint{d.Sender, d.Receiver} {
		// A path workload selects both endpoint hosts, not just the attached
		// resource. Dependency authority never grants arbitrary host effects.
		if err := p.require(op, end.Node, "*", action); err != nil {
			return err
		}
		if err := p.dependencies(op, action, end.Dependencies); err != nil {
			return err
		}
	}
	return nil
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
