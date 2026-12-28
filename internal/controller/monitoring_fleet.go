package controller

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// MonitoringFleetPage is a read-only, in-process projection for the
// ordinary Monitoring landing page. It uses the existing Node catalog and
// gauge selection in one snapshot. The page is not a whole-fleet scan,
// health diagnosis, collection-policy read, or a new public API.
type MonitoringFleetPage struct {
	Nodes     BrowsePage[protocol.NodeInventory]
	Resources map[string]*NodeFleetResources
	Links     map[string]*MonitoringFleetLink
	Coverage  MonitoringFleetCoverage
}

// Coverage describes only the nodes on this authorized page. A recent
// retained resource sample is not a guarantee of collection continuity,
// valid individual gauges, or present node health.
type MonitoringFleetCoverage struct {
	Total, Recent, Stale, Unqualified, OutsideScope int
}

func monitoringFleetCoverage(nodes []protocol.NodeInventory, resources map[string]*NodeFleetResources) MonitoringFleetCoverage {
	out := MonitoringFleetCoverage{Total: len(nodes)}
	for _, node := range nodes {
		r := resources[node.Node]
		switch {
		case r == nil:
			out.OutsideScope++
		case r.Selection.State != "unique_retained" || r.Source == nil || r.Receipt == nil:
			out.Unqualified++
		case r.Source.State == "stale" || r.Receipt.State == "stale":
			out.Stale++
		case r.Source.State == "recent" && r.Receipt.State == "recent":
			out.Recent++
		default:
			out.Unqualified++
		}
	}
	return out
}

type MonitoringFleetLink struct {
	Resource string
}

func (s *Store) ReadMonitoringFleet(ctx context.Context, q BrowseQuery) (MonitoringFleetPage, error) {
	return s.readMonitoringFleet(ctx, q, nil)
}

func (h *HumanAccess) ReadMonitoringFleet(ctx context.Context, session HumanAccessSession, q BrowseQuery) (MonitoringFleetPage, error) {
	return h.store.readMonitoringFleet(ctx, q, &session)
}

func (s *Store) readMonitoringFleet(ctx context.Context, q BrowseQuery, session *HumanAccessSession) (MonitoringFleetPage, error) {
	var out MonitoringFleetPage
	tx, at, err := beginBrowse(ctx, s)
	if err != nil {
		return out, err
	}
	defer tx.Rollback(ctx)
	var principal *accessPrincipal
	if session != nil {
		a, e := s.readHumanSession(ctx, tx, *session)
		if e != nil {
			return out, e
		}
		b, e := a.binding("web")
		if e != nil {
			return out, e
		}
		p := a.principal(b, nil)
		principal = &p
		q, err = p.browseActions("nodes", q, true, "monitoring-fleet", "")
		if err != nil {
			return out, err
		}
	}
	out, err = s.readMonitoringFleetFrom(ctx, tx, at, q, principal)
	if err != nil {
		return MonitoringFleetPage{}, err
	}
	return out, diagnostic.Wrap("monitoring.fleet.commit", tx.Commit(ctx))
}

func (s *Store) readMonitoringFleetFrom(ctx context.Context, tx pgx.Tx, at time.Time, q BrowseQuery, principal *accessPrincipal) (MonitoringFleetPage, error) {
	var out MonitoringFleetPage
	var err error
	out.Nodes, err = s.listNodesFrom(ctx, tx, at, q)
	if err != nil {
		return MonitoringFleetPage{}, err
	}
	ids := make([]string, 0, len(out.Nodes.Items))
	out.Links = make(map[string]*MonitoringFleetLink, len(out.Nodes.Items))
	for _, n := range out.Nodes.Items {
		ids = append(ids, n.Node)
		if link, ok := monitoringFleetLink(principal, n.Node); ok {
			out.Links[n.Node] = &link
		}
	}
	out.Resources, err = s.readFleetResources(ctx, tx, at, ids, principal, false)
	if err != nil {
		return MonitoringFleetPage{}, err
	}
	out.Coverage = monitoringFleetCoverage(out.Nodes.Items, out.Resources)
	return out, nil
}

// Do not create an inventory prerequisite for exact telemetry reads.
// Links are hints from the current grants; exact reads still check their
// own scopes. An exact history-only grant selects its actual resource,
// instead of linking to an all-resource history request it cannot read.
func monitoringFleetLink(p *accessPrincipal, node string) (MonitoringFleetLink, bool) {
	if p == nil || p.allows("history", node, "*", "") {
		return MonitoringFleetLink{}, true
	}
	for _, g := range p.Grants {
		if accessMatch(g.Operation, "history") && accessMatch(g.Node, node) && accessMatch(g.Action, "") && protocol.TelemetryKind(g.Resource) != "" {
			return MonitoringFleetLink{Resource: g.Resource}, true
		}
	}
	if p.allows("capacity", node, protocol.TelemetryNodeResource, "") || p.allows("streams", node, "*", "") {
		return MonitoringFleetLink{}, true
	}
	return MonitoringFleetLink{}, false
}
