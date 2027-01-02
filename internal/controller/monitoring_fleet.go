package controller

import (
	"context"
	"maps"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// MonitoringFleetPage is a read-only, in-process projection for the
// ordinary Monitoring landing page. It uses the existing Node catalog and
// gauge selection in one snapshot. Summary covers all matching registered
// nodes, while Coverage and individual gauges describe only this page.
type MonitoringFleetPage struct {
	trends    map[string]fleetTrend
	NodeRates map[string]*NodeIntervalRates
	Nodes     BrowsePage[protocol.NodeInventory]
	Resources map[string]*NodeFleetResources
	Links     map[string]*MonitoringFleetLink
	Coverage  MonitoringFleetCoverage
	Summary   MonitoringFleetSummary
}

// Coverage describes only the nodes on this authorized page. A recent
// retained resource sample is not a guarantee of collection continuity,
// valid individual gauges, or present node health.
type MonitoringFleetCoverage struct {
	Total, Recent, Stale, Unqualified, OutsideScope int
}

func monitoringFleetCoverage(nodes []protocol.NodeInventory, resources map[string]*NodeFleetResources) MonitoringFleetCoverage {
	var out MonitoringFleetCoverage
	for _, node := range nodes {
		out.add(resources[node.Node])
	}
	return out
}

// add records one visible inventory row and reports whether its sample
// qualifies for current aggregates. An absent grant is not a missing sample.
func (c *MonitoringFleetCoverage) add(r *NodeFleetResources) bool {
	c.Total++
	switch {
	case r == nil:
		c.OutsideScope++
	case r.Selection.State != "unique_retained" || r.Source == nil || r.Receipt == nil:
		c.Unqualified++
	case r.Source.State == "stale" || r.Receipt.State == "stale":
		c.Stale++
	case r.Source.State == "recent" && r.Receipt.State == "recent":
		c.Recent++
		return true
	default:
		c.Unqualified++
	}
	return false
}

type MonitoringFleetSummary struct {
	MonitoringFleetCoverage
	MemoryNodes                int
	OldestMemory, LatestMemory time.Time
	usedBytes, totalBytes      float64
	// Bound the quick links independently of aggregate coverage.
	Preview []protocol.NodeInventory
}

// Weight the ratio by bytes. Floating-point sums avoid uint64 wrap across
// hosts and are used only for display, never for admission or accounting.
func (m MonitoringFleetSummary) MemoryFraction() *float64 {
	if m.totalBytes == 0 {
		return nil
	}
	v := m.usedBytes / m.totalBytes
	return &v
}

func (m *MonitoringFleetSummary) include(nodes []protocol.NodeInventory, resources map[string]*NodeFleetResources, preview int64) {
	for _, n := range nodes {
		if n.Revoked {
			continue
		}
		if int64(len(m.Preview)) < preview {
			m.Preview = append(m.Preview, n)
		}
		r := resources[n.Node]
		if !m.add(r) || r.Capacity == nil || r.ObservedAt.IsZero() {
			continue
		}
		g := r.Capacity.Capacity.MemoryUnavailable
		if g.State != "observed" || g.UsedBytes == nil || g.TotalBytes == nil || *g.TotalBytes == 0 || *g.UsedBytes > *g.TotalBytes {
			continue
		}
		if m.MemoryNodes == 0 || r.ObservedAt.Before(m.OldestMemory) {
			m.OldestMemory = r.ObservedAt
		}
		if r.ObservedAt.After(m.LatestMemory) {
			m.LatestMemory = r.ObservedAt
		}
		m.MemoryNodes++
		m.usedBytes += float64(*g.UsedBytes)
		m.totalBytes += float64(*g.TotalBytes)
	}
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
	// Only Monitoring renders minute trends alongside the current rates.
	out.trends = make(map[string]fleetTrend)
	out.NodeRates, err = s.pageRates(ctx, tx, at, out.Nodes.Items, principal, &out)
	if err != nil {
		return MonitoringFleetPage{}, err
	}
	return out, diagnostic.Wrap("monitoring.fleet.commit", tx.Commit(ctx))
}

func (s *Store) readMonitoringFleetFrom(ctx context.Context, tx pgx.Tx, at time.Time, q BrowseQuery, principal *accessPrincipal) (MonitoringFleetPage, error) {
	return s.monitoringFleetSnapshot(ctx, tx, at, q, principal, false)
}

// The Owner board can retain rows already examined for fleet totals.
// Never widen a scoped monitoring query or repeat the telemetry scan.
func (s *Store) monitoringFleetSnapshot(ctx context.Context, tx pgx.Tx, at time.Time, q BrowseQuery, principal *accessPrincipal, board bool) (MonitoringFleetPage, error) {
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
	// Reuse the first page when possible. A later page starts a new snapshot:
	// replay only the query, never trust a client-supplied cursor as a total.
	// Retain the authorized search, group, contact and capability scopes.
	var preview int64
	if principal == nil {
		preview = s.operatingDefaults().NodePreview
	}
	if q.Cursor == "" {
		out.Summary.include(out.Nodes.Items, out.Resources, preview)
		if out.Nodes.NextCursor == "" {
			return out, nil
		}
		q.Cursor = out.Nodes.NextCursor
	} else {
		q.Cursor = ""
	}
	q.Limit = 64 // inventory scan batch, independent of requested display size
	for {
		page, e := s.listNodesFrom(ctx, tx, at, q)
		if e != nil {
			return MonitoringFleetPage{}, e
		}
		ids = ids[:0]
		for _, n := range page.Items {
			if !n.Revoked {
				ids = append(ids, n.Node)
			}
		}
		gauges, e := s.readFleetResources(ctx, tx, at, ids, principal, false)
		if e != nil {
			return MonitoringFleetPage{}, e
		}
		out.Summary.include(page.Items, gauges, preview)
		if board && principal == nil {
			out.Nodes.Items = append(out.Nodes.Items, page.Items...)
			out.Nodes.NextCursor = page.NextCursor
			if out.Resources == nil {
				out.Resources = make(map[string]*NodeFleetResources)
			}
			maps.Copy(out.Resources, gauges)
			if page.NextCursor == "" {
				out.Coverage = monitoringFleetCoverage(out.Nodes.Items, out.Resources)
			}
		}
		if page.NextCursor == "" {
			break
		}
		q.Cursor = page.NextCursor
	}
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
