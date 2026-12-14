package controller

import (
	"context"
	"slices"
	"time"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

// Page-scoped, read-only operator projection, not a new catalog or live
// health monitor. Nil components mean the independently scoped read was
// not available to the principal, never an observed count of zero.
type NodeFleetSnapshot struct {
	AsOf  time.Time
	Nodes map[string]*NodeFleetEntry
}
type NodeFleetEntry struct {
	Discovery   *NodeFleetDiscovery
	Resources   *NodeFleetResources
	Connections *NodeConnectionCounts
	Instances   *NodeInstanceCounts
}
type NodeFleetObservation struct {
	Selection RetainedSelection
	Source    *evidence.SourceFreshness
	Receipt   *evidence.ReceiptFreshness
}
type NodeFleetDiscovery struct {
	NodeFleetObservation
	Report *evidence.CapabilityEvidence
}
type NodeFleetResources struct {
	NodeFleetObservation
	Capacity                        *CapacityObservation
	CapacityAllowed, HistoryAllowed bool
	ObservedAt                      time.Time
	LogicalCPUs                     *uint64
	Interfaces                      []evidence.NodeInterfaceReading
}
type NodeConnectionCounts struct{ Connections, Peers int }
type NodeInstanceCounts struct{ Present, Unqualified int64 }

func fleetObservation(r retainedResult) NodeFleetObservation {
	out := NodeFleetObservation{Selection: r.selection}
	if r.candidate != nil {
		out.Source = &r.candidate.Source
		out.Receipt = &r.candidate.Receipt
	}
	return out
}
func fleetDiscovery(r retainedResult) *NodeFleetDiscovery {
	out := &NodeFleetDiscovery{NodeFleetObservation: fleetObservation(r)}
	// A partial/incomparable frontier must not select a unique address list.
	// A uniquely retained but stale report is still historical evidence.
	if r.selection.State == "unique_retained" && r.candidate != nil {
		sample := r.candidate.Observation.(evidence.CapabilityEvidence)
		out.Report = &sample
	}
	return out
}
func fleetResources(r retainedResult, capacity, history bool) *NodeFleetResources {
	out := &NodeFleetResources{NodeFleetObservation: fleetObservation(r), CapacityAllowed: capacity, HistoryAllowed: history}
	if r.selection.State != "unique_retained" || r.candidate == nil {
		return out
	}
	sample := r.candidate.Observation.(evidence.NodeResourceEvidence)
	out.ObservedAt = sample.ObservedAt
	if capacity {
		ref := r.candidate.Reference
		v := capacityObservation(sample, evidence.ObservationRef{Stream: ref.Stream, Sequence: ref.Sequence, ReceivedAt: ref.ReceivedAt})
		out.Capacity = &v
	}
	if !history {
		return out
	}
	if cpu := sample.CPU; cpu.Value != nil && (cpu.State == "observed" || cpu.State == "partial") {
		out.LogicalCPUs = cpu.Value.LogicalCPUs
	}
	if n := sample.Network; n.Value != nil && (n.State == "observed" || n.State == "partial") {
		out.Interfaces = n.Value.Interfaces
	}
	return out
}

// Existing node selection controls the page. Additional evidence follows
// existing capabilities/capacity/connections/resources grants. Revalidate
// the human session in the same read-only snapshot as the supplement.
func (s *Store) ReadNodeFleet(ctx context.Context, nodes []string, detail bool) (NodeFleetSnapshot, error) {
	return s.readNodeFleet(ctx, nodes, detail, nil)
}
func (h *HumanAccess) ReadNodeFleet(ctx context.Context, session HumanAccessSession, nodes []string, detail bool) (NodeFleetSnapshot, error) {
	return h.store.readNodeFleet(ctx, nodes, detail, &session)
}
func (s *Store) readNodeFleet(ctx context.Context, nodes []string, detail bool, session *HumanAccessSession) (NodeFleetSnapshot, error) {
	out := NodeFleetSnapshot{Nodes: map[string]*NodeFleetEntry{}}
	if len(nodes) == 0 {
		return out, nil
	}
	nodes = slices.Clone(nodes)
	slices.Sort(nodes)
	nodes = slices.Compact(nodes)
	for _, id := range nodes {
		if !protocol.ValidID(id) {
			return NodeFleetSnapshot{}, ErrBrowseQuery
		}
	}
	tx, at, err := beginBrowse(ctx, s)
	if err != nil {
		return out, err
	}
	defer tx.Rollback(ctx)
	out.AsOf = at
	var principal *accessPrincipal
	if session != nil {
		a, e := s.readHumanSession(ctx, tx, *session)
		if e != nil {
			return NodeFleetSnapshot{}, e
		}
		b, e := a.binding("web")
		if e != nil {
			return NodeFleetSnapshot{}, e
		}
		p := a.principal(b, nil)
		principal = &p
	}
	var capabilityScopes, resourceScopes []retainedScope
	var connectionNodes, instanceNodes []string
	var resourceAccess []accessPair
	for _, id := range nodes {
		if principal != nil {
			op := "nodes"
			if detail {
				op = "node"
			}
			if err = principal.require(op, id, "*", ""); err != nil {
				return NodeFleetSnapshot{}, err
			}
		}
		row := &NodeFleetEntry{}
		out.Nodes[id] = row
		if principal == nil || principal.allows("capabilities", id, "*", "") {
			capabilityScopes = append(capabilityScopes, retainedScope{id, s.epoch, protocol.TelemetryCapabilityResource})
		}
		if detail && (principal == nil || principal.allows("capacity", id, protocol.TelemetryNodeResource, "") || principal.allows("history", id, protocol.TelemetryNodeResource, "")) {
			resourceScopes = append(resourceScopes, retainedScope{id, s.epoch, protocol.TelemetryNodeResource})
		}
		if principal == nil {
			row.Connections = &NodeConnectionCounts{}
			connectionNodes = append(connectionNodes, id)
			row.Instances = &NodeInstanceCounts{}
			instanceNodes = append(instanceNodes, id)
			continue
		}
		if _, e := principal.browse("connections", BrowseQuery{Node: id}, false); e == nil {
			row.Connections = &NodeConnectionCounts{}
			connectionNodes = append(connectionNodes, id)
		}
		if _, e := principal.browse("resources", BrowseQuery{Node: id}, false); e == nil {
			row.Instances = &NodeInstanceCounts{}
			instanceNodes = append(instanceNodes, id)
		}
	}
	if principal != nil && len(instanceNodes) > 0 {
		q, e := principal.browse("resources", BrowseQuery{}, false)
		if e != nil {
			return NodeFleetSnapshot{}, e
		}
		resourceAccess = q.accessScope
	}
	// Do not convert missing nodes into observed zero-count rows.
	var found int
	if err = tx.QueryRow(ctx, "SELECT count(*) FROM nodes WHERE id=ANY($1::text[])", nodes).Scan(&found); err != nil {
		return NodeFleetSnapshot{}, err
	}
	if found != len(nodes) {
		return NodeFleetSnapshot{}, pgx.ErrNoRows
	}
	policy := DefaultDiscoveryPolicy()
	if len(capabilityScopes) > 0 {
		rr, e := readRetainedSelections[evidence.CapabilityEvidence](ctx, s, tx, at, capabilityScopes, policy.SourceMaxAge, policy.ReceiptMaxAge)
		if e != nil {
			return NodeFleetSnapshot{}, e
		}
		for i, r := range rr {
			out.Nodes[capabilityScopes[i].Node].Discovery = fleetDiscovery(r)
		}
	}
	if len(resourceScopes) > 0 {
		rr, e := readRetainedSelections[evidence.NodeResourceEvidence](ctx, s, tx, at, resourceScopes, policy.SourceMaxAge, policy.ReceiptMaxAge)
		if e != nil {
			return NodeFleetSnapshot{}, e
		}
		for i, r := range rr {
			id := resourceScopes[i].Node
			out.Nodes[id].Resources = fleetResources(r, principal == nil || principal.allows("capacity", id, protocol.TelemetryNodeResource, ""), principal == nil || principal.allows("history", id, protocol.TelemetryNodeResource, ""))
		}
	}
	if len(instanceNodes) > 0 {
		if err = s.readFleetInstanceCounts(ctx, tx, out.Nodes, instanceNodes, resourceAccess); err != nil {
			return NodeFleetSnapshot{}, err
		}
	}
	if len(connectionNodes) > 0 {
		var allow connectionAuthorize
		if principal != nil {
			allow = principal.connectionAuthorizer("connections")
		}
		peers := map[string]map[string]struct{}{}
		for _, id := range connectionNodes {
			peers[id] = map[string]struct{}{}
		}
		err = s.visitConnections(ctx, tx, "", "", connectionNodes, "", 64, allow, func(c ConnectionSummary) (bool, error) {
			if c.Retired {
				return true, nil
			}
			for _, id := range c.Nodes {
				set, ok := peers[id]
				if !ok {
					continue
				}
				row := out.Nodes[id].Connections
				row.Connections++
				for _, peer := range c.Nodes {
					if peer != id {
						set[peer] = struct{}{}
					}
				}
			}
			return true, nil
		})
		if err != nil {
			return NodeFleetSnapshot{}, err
		}
		for id, set := range peers {
			out.Nodes[id].Connections.Peers = len(set)
		}
	}
	return out, diagnostic.Wrap("nodes.fleet.commit", tx.Commit(ctx))
}

// Count distinct authority keys, not members, jobs, historical revisions,
// or provider processes. Verified current-fence central absence wins over
// an older returned presence. An unqualified record remains a separate count.
func (s *Store) readFleetInstanceCounts(ctx context.Context, tx pgx.Tx, entries map[string]*NodeFleetEntry, nodes []string, scope []accessPair) error {
	rows, err := tx.Query(ctx, `WITH selected AS (
 SELECT a.node, CASE WHEN n.writer_generation=$2 THEN `+currentResourcePresence+` END AS present
 `+currentResourceRecordTables+` JOIN nodes n ON n.id=a.node
 WHERE a.node=ANY($1::text[]) AND split_part(a.resource,':',1) IN ('stl','backhaul','frp')
 AND ($3::jsonb IS NULL OR EXISTS(SELECT 1 FROM jsonb_to_recordset($3::jsonb) AS g(node text,resource text) WHERE (g.node='*' OR g.node=a.node) AND (g.resource='*' OR g.resource=a.resource)))
 ) SELECT node,count(*) FILTER(WHERE present),count(*) FILTER(WHERE present IS NULL) FROM selected GROUP BY node`, nodes, s.writerGeneration, accessSQLScope(scope))
	if err != nil {
		return diagnostic.Wrap("nodes.fleet.instances", err)
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		var c NodeInstanceCounts
		if err = rows.Scan(&id, &c.Present, &c.Unqualified); err != nil {
			return err
		}
		*entries[id].Instances = c
	}
	return rows.Err()
}

// Retained addresses are reported interface prefixes, not public/NAT
// reachability, SSH endpoints or selected management route.
func (d *NodeFleetDiscovery) Network() *engine.ConnectionNetwork {
	if d == nil || d.Report == nil {
		return nil
	}
	return d.Report.Network
}
