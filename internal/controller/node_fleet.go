package controller

import (
	"context"
	"errors"
	"slices"
	"strings"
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
	Epoch string
	AsOf  time.Time
	Nodes map[string]*NodeFleetEntry
}
type NodeFleetEntry struct {
	Discovery   *NodeFleetDiscovery
	Resources   *NodeFleetResources
	CPU         *NodeFleetCPU
	Connections *NodeConnectionCounts
	Instances   *NodeInstanceCounts
	// A compact first page for an explicit detail view. The existing
	// connection catalog remains the unbounded, paginated browse path.
	ConnectionPreview                      []NodeFleetConnection
	Services                               *BrowsePage[ServiceSummary]
	Paths                                  *BrowsePage[PathRunSummary]
	PathNodeNames                          map[string]string
	SelectedConnection                     *ConnectionDetail
	SelectedPath                           *PathRunView
	ConnectionUnavailable, PathUnavailable bool
}
type NodeFleetConnection struct {
	ConnectionSummary
	CanDetail bool
	Peers     []NodeFleetPeer
}
type NodeFleetPeer struct {
	ID, Name  string
	CanDetail bool
}

const nodeConnectionPreviewSize = 8

type NodeFleetObservation struct {
	Selection RetainedSelection
	Source    *evidence.SourceFreshness
	Receipt   *evidence.ReceiptFreshness
}

// Fresh requires both observation and receipt freshness for the same unique sample.
func (o NodeFleetObservation) Fresh() bool {
	return o.Selection.State == "unique_retained" && o.Source != nil && o.Source.State == "recent" && o.Receipt != nil && o.Receipt.State == "recent"
}

// CurrentRates uses the same authorized history scan as CPU. Never expose the
// source history or treat a capacity grant alone as a history grant.
func (e *NodeFleetEntry) CurrentRates() *NodeIntervalRates {
	if e == nil || e.CPU == nil || !e.CPU.Fresh() {
		return nil
	}
	return e.CPU.rates
}

type NodeFleetDiscovery struct {
	NodeFleetObservation
	Report *evidence.CapabilityEvidence
}
type NodeFleetResources struct {
	head CounterObservationRef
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
	ref := r.candidate.Reference
	out.head = ref
	if capacity {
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

// Select the same unique retained resource evidence for a page of Nodes.
// The monitoring landing page requests gauges only; Node detail additionally
// projects independently authorized history fields. Neither path reads a
// separate history page per Node or changes collection policy.
func (s *Store) readFleetResources(ctx context.Context, tx pgx.Tx, at time.Time, nodes []string, principal *accessPrincipal, includeHistory bool) (map[string]*NodeFleetResources, error) {
	out := make(map[string]*NodeFleetResources, len(nodes))
	var scopes []retainedScope
	type permission struct{ capacity, history bool }
	permissions := make([]permission, 0, len(nodes))
	for _, id := range nodes {
		capacity := principal == nil || principal.allows("capacity", id, protocol.TelemetryNodeResource, "")
		history := includeHistory && (principal == nil || principal.allows("history", id, protocol.TelemetryNodeResource, ""))
		if capacity || history {
			scopes = append(scopes, retainedScope{id, s.epoch, protocol.TelemetryNodeResource})
			permissions = append(permissions, permission{capacity, history})
		}
	}
	if len(scopes) == 0 {
		return out, nil
	}
	policy := DefaultDiscoveryPolicy()
	rr, err := readRetainedSelections[evidence.NodeResourceEvidence](ctx, s, tx, at, scopes, policy.SourceMaxAge, policy.ReceiptMaxAge)
	if err != nil {
		return nil, err
	}
	for i, r := range rr {
		p := permissions[i]
		out[scopes[i].Node] = fleetResources(r, p.capacity, p.history)
	}
	return out, nil
}

// Existing node selection controls the page. Additional evidence follows
// existing capabilities/capacity/connections/resources grants. Revalidate
// the human session in the same read-only snapshot as the supplement.
func (s *Store) ReadNodeFleet(ctx context.Context, nodes []string, detail bool) (NodeFleetSnapshot, error) {
	return s.readNodeFleet(ctx, nodes, detail, nil, NodeFleetSelection{})
}
func (h *HumanAccess) ReadNodeFleet(ctx context.Context, session HumanAccessSession, nodes []string, detail bool) (NodeFleetSnapshot, error) {
	return h.store.readNodeFleet(ctx, nodes, detail, &session, NodeFleetSelection{})
}

type NodeFleetSelection struct {
	Connection *ConnectionSelection
	PathRun    string
	PathCursor string
}

func (s *Store) ReadNodeFleetDetail(ctx context.Context, node string, sel NodeFleetSelection) (NodeFleetSnapshot, error) {
	return s.readNodeFleet(ctx, []string{node}, true, nil, sel)
}
func (h *HumanAccess) ReadNodeFleetDetail(ctx context.Context, session HumanAccessSession, node string, sel NodeFleetSelection) (NodeFleetSnapshot, error) {
	return h.store.readNodeFleet(ctx, []string{node}, true, &session, sel)
}
func (s *Store) readNodeFleet(ctx context.Context, nodes []string, detail bool, session *HumanAccessSession, selection NodeFleetSelection) (NodeFleetSnapshot, error) {
	out := NodeFleetSnapshot{Epoch: s.epoch, Nodes: map[string]*NodeFleetEntry{}}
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
	var capabilityScopes []retainedScope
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
	// Inventory needs the same independently authorized capacity gauge as
	// detail. Raw history fields remain detail-only. Interval estimates in both views
	// require independent history authorization.
	resources, e := s.readFleetResources(ctx, tx, at, nodes, principal, detail)
	if e != nil {
		return NodeFleetSnapshot{}, e
	}
	for id, resource := range resources {
		out.Nodes[id].Resources = resource
	}
	if err = s.readFleetCPU(ctx, tx, at, nodes, principal, out.Nodes); err != nil {
		return NodeFleetSnapshot{}, err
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
		err = s.visitConnections(ctx, tx, "", "", connectionNodes, "", 64, allow, func(c ConnectionSummary, scope []accessPair, _ []CreationPairMember) (bool, error) {
			if c.Retired {
				return true, nil
			}
			for _, id := range c.Nodes {
				set, ok := peers[id]
				if !ok {
					continue
				}
				entry := out.Nodes[id]
				entry.Connections.Connections++
				if detail && len(entry.ConnectionPreview) < nodeConnectionPreviewSize {
					preview := NodeFleetConnection{ConnectionSummary: c, CanDetail: principal == nil || principal.requirePairs("connection_detail", "", scope) == nil}
					for _, peer := range c.Nodes {
						if peer != id {
							preview.Peers = append(preview.Peers, NodeFleetPeer{ID: peer, Name: peer, CanDetail: principal == nil || principal.allows("node", peer, "*", "")})
						}
					}
					entry.ConnectionPreview = append(entry.ConnectionPreview, preview)
				}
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
		if detail {
			if err = s.fillFleetPeerNames(ctx, tx, out.Nodes, principal); err != nil {
				return NodeFleetSnapshot{}, err
			}
		}
	}
	if detail {
		for _, id := range nodes {
			if err = s.fillFleetConnectivity(ctx, tx, at, id, out.Nodes[id], principal, selection); err != nil {
				return NodeFleetSnapshot{}, err
			}
		}
	}
	return out, diagnostic.Wrap("nodes.fleet.commit", tx.Commit(ctx))
}

// Connection authority exposes participant IDs, not their private Node
// labels. Resolve names only with an independent Node read grant, in one
// batch over the displayed preview (never one lookup per connection).
func (s *Store) fillFleetPeerNames(ctx context.Context, tx pgx.Tx, entries map[string]*NodeFleetEntry, principal *accessPrincipal) error {
	var ids []string
	for _, entry := range entries {
		for _, c := range entry.ConnectionPreview {
			for _, p := range c.Peers {
				if p.CanDetail || principal == nil || principal.allows("nodes", p.ID, "*", "") {
					ids = append(ids, p.ID)
				}
			}
		}
	}
	if len(ids) == 0 {
		return nil
	}
	slices.Sort(ids)
	ids = slices.Compact(ids)
	rows, err := tx.Query(ctx, "SELECT nodes.id,"+nodeMetadataJSON+" FROM nodes LEFT JOIN node_metadata m ON m.node=nodes.id WHERE nodes.id=ANY($1::text[])", ids)
	if err != nil {
		return diagnostic.Wrap("nodes.fleet.peers", err)
	}
	defer rows.Close()
	names := map[string]string{}
	for rows.Next() {
		var id string
		var raw []byte
		if err = rows.Scan(&id, &raw); err != nil {
			return err
		}
		m, e := decodeNodeMetadata(raw)
		if e != nil {
			return e
		}
		if m != nil {
			names[id] = strings.TrimSpace(m.Labels["name"])
		}
	}
	if err = rows.Err(); err != nil {
		return err
	}
	for _, entry := range entries {
		for i := range entry.ConnectionPreview {
			for j := range entry.ConnectionPreview[i].Peers {
				p := &entry.ConnectionPreview[i].Peers[j]
				if name := names[p.ID]; name != "" {
					p.Name = name
				}
			}
		}
	}
	return nil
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

// These are bounded previews of existing catalogs. A selected exact record
// follows its own read grant independently of the list grant, and must
// actually involve this Node. No live probes or configuration effects.
func (s *Store) fillFleetConnectivity(ctx context.Context, tx pgx.Tx, at time.Time, node string, entry *NodeFleetEntry, principal *accessPrincipal, selection NodeFleetSelection) error {
	q := BrowseQuery{Node: node, Limit: nodeConnectionPreviewSize}
	var allowService connectionAuthorize
	serviceQ, serviceErr := q, error(nil)
	if principal != nil {
		serviceQ, serviceErr = principal.serviceBrowse(q)
		allowService = func(pairs []accessPair) error { return principal.requirePairs("service", "", pairs) }
	}
	if serviceErr == nil {
		page, err := s.listServicesFrom(ctx, tx, at, serviceQ, allowService)
		if err != nil {
			return err
		}
		entry.Services = &page
	} else if !errors.Is(serviceErr, ErrDenied) {
		return serviceErr
	}
	if principal == nil || principal.allows("path_runs", "*", "*", "") {
		pathQ := q
		pathQ.Cursor = selection.PathCursor
		page, err := s.listPathRunsFrom(ctx, tx, at, pathQ)
		if err != nil {
			return err
		}
		entry.Paths = &page
		var ids []string
		for _, item := range page.Items {
			for _, id := range []string{item.Sender, item.Receiver} {
				if principal == nil || principal.allows("node", id, "*", "") || principal.allows("nodes", id, "*", "") {
					ids = append(ids, id)
				}
			}
		}
		entry.PathNodeNames, err = pathNodeNames(ctx, tx, ids)
		if err != nil {
			return err
		}
	}
	if sel := selection.Connection; sel != nil {
		entry.ConnectionUnavailable = true
		if protocol.ValidID(sel.ID) && validConnectionKind(sel.Kind) && sel.Revision == 0 {
			d, members, err := s.connectionFrom(ctx, tx, *sel)
			if err != nil && !errors.Is(err, pgx.ErrNoRows) {
				return err
			}
			if err == nil && slices.Contains(d.Nodes, node) && (principal == nil || principal.requirePairs("connection_detail", "", connectionReadScope(d, members)) == nil) {
				var allowJob func(protocol.Command) bool
				if principal != nil {
					allowJob = func(c protocol.Command) bool { return principal.command("job", c, false) == nil }
				}
				d, err = s.qualifyConnectionDetail(ctx, tx, at, DefaultDiscoveryPolicy(), d, members, allowJob)
				if err != nil {
					return err
				}
				entry.SelectedConnection, entry.ConnectionUnavailable = &d, false
			}
		}
	}
	if selection.PathRun != "" {
		entry.PathUnavailable = true
		if protocol.ValidID(selection.PathRun) {
			v, err := s.readPathRun(ctx, tx, selection.PathRun)
			if err != nil && !errors.Is(err, pgx.ErrNoRows) {
				return err
			}
			if err == nil && slices.ContainsFunc(v.Intent.Directions, func(d protocol.PathDirection) bool { return d.Sender.Node == node || d.Receiver.Node == node }) && (principal == nil || principal.pathView("path_run", v) == nil) {
				entry.SelectedPath, entry.PathUnavailable = &v, false
			}
		}
	}
	return nil
}
