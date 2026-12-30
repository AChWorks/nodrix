package controller

import (
	"context"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

// The same selection drives the Owner view, scheduled discovery and the
// admission recheck. Keep each subject even when several share a destination.
func (s *Store) automaticTargets(ctx context.Context, tx pgx.Tx, at time.Time) ([]AutomaticTarget, error) {
	nodes, err := s.automaticNodes(ctx, tx, at, "")
	if err != nil {
		return nil, err
	}
	services, err := s.automaticServices(ctx, tx, "")
	if err != nil {
		return nil, err
	}
	return append(nodes, services...), nil
}

// Recheck just this subject before dispatch. Never substitute a different
// node or endpoint which happens to advertise the same IP.
func (s *Store) automaticTargetCurrent(ctx context.Context, tx pgx.Tx, at time.Time, want AutomaticTarget) (bool, error) {
	var targets []AutomaticTarget
	var err error
	switch {
	case want.Node != "" && want.Service == "" && want.Endpoint == "":
		targets, err = s.automaticNodes(ctx, tx, at, want.Node)
	case want.Node == "" && want.Service != "" && want.Endpoint != "":
		targets, err = s.automaticServices(ctx, tx, want.Service)
	default:
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return slices.ContainsFunc(targets, func(t AutomaticTarget) bool {
		return t.Node == want.Node && t.Service == want.Service && t.Endpoint == want.Endpoint && t.Address == want.Address && t.Method == want.Method && t.Port == want.Port
	}), nil
}

func (s *Store) automaticNodes(ctx context.Context, tx pgx.Tx, at time.Time, only string) ([]AutomaticTarget, error) {
	rows, err := tx.Query(ctx, `SELECT id FROM nodes WHERE enrolled AND NOT revoked
 AND writer_generation=$1 AND ($2='' OR id=$2) ORDER BY id`, s.writerGeneration, only)
	if err != nil {
		return nil, diagnostic.Wrap("automatic.nodes", err)
	}
	nodes, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, diagnostic.Wrap("automatic.nodes", err)
	}
	scopes := make([]retainedScope, len(nodes))
	for i, id := range nodes {
		scopes[i] = retainedScope{id, s.epoch, protocol.TelemetryCapabilityResource}
	}
	policy := DefaultDiscoveryPolicy()
	if n := s.publicOptions.NodeSourceAgeSeconds; n > 0 {
		policy.SourceMaxAge = time.Duration(n) * time.Second
	}
	if n := s.publicOptions.NodeReceiptAgeSeconds; n > 0 {
		policy.ReceiptMaxAge = time.Duration(n) * time.Second
	}
	reports, err := readRetainedSelections[evidence.CapabilityEvidence](ctx, s, tx, at, scopes, policy.SourceMaxAge, policy.ReceiptMaxAge)
	if err != nil {
		return nil, err
	}
	if len(nodes) == 0 {
		return nil, nil
	}
	overlays, err := automaticOverlays(ctx, tx, nodes)
	if err != nil {
		return nil, err
	}
	var out []AutomaticTarget
	for i, r := range reports {
		out = append(out, automaticNodeAddresses(nodes[i], fleetDiscovery(r), overlays[nodes[i]])...)
	}
	return out, nil
}

// Only usable addresses actually reported by this Agent are candidates.
// Do not source IPs from routes, binds, management paths or peer metadata.
func automaticNodeAddresses(node string, d *NodeFleetDiscovery, overlays map[string]bool) []AutomaticTarget {
	n := d.Network()
	if n == nil || !d.Fresh() || !d.Selection.NodeEnrolled || d.Selection.NodeRevoked || !n.Valid() {
		return nil
	}
	var out []AutomaticTarget
	seen := map[netip.Addr]bool{}
	for _, a := range n.Addresses {
		p, err := netip.ParsePrefix(a.Prefix)
		if err != nil || !a.Candidate || !evidence.PublicProbeAddress(p.Addr()) || seen[p.Addr()] {
			continue
		}
		if overlays["if:"+a.Interface] || overlays[p.Addr().String()] {
			continue
		}
		seen[p.Addr()] = true
		out = append(out, AutomaticTarget{Node: node, Address: p.Addr().String(), Method: "ping"})
	}
	return out
}

// Overlay prefixes may look globally routable. Treat managed link intent
// (including in-flight setup) only as an exclusion, never as a target.
func automaticOverlays(ctx context.Context, tx pgx.Tx, nodes []string) (map[string]map[string]bool, error) {
	rows, err := tx.Query(ctx, `SELECT node,spec->'link',NULL::jsonb FROM desired WHERE node=ANY($1) AND resource LIKE 'stl:%'
 UNION ALL SELECT node,spec->'link',NULL::jsonb FROM returned_state WHERE node=ANY($1) AND resource LIKE 'stl:%'
 UNION ALL SELECT node,command#>'{resource,link}',command#>'{quick_pairing,selection}' FROM jobs
 WHERE node=ANY($1) AND resource LIKE 'stl:%' AND state IN ('queued','dispatched','uncertain')`, nodes)
	if err != nil {
		return nil, diagnostic.Wrap("automatic.overlays", err)
	}
	defer rows.Close()
	out := map[string]map[string]bool{}
	for rows.Next() {
		var node string
		var link *protocol.Link
		var pairing *protocol.STLQuickPairing
		if err = rows.Scan(&node, &link, &pairing); err != nil {
			return nil, diagnostic.Wrap("automatic.overlays", err)
		}
		if pairing != nil {
			r, e := pairing.Reservation(node)
			if e != nil {
				return nil, diagnostic.Wrap("automatic.overlay_reservation", e)
			}
			link = r.Link
		}
		if link == nil {
			continue
		}
		if out[node] == nil {
			out[node] = map[string]bool{}
		}
		if p, e := netip.ParsePrefix(link.Local); e == nil {
			out[node][p.Addr().String()] = true
		}
		if link.Carrier != nil && link.Carrier.Interface != "" {
			out[node]["if:"+link.Carrier.Interface] = true
		}
	}
	return out, diagnostic.Wrap("automatic.overlays", rows.Err())
}

func (s *Store) automaticServices(ctx context.Context, tx pgx.Tx, only string) ([]AutomaticTarget, error) {
	rows, err := tx.Query(ctx, "SELECT "+serviceColumns+` FROM services s JOIN service_revisions r
 ON r.service=s.id AND r.revision=s.revision WHERE r.writer_generation=$1 AND ($2='' OR s.id=$2)
 ORDER BY s.id`, s.writerGeneration, only)
	if err != nil {
		return nil, diagnostic.Wrap("automatic.services", err)
	}
	defer rows.Close()
	var out []AutomaticTarget
	for rows.Next() {
		r, e := scanService(rows)
		if e != nil {
			return nil, e
		}
		out = append(out, automaticIngress(r)...)
	}
	return out, diagnostic.Wrap("automatic.services", rows.Err())
}

func automaticIngress(r ServiceRecord) []AutomaticTarget {
	if r.Retired {
		return nil
	}
	// A binding with an empty endpoint list is a service-wide dependency.
	byEndpoint := make(map[string][]InspectSelection)
	var shared []InspectSelection
	for _, b := range r.Bindings {
		if len(b.Endpoints) == 0 {
			shared = append(shared, b.Selection)
		}
		for _, id := range b.Endpoints {
			byEndpoint[id] = append(byEndpoint[id], b.Selection)
		}
	}
	var out []AutomaticTarget
	for _, e := range r.Endpoints {
		ip, err := netip.ParseAddr(e.Address)
		if e.Role != "ingress" || err != nil || !evidence.PublicProbeAddress(ip) {
			continue
		}
		t := AutomaticTarget{Service: r.ID, Endpoint: e.ID, Address: ip.String(), Method: "ping"}
		// Other protocols get host reachability only. Do not infer a TCP listener.
		switch strings.ToLower(e.Protocol) {
		case "tcp", "http", "https":
			if e.Port != 0 {
				t.Method, t.Port = "tcp", e.Port
			}
		}
		t.Bindings = slices.Concat(shared, byEndpoint[e.ID])
		out = append(out, t)
	}
	return out
}

// Node reachability follows explicit participants. An ingress is relevant
// only through its exact retained dependency, never an IP or resource-name match.
func automaticForConnection(targets []AutomaticTarget, d ConnectionDetail) []AutomaticTarget {
	if d.Retired || d.CurrentRevision != d.Revision || d.Group != nil && d.Group.WriterGeneration != d.CurrentWriterGeneration {
		return nil
	}
	members := map[accessPair]InspectSelection{}
	for _, m := range d.Evidence.Members {
		if m.RecordState == "retained_match" && m.Current != nil && m.Current.Present {
			members[accessPair{m.Selection.Node, m.Selection.Resource}] = m.Selection
		}
	}
	matches := func(b InspectSelection) bool {
		member, ok := members[accessPair{b.Node, b.Resource}]
		return ok && samePairSelection(member, b)
	}
	var out []AutomaticTarget
	for _, t := range targets {
		if t.Node != "" && slices.Contains(d.Nodes, t.Node) || slices.ContainsFunc(t.Bindings, matches) {
			out = append(out, t)
		}
	}
	return out
}
