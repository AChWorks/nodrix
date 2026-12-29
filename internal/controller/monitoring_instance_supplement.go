package controller

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

// Discovery describes configured adapter evidence on nodes represented in
// this inventory page; it is not an installed-instance or health count.
type MonitoringInstanceDiscovery struct {
	Node string
	*NodeFleetDiscovery
}

type MonitoringInstanceConnection struct {
	Kind, ID, Name string
	CanDetail      bool
}

func monitoringInstanceModeRole(r protocol.Resource) (string, string) {
	switch {
	case r.Link != nil:
		return r.Link.Backend, ""
	case r.Backhaul != nil:
		return r.Backhaul.Transport, r.Backhaul.Role
	case r.FRP != nil:
		switch {
		case r.FRP.Server != nil:
			return "", "server"
		case r.FRP.Client != nil:
			return "", "client"
		}
	}
	return "", ""
}

func monitoringInstanceMemberPosition(member InspectSelection, positions map[accessPair]int, selections map[accessPair]InspectSelection) (int, bool) {
	key := accessPair{member.Node, member.Resource}
	i, ok := positions[key]
	current, retained := selections[key]
	return i, ok && retained && samePairSelection(current, member)
}

func (s *Store) supplementInstanceDiscovery(ctx context.Context, tx pgx.Tx, at time.Time, out *MonitoringInstancePage, p *accessPrincipal) error {
	var nodes []string
	for _, row := range out.Items {
		nodes = append(nodes, row.Node)
	}
	slices.Sort(nodes)
	nodes = slices.Compact(nodes)

	var scopes []retainedScope
	for _, node := range nodes {
		if p == nil || p.allows("capabilities", node, "*", "") {
			scopes = append(scopes, retainedScope{node, s.epoch, protocol.TelemetryCapabilityResource})
		}
	}
	if len(scopes) > 0 {
		policy := DefaultDiscoveryPolicy()
		reports, err := readRetainedSelections[evidence.CapabilityEvidence](ctx, s, tx, at, scopes, policy.SourceMaxAge, policy.ReceiptMaxAge)
		if err != nil {
			return err
		}
		for i, report := range reports {
			out.Discovery = append(out.Discovery, MonitoringInstanceDiscovery{Node: scopes[i].Node, NodeFleetDiscovery: fleetDiscovery(report)})
		}
	}

	return nil
}

func (s *Store) supplementInstanceConnections(ctx context.Context, tx pgx.Tx, out *MonitoringInstancePage, p *accessPrincipal, positions map[accessPair]int, selections map[accessPair]InspectSelection) error {
	var allow connectionAuthorize
	if p != nil {
		_, err := p.browse("connections", BrowseQuery{}, false)
		if errors.Is(err, ErrDenied) {
			return nil
		}
		if err != nil {
			return err
		}
		allow = p.connectionAuthorizer("connections")
	}
	var connectionNodes []string
	for i := range out.Items {
		row := &out.Items[i]
		if p == nil || p.allows("connections", row.Node, row.Resource, "") {
			row.ConnectionsRead = true
			connectionNodes = append(connectionNodes, row.Node)
		}
	}
	if len(connectionNodes) == 0 {
		return nil
	}
	slices.Sort(connectionNodes)
	connectionNodes = slices.Compact(connectionNodes)
	visit := func(c ConnectionSummary, scope []accessPair, members []CreationPairMember) (bool, error) {
		if c.Retired {
			return true, nil
		}
		seen := map[int]bool{}
		for _, member := range members {
			if i, ok := monitoringInstanceMemberPosition(member.Selection, positions, selections); ok && !seen[i] {
				seen[i] = true
				out.Items[i].Connections = append(out.Items[i].Connections, MonitoringInstanceConnection{
					Kind: c.Kind, ID: c.ID, Name: c.Name,
					CanDetail: p == nil || p.requirePairs("connection_detail", "", scope) == nil,
				})
			}
		}
		return true, nil
	}
	// Validate full participant scope even though only page selections are linked.
	if err := visitInstanceConnectionGroups(ctx, tx, connectionNodes, allow, visit); err != nil {
		return err
	}
	keys := make([]accessPair, 0, len(selections))
	for key := range selections {
		if p == nil || p.allows("connections", key.Node, key.Resource, "") {
			keys = append(keys, key)
		}
	}
	if len(keys) == 0 {
		return orderInstanceConnections(ctx, tx, out)
	}
	if err := s.visitProjectedWorkflows(ctx, tx, connectionNodes, keys, allow, visit); err != nil {
		return err
	}
	return orderInstanceConnections(ctx, tx, out)
}

// The catalog orders using the database collation, which need not agree
// with Go's byte ordering even for valid IDs.
func orderInstanceConnections(ctx context.Context, tx pgx.Tx, out *MonitoringInstancePage) error {
	type identity struct{ id, kind string }
	unique := map[identity]bool{}
	var ids, kinds []string
	for _, item := range out.Items {
		for _, c := range item.Connections {
			key := identity{c.ID, c.Kind}
			if !unique[key] {
				unique[key] = true
				ids, kinds = append(ids, c.ID), append(kinds, c.Kind)
			}
		}
	}
	if len(ids) == 0 {
		return nil
	}
	rows, err := tx.Query(ctx, `SELECT id,kind FROM unnest($1::text[],$2::text[]) AS c(id,kind) ORDER BY id,kind`, ids, kinds)
	if err != nil {
		return err
	}
	defer rows.Close()
	order := make(map[identity]int, len(ids))
	for rows.Next() {
		var key identity
		if err := rows.Scan(&key.id, &key.kind); err != nil {
			return err
		}
		order[key] = len(order)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for i := range out.Items {
		slices.SortFunc(out.Items[i].Connections, func(a, b MonitoringInstanceConnection) int {
			return order[identity{a.ID, a.Kind}] - order[identity{b.ID, b.Kind}]
		})
	}
	return nil
}

func visitInstanceConnectionGroups(ctx context.Context, tx pgx.Tx, nodes []string, allow connectionAuthorize, visit func(ConnectionSummary, []accessPair, []CreationPairMember) (bool, error)) error {
	rows, err := tx.Query(ctx, `SELECT r.id,r.revision,r.writer_generation,r.document,r.change_sha256,r.actor,r.created_at
 FROM connection_revisions r
 WHERE NOT EXISTS(SELECT 1 FROM connection_revisions newer WHERE newer.id=r.id AND newer.revision>r.revision)
	AND (coalesce(cardinality($1::text[]),0)=0 OR r.document->'pair'->>'node_a'=ANY($1::text[]) OR r.document->'pair'->>'node_b'=ANY($1::text[])
 OR EXISTS(SELECT 1 FROM jsonb_array_elements(r.document->'members') m WHERE m->>'node'=ANY($1::text[])))
 ORDER BY r.id`, nodes)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var r ConnectionRecord
		var raw []byte
		if err := rows.Scan(&r.ID, &r.Revision, &r.WriterGeneration, &raw, &r.changeDigest, &r.UpdatedBy, &r.UpdatedAt); err != nil {
			return err
		}
		r, err = validateConnectionRecord(r, raw)
		if err != nil {
			return err
		}
		members, err := explicitConnectionMembers(r.Members)
		if err != nil {
			return err
		}
		scope := connectionScope(r.ID, r.Pair, r.Members)
		if allow != nil {
			if err := allow(scope); errors.Is(err, ErrDenied) {
				continue
			} else if err != nil {
				return err
			}
		}
		next, err := visit(summarizeConnection(connectionGroup, r.ID, r.Name, r.Revision, r.Retired, members, r.Pair, nil), scope, members)
		if err != nil || !next {
			return err
		}
	}
	return rows.Err()
}
