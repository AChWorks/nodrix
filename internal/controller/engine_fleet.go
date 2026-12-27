package controller

import (
	"context"
	"slices"
	"strings"
	"time"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

// ReadEngineDiscovery pages nodes by the capabilities grant, independently
// of native resource inventory and its filters or cursor.
func (s *Store) ReadEngineDiscovery(ctx context.Context, node, cursor string, limit int64) (BrowsePage[MonitoringInstanceDiscovery], error) {
	return s.readEngineDiscovery(ctx, node, cursor, limit, nil)
}

func (h *HumanAccess) ReadEngineDiscovery(ctx context.Context, session HumanAccessSession, node, cursor string, limit int64) (BrowsePage[MonitoringInstanceDiscovery], error) {
	return h.store.readEngineDiscovery(ctx, node, cursor, limit, &session)
}

func (s *Store) readEngineDiscovery(ctx context.Context, node, cursor string, limit int64, session *HumanAccessSession) (BrowsePage[MonitoringInstanceDiscovery], error) {
	var out BrowsePage[MonitoringInstanceDiscovery]
	if node != "" && !protocol.ValidID(node) {
		return out, ErrBrowseQuery
	}
	tx, at, err := beginBrowse(ctx, s)
	if err != nil {
		return out, err
	}
	defer tx.Rollback(ctx)
	// Search binds the exact optional node to the standard node cursor.
	q := BrowseQuery{Search: node, Cursor: cursor, Limit: limit, accessBinding: "engine-discovery"}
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
		q, e = p.browseActions("capabilities", q, true, "engine-discovery", "")
		if e != nil {
			return out, e
		}
	}
	out, err = s.readEngineDiscoveryFrom(ctx, tx, at, node, q)
	if err != nil {
		return BrowsePage[MonitoringInstanceDiscovery]{}, err
	}
	return out, diagnostic.Wrap("engine.discovery.commit", tx.Commit(ctx))
}

func (s *Store) readEngineDiscoveryFrom(ctx context.Context, tx pgx.Tx, at time.Time, node string, q BrowseQuery) (BrowsePage[MonitoringInstanceDiscovery], error) {
	var out BrowsePage[MonitoringInstanceDiscovery]
	pos, size, err := s.browsePosition("nodes", q)
	if err != nil {
		return out, err
	}
	out = BrowsePage[MonitoringInstanceDiscovery]{Epoch: s.epoch, WriterGeneration: s.writerGeneration, AsOf: at, Items: []MonitoringInstanceDiscovery{}}
	rows, err := tx.Query(ctx, `SELECT id FROM nodes WHERE id>$1 AND ($2='' OR id=$2)
		AND ($4::jsonb IS NULL OR EXISTS (SELECT 1 FROM jsonb_to_recordset($4::jsonb) AS g(node text,resource text)
			WHERE (g.node='*' OR g.node=nodes.id) AND g.resource='*'))
		ORDER BY id LIMIT $3`, pos.LastNode, node, size+1, accessSQLScope(q.accessScope))
	if err != nil {
		return out, diagnostic.Wrap("engine.discovery.nodes", err)
	}
	var scopes []retainedScope
	for rows.Next() {
		var id string
		if err = rows.Scan(&id); err != nil {
			rows.Close()
			return out, err
		}
		if int64(len(scopes)) == size {
			pos.LastNode = scopes[len(scopes)-1].Node
			out.NextCursor, err = cursorEncode(pos)
			break
		}
		scopes = append(scopes, retainedScope{id, s.epoch, protocol.TelemetryCapabilityResource})
	}
	rows.Close()
	if err != nil {
		return out, err
	}
	if err = rows.Err(); err != nil {
		return out, err
	}
	if len(scopes) > 0 {
		policy := DefaultDiscoveryPolicy()
		reports, e := readRetainedSelections[evidence.CapabilityEvidence](ctx, s, tx, at, scopes, policy.SourceMaxAge, policy.ReceiptMaxAge)
		if e != nil {
			return out, e
		}
		for i, report := range reports {
			out.Items = append(out.Items, MonitoringInstanceDiscovery{Node: scopes[i].Node, NodeFleetDiscovery: fleetDiscovery(report)})
		}
	}
	return out, nil
}

// Project only explicitly recorded native roles and FRP proxy protocols.
// An FRP server has no recorded proxy mode of its own.
func monitoringInstanceRecordedModeRole(r protocol.Resource) (string, string) {
	mode, role := monitoringInstanceModeRole(r)
	if r.Link != nil && r.Link.Carrier != nil {
		c := r.Link.Carrier
		switch r.Link.Backend {
		case protocol.STLModeWSS:
			if c.WSS != nil {
				role = c.WSS.Role
			}
		case protocol.STLModeQUIC:
			if c.QUIC != nil {
				role = c.QUIC.Role
			}
		case protocol.STLModeMASQUE:
			if c.MASQUE != nil {
				role = c.MASQUE.Role
			}
		}
	}
	if r.FRP != nil && r.FRP.Client != nil {
		var modes []string
		for _, proxy := range r.FRP.Client.Proxies {
			if proxy.Protocol != "" {
				modes = append(modes, proxy.Protocol)
			}
		}
		slices.Sort(modes)
		mode = strings.Join(slices.Compact(modes), ", ")
	}
	return mode, role
}

// Instance modes follow the same diagnosis grant and current-writer record
// precedence as Monitoring. The supplied keys are the already paged
// inventory, not a request to enumerate additional resources.
type EngineInstanceMode struct {
	Node, Resource, Mode, Role string
}

func (s *Store) ReadEngineInstanceModes(ctx context.Context, rows []ResourceInventory) ([]EngineInstanceMode, error) {
	return s.readEngineInstanceModes(ctx, rows, nil)
}

func (h *HumanAccess) ReadEngineInstanceModes(ctx context.Context, session HumanAccessSession, rows []ResourceInventory) ([]EngineInstanceMode, error) {
	return h.store.readEngineInstanceModes(ctx, rows, &session)
}

func (s *Store) readEngineInstanceModes(ctx context.Context, rows []ResourceInventory, session *HumanAccessSession) ([]EngineInstanceMode, error) {
	tx, _, err := beginBrowse(ctx, s)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)
	var principal *accessPrincipal
	if session != nil {
		a, e := s.readHumanSession(ctx, tx, *session)
		if e != nil {
			return nil, e
		}
		b, e := a.binding("web")
		if e != nil {
			return nil, e
		}
		p := a.principal(b, nil)
		principal = &p
	}
	var keys []accessPair
	seen := make(map[accessPair]bool)
	expected := make(map[accessPair]ResourceInventory)
	for _, row := range rows {
		k := accessPair{row.Node, row.Resource}
		if seen[k] || (protocol.TelemetryKind(row.Resource) != protocol.TelemetrySTL &&
			protocol.TelemetryKind(row.Resource) != protocol.TelemetryBackhaul &&
			protocol.TelemetryKind(row.Resource) != protocol.TelemetryFRP) {
			continue
		}
		if principal != nil && (!principal.allows("resources", row.Node, row.Resource, "") ||
			!principal.allows("diagnosis", row.Node, row.Resource, "")) {
			continue
		}
		seen[k] = true
		keys = append(keys, k)
		expected[k] = row
	}
	var out []EngineInstanceMode
	if len(keys) > 0 {
		records, e := tx.Query(ctx, "SELECT a.node,a.resource,a.fence,n.writer_generation,"+currentResourceRecordFields+currentResourceRecordTables+
			`JOIN nodes n ON n.id=a.node JOIN jsonb_to_recordset($1::jsonb) AS k(node text,resource text) ON k.node=a.node AND k.resource=a.resource`, keys)
		if e != nil {
			return nil, e
		}
		for records.Next() {
			var node, resource, writer string
			var fence int64
			var record currentResourceRecord
			if e = records.Scan(&node, &resource, &fence, &writer, &record.spec, &record.present, &record.source, &record.operation, &record.localAuthority); e != nil {
				records.Close()
				return nil, e
			}
			if writer != s.writerGeneration || record.present == nil || record.source == "" {
				continue
			}
			row := expected[accessPair{node, resource}]
			snapshot := row.CentralDesired
			if record.source == "returned" {
				snapshot = row.ReturnedState
			}
			if row.Fence != fence || snapshot == nil || snapshot.Fence != fence || snapshot.OperationID != record.operation || snapshot.Present != *record.present {
				continue
			}
			spec, e := record.resource(resource)
			if e != nil {
				records.Close()
				return nil, e
			}
			mode, role := monitoringInstanceRecordedModeRole(spec)
			out = append(out, EngineInstanceMode{Node: node, Resource: resource, Mode: mode, Role: role})
		}
		records.Close()
		if e = records.Err(); e != nil {
			return nil, e
		}
	}
	return out, diagnostic.Wrap("engine.instance_modes.commit", tx.Commit(ctx))
}
