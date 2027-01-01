package controller

import (
	"context"

	"github.com/AChWorks/nodrix/internal/protocol"

	"github.com/jackc/pgx/v5"
)

// PathNodeNames is an Owner-side presentation lookup for already selected
// endpoints. It does not confer node inventory access on delegated sessions.
func (s *Store) PathNodeNames(ctx context.Context, ids []string) (map[string]string, error) {
	return pathNodeNames(ctx, s.db, ids)
}

func (s *Store) PathNodeLabels(ctx context.Context, ids []string) (map[string]protocol.NodeInventory, error) {
	return pathNodeLabels(ctx, s.db, ids)
}

// Read names only for nodes independently visible to the revalidated session.
func (h *HumanAccess) PathNodeNames(ctx context.Context, session HumanAccessSession, ids []string) (map[string]string, error) {
	rows, err := h.PathNodeLabels(ctx, session, ids)
	return namesOfNodes(rows), err
}

// PathNodeLabels includes only name and location for independently authorized
// endpoints. A connection or service grant alone never reveals node metadata.
func (h *HumanAccess) PathNodeLabels(ctx context.Context, session HumanAccessSession, ids []string) (map[string]protocol.NodeInventory, error) {
	tx, _, err := beginBrowse(ctx, h.store)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)
	a, err := h.store.readHumanSession(ctx, tx, session)
	if err != nil {
		return nil, err
	}
	b, err := a.binding("web")
	if err != nil {
		return nil, err
	}
	p := a.principal(b, nil)
	allowed := make([]string, 0, len(ids))
	for _, id := range ids {
		if p.allows("node", id, "*", "") || p.allows("nodes", id, "*", "") {
			allowed = append(allowed, id)
		}
	}
	return pathNodeLabels(ctx, tx, allowed)
}

type pathNameReader interface {
	Query(context.Context, string, ...any) (pgx.Rows, error)
}

func pathNodeNames(ctx context.Context, db pathNameReader, ids []string) (map[string]string, error) {
	rows, err := pathNodeLabels(ctx, db, ids)
	return namesOfNodes(rows), err
}
func namesOfNodes(rows map[string]protocol.NodeInventory) map[string]string {
	if rows == nil {
		return nil
	}
	out := make(map[string]string, len(rows))
	for id, n := range rows {
		out[id] = n.Metadata.Labels["name"]
	}
	return out
}
func pathNodeLabels(ctx context.Context, db pathNameReader, ids []string) (map[string]protocol.NodeInventory, error) {
	names := make(map[string]protocol.NodeInventory)
	if len(ids) == 0 {
		return names, nil
	}
	rows, err := db.Query(ctx, `SELECT n.id, coalesce(m.labels->>'name',''),coalesce(m.labels->>'location',''),
 coalesce(m.labels->>'country',''),coalesce(m.labels->>'country_code','')
		FROM nodes n LEFT JOIN node_metadata m ON m.node=n.id WHERE n.id=ANY($1)`, ids)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id, name, location, country, code string
		if err := rows.Scan(&id, &name, &location, &country, &code); err != nil {
			return nil, err
		}
		names[id] = protocol.NodeInventory{Node: id, Metadata: &protocol.NodeMetadata{Labels: map[string]string{"name": name, "location": location, "country": country, "country_code": code}}}
	}
	return names, rows.Err()
}
