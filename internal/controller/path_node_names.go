package controller

import (
	"context"

	"github.com/jackc/pgx/v5"
)

// PathNodeNames is an Owner-side presentation lookup for already selected
// endpoints. It does not confer node inventory access on delegated sessions.
func (s *Store) PathNodeNames(ctx context.Context, ids []string) (map[string]string, error) {
	return pathNodeNames(ctx, s.db, ids)
}

// Read names only for nodes independently visible to the revalidated session.
func (h *HumanAccess) PathNodeNames(ctx context.Context, session HumanAccessSession, ids []string) (map[string]string, error) {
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
	return pathNodeNames(ctx, tx, allowed)
}

type pathNameReader interface {
	Query(context.Context, string, ...any) (pgx.Rows, error)
}

func pathNodeNames(ctx context.Context, db pathNameReader, ids []string) (map[string]string, error) {
	names := make(map[string]string)
	if len(ids) == 0 {
		return names, nil
	}
	rows, err := db.Query(ctx, `SELECT n.id, coalesce(m.labels->>'name','')
		FROM nodes n LEFT JOIN node_metadata m ON m.node=n.id WHERE n.id=ANY($1)`, ids)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id, name string
		if err := rows.Scan(&id, &name); err != nil {
			return nil, err
		}
		names[id] = name
	}
	return names, rows.Err()
}
