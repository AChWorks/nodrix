package controller

import (
	"context"
	"time"

	"github.com/AChWorks/nodrix/internal/diagnostic"
)

// NodeSummary is a full permitted-scope count, independent of page filters.
// Contact is management evidence, not workload health.
type NodeSummary struct {
	AsOf                             time.Time
	Nodes, Recent, Stale, Unknown    int64
	NotEnrolled                      int64
}

const registeredNodePredicate = "NOT revoked"

func (s *Store) ReadNodeSummary(ctx context.Context) (NodeSummary, error) {
	return s.readNodeSummary(ctx, nil)
}

func (h *HumanAccess) ReadNodeSummary(ctx context.Context, session HumanAccessSession) (NodeSummary, error) {
	return h.store.readNodeSummary(ctx, &session)
}

func (s *Store) readNodeSummary(ctx context.Context, session *HumanAccessSession) (NodeSummary, error) {
	var out NodeSummary
	tx, at, err := beginBrowse(ctx, s)
	if err != nil {
		return out, err
	}
	defer tx.Rollback(ctx)
	var scope []accessPair
	if session != nil {
		a, err := s.readHumanSession(ctx, tx, *session)
		if err != nil {
			return out, err
		}
		b, err := a.binding("web")
		if err != nil {
			return out, err
		}
		p := a.principal(b, nil)
		q, err := p.browse("nodes", BrowseQuery{}, false)
		if err != nil {
			return out, err
		}
		scope = q.accessScope
	}
	out.AsOf = at
	err = tx.QueryRow(ctx, `WITH selected AS (
 SELECT `+managementContactStateSQL("$1", "$2", "$3")+` AS contact FROM nodes
 WHERE `+registeredNodePredicate+` AND ($4::jsonb IS NULL OR EXISTS
 (SELECT 1 FROM jsonb_to_recordset($4::jsonb) AS g(node text,resource text)
 WHERE (g.node='*' OR g.node=nodes.id) AND g.resource='*')))
 SELECT count(*),count(*) FILTER (WHERE contact='recent'),
 count(*) FILTER (WHERE contact='stale'),count(*) FILTER (WHERE contact='unknown'),
 count(*) FILTER (WHERE contact='not_enrolled') FROM selected`,
		s.writerGeneration, at, at.Add(-DefaultDiscoveryPolicy().ContactMaxAge), accessSQLScope(scope)).
		Scan(&out.Nodes, &out.Recent, &out.Stale, &out.Unknown, &out.NotEnrolled)
	if err != nil {
		return NodeSummary{}, diagnostic.Wrap("nodes.summary", err)
	}
	if err = tx.Commit(ctx); err != nil {
		return NodeSummary{}, diagnostic.Wrap("nodes.summary.commit", err)
	}
	return out, nil
}
