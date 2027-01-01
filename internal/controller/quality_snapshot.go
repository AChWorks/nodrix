package controller

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
)

// A Quality page uses the existing connections, path_runs and tunnel_quality
// operations. Keep their reads in one snapshot, including session checks.
// Never retain grants here. A listed connection must independently pass
// both report grants, just like an explicit, off-page selection.
type qualitySnapshot struct {
	store   *Store
	tx      pgx.Tx
	at      time.Time
	choices map[QualityConnection]connectionProjection
}

type qualitySnapshotKey struct{}

// WithQualitySnapshot scopes the synchronous panel reads to one request.
// The callback returns false if an operation already reported an error.
func (s *Store) WithQualitySnapshot(ctx context.Context, read func(context.Context) bool) error {
	tx, at, err := beginBrowse(ctx, s)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	snap := &qualitySnapshot{store: s, tx: tx, at: at, choices: make(map[QualityConnection]connectionProjection)}
	if !read(context.WithValue(ctx, qualitySnapshotKey{}, snap)) {
		return nil
	}
	return tx.Commit(ctx)
}

func (s *Store) qualitySnapshot(ctx context.Context) *qualitySnapshot {
	snap, _ := ctx.Value(qualitySnapshotKey{}).(*qualitySnapshot)
	if snap != nil && snap.store == s {
		return snap
	}
	return nil
}

type connectionProjection struct {
	row     ConnectionSummary
	members []CreationPairMember
	scope   []accessPair
}

// Current records only. Read complete verified histories in the same bounded
// batches used by fleet projections. Selection order is caller-defined and
// equal IDs in different namespaces are distinct.
func (snap *qualitySnapshot) connectionProjections(ctx context.Context, selections []QualityConnection) (map[QualityConnection]connectionProjection, error) {
	s, tx := snap.store, snap.tx
	known := make(map[QualityConnection]connectionProjection, len(selections))
	var groups, workflows []string
	for _, sel := range selections {
		if c, ok := snap.choices[sel]; ok {
			known[sel] = c
			continue
		}
		if sel.Kind == connectionGroup {
			groups = append(groups, sel.ID)
		} else {
			workflows = append(workflows, sel.ID)
		}
	}
	if len(groups) > 0 {
		rows, err := tx.Query(ctx, `SELECT DISTINCT ON (id) id,revision,writer_generation,document,change_sha256,actor,created_at
 FROM connection_revisions WHERE id=ANY($1::text[]) ORDER BY id,revision DESC`, groups)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		for rows.Next() {
			r, err := scanConnectionRecord(rows)
			if err != nil {
				return nil, err
			}
			members, err := explicitConnectionMembers(r.Members)
			if err != nil {
				return nil, err
			}
			known[QualityConnection{connectionGroup, r.ID}] = connectionProjection{
				row:     summarizeConnection(connectionGroup, r.ID, r.Name, r.Revision, r.Retired, members, r.Pair, nil),
				members: members,
				scope:   connectionScope(r.ID, r.Pair, r.Members),
			}
		}
		if err := rows.Err(); err != nil {
			return nil, err
		}
	}
	if len(workflows) > 0 {
		batch, err := s.readProjectedWorkflows(ctx, tx, workflows)
		if err != nil {
			return nil, err
		}
		for _, id := range workflows {
			c, err := s.projectedConnection(id, batch[id])
			if err != nil {
				return nil, err
			}
			known[QualityConnection{connectionWorkflow, id}] = c
		}
	}
	return known, nil
}
