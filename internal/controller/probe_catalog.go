package controller

import (
	"context"
	"encoding/json"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// Catalog publication is optional advisory state. Its ordered ticket keeps
// a delayed older snapshot from replacing a newer one, including reconnects.
// It never writes resource_authority, desired, returned_state or jobs.
func (s *Store) AcceptProbeCatalog(ctx context.Context, node string, p protocol.ProbeCatalogPublication) (string, error) {
	c := p.Catalog
	if c.Node != node || c.Epoch != s.epoch || c.WriterGeneration != s.writerGeneration || c.Validate() != nil || p.PollSequence <= 0 {
		return "", diagnostic.Known("probe_catalog.validate", "denied", ErrDenied)
	}
	digest := c.Digest()
	raw, err := json.Marshal(c)
	if err != nil {
		return "", err
	}
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return "", err
	}
	defer tx.Rollback(ctx)
	if err = s.lockActiveNode(ctx, tx, node); err != nil {
		return "", err
	}
	var issued, accepted int64
	var previous, writer string
	if err = tx.QueryRow(ctx, `SELECT probe_catalog_poll,probe_catalog_seq,probe_catalog_digest,coalesce(probe_catalog->>'writer_generation','') FROM nodes WHERE id=$1`, node).Scan(&issued, &accepted, &previous, &writer); err != nil {
		return "", err
	}
	if p.PollSequence > issued || (writer == s.writerGeneration && (p.PollSequence < accepted || (p.PollSequence == accepted && previous != digest))) {
		return "", diagnostic.Known("probe_catalog.sequence", "conflict", ErrConflict)
	}
	if writer == s.writerGeneration && p.PollSequence == accepted {
		return digest, tx.Commit(ctx)
	}
	if _, err = tx.Exec(ctx, `UPDATE nodes SET probe_catalog=$2,probe_catalog_digest=$3,probe_catalog_seq=$4,probe_catalog_at=clock_timestamp() WHERE id=$1`, node, raw, digest, p.PollSequence); err != nil {
		return "", err
	}
	return digest, tx.Commit(ctx)
}
