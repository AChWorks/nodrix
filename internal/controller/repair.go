package controller

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

// Current verified intent, not a native reservation. A central operation
// at the current fence supersedes the earlier returned state at that fence,
// including a verified removal. The Agent separately owns the local
// incarnation and native repair condition under its existing effect lock.
func checkRepairIntent(ctx context.Context, tx pgx.Tx, c protocol.Command) error {
	var spec []byte
	var present *bool
	err := tx.QueryRow(ctx, `SELECT CASE WHEN d.verified_fence=a.fence THEN d.spec WHEN r.fence=a.fence THEN r.spec END,
 CASE WHEN d.verified_fence=a.fence THEN d.present WHEN r.fence=a.fence THEN r.present END
 FROM resource_authority a
 LEFT JOIN desired d ON d.node=a.node AND d.resource=a.resource
 LEFT JOIN returned_state r ON r.node=a.node AND r.resource=a.resource
 WHERE a.node=$1 AND a.resource=$2 AND a.fence=$3 AND NOT a.local_authority`,
		c.Node, c.Resource.Key(), c.Fence).Scan(&spec, &present)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && (present == nil || !*present) {
		return diagnostic.Known("repair.current_intent", "conflict", ErrConflict)
	}
	if err != nil {
		return diagnostic.Wrap("repair.current_intent", err)
	}
	var current protocol.Resource
	if json.Unmarshal(spec, &current) != nil || current.Validate() != nil {
		return diagnostic.Known("repair.current_intent", "integrity", errors.New("invalid retained managed intent"))
	}
	a, _ := json.Marshal(current)
	b, _ := json.Marshal(c.Resource)
	if protocol.Digest(a) != protocol.Digest(b) {
		return diagnostic.Known("repair.current_intent", "conflict", ErrConflict)
	}
	return nil
}
