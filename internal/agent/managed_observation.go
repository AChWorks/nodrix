package agent

import (
	"context"
	"database/sql"
	"errors"

	"github.com/AChWorks/nodrix/internal/protocol"
)

// The caller holds all existing operation dependency read locks for v.
// Read the exact current managed intent and its unresolved dependencies
// in one transaction, then release it before doing any native I/O.
// No new claim, receipt, lock family or persistent state is introduced.
func (j *Journal) managedObservationIntent(ctx context.Context, v protocol.Resource, staleReason string) (*int64, string, string, error) {
	tx, err := j.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, "", "journal_unavailable", sqliteFailure("observation.intent.begin", err)
	}
	defer tx.Rollback()
	s, err := readState(ctx, tx, v.Key())
	if errors.Is(err, sql.ErrNoRows) {
		return nil, "", "not_managed", nil
	}
	if err != nil {
		return nil, "", "journal_unavailable", sqliteFailure("observation.intent.read", err)
	}
	fence := &s.Fence
	if s.Pending.Valid {
		return fence, "", "pending_effect", nil
	}
	if !s.Managed {
		return fence, "", "not_managed", nil
	}
	if !sameSpec(s.Spec, v) {
		return fence, "", staleReason, nil
	}
	digest := protocol.Digest(s.Spec)
	dependencies := localAddressUses(v)
	if v.Route != nil {
		pending, err := pendingLinkDependency(ctx, tx, v.Route.LinkID)
		if err != nil {
			return fence, digest, "journal_unavailable", sqliteFailure("observation.intent.link_dependency", err)
		}
		if pending {
			return fence, digest, "pending_dependency", nil
		}
		dependencies = append(dependencies, v.Route.Destination)
	}
	for _, ip := range dependencies {
		pending, err := pendingAddressDependency(ctx, tx, ip)
		if err != nil {
			return fence, digest, "journal_unavailable", sqliteFailure("observation.intent.address_dependency", err)
		}
		if pending {
			return fence, digest, "pending_dependency", nil
		}
	}
	if err = tx.Commit(); err != nil {
		return fence, digest, "journal_unavailable", sqliteFailure("observation.intent.commit", err)
	}
	return fence, digest, "", nil
}
