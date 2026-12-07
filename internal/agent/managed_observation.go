package agent

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// The caller holds all existing operation dependency read locks for v.
// Read the exact current managed intent and its unresolved dependencies
// in one transaction, then release it before doing any native I/O.
// No new claim, receipt, lock family or persistent state is introduced.
func (j *Journal) managedObservationIntent(ctx context.Context, v protocol.Resource, staleReason string, revision *string) (*int64, string, string, error) {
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
		pending, err := pendingResourceDependency(ctx, tx, v.Route.Attachment().Key())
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
	if revision != nil {
		*revision, err = j.repairRevision(ctx, tx, v.Key(), s)
		if err != nil {
			return fence, digest, "journal_unavailable", err
		}
	}
	if err = tx.Commit(); err != nil {
		return fence, digest, "journal_unavailable", sqliteFailure("observation.intent.commit", err)
	}
	return fence, digest, "", nil
}

// Load the currently managed typed specification without holding any
// locks or transaction across native I/O. The typed observer must recheck
// the exact revision and unresolved dependencies under its operation locks.
func (j *Journal) managedObservationSpec(ctx context.Context, key, kind string) (protocol.Resource, string, error) {
	var v protocol.Resource
	if protocol.TelemetryKind(key) != kind {
		return v, "invalid_" + kind + "_intent", errors.New("valid managed " + kind + " key required")
	}
	var raw []byte
	err := j.db.QueryRowContext(ctx, "SELECT spec FROM resources WHERE key=? AND managed=1", key).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return v, "not_managed", nil
	}
	if err != nil {
		return v, "journal_unavailable", sqliteFailure("observation."+kind+".select_intent", err)
	}
	if err = json.Unmarshal(raw, &v); err != nil || v.Key() != key || v.Validate() != nil {
		if err == nil {
			err = errors.New("invalid managed " + kind + " specification")
		}
		return v, "invalid_managed_spec", diagnostic.Wrap("observation."+kind+".decode_intent", err)
	}
	return v, "", nil
}
