package controller

import (
	"context"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/jackc/pgx/v5"
)

// Version 3/4 preserves the legacy unbound/bound distinction. Activate
// only in the transaction that first retains a lifecycle command or
// local evidence; a predecessor must not open and misproject its intent.
func controllerSchemaBound(version int) bool { return version == 2 || version == 4 }
func (s *Store) requireInstanceLifecycleSchema(ctx context.Context, tx pgx.Tx) error {
	if s.instanceLifecycleSchema.Load() {
		return nil
	}
	// Same migration lock as writer recovery and startup, acquired before
	// reading the identity or locking a node. No native IO under this lock.
	if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", schemaMigrationLock); err != nil {
		return diagnostic.Wrap("lifecycle.schema.lock", err)
	}
	var version int
	if err := tx.QueryRow(ctx, "SELECT schema_version FROM public.controller_identity WHERE singleton FOR UPDATE").Scan(&version); err != nil {
		return diagnostic.Wrap("lifecycle.schema.read", err)
	}
	if version == 3 || version == 4 {
		return nil
	}
	if !SupportsControllerSchema(version) {
		return diagnostic.Known("lifecycle.schema", "configuration", ErrConflict)
	}
	if _, err := tx.Exec(ctx, `ALTER TABLE public.controller_identity DROP CONSTRAINT IF EXISTS controller_identity_schema_version_check;
ALTER TABLE public.controller_identity ADD CONSTRAINT controller_identity_schema_version_check CHECK(schema_version IN (1,2,3,4))`); err != nil {
		return diagnostic.Wrap("lifecycle.schema.constraint", err)
	}
	_, err := tx.Exec(ctx, "UPDATE public.controller_identity SET schema_version=$1 WHERE singleton", version+2)
	return diagnostic.Wrap("lifecycle.schema.activate", err)
}
