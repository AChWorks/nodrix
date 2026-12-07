package controller

import (
	"context"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/jackc/pgx/v5"
)

// Version 3/4 preserves the legacy unbound/bound distinction. Activate
// only in the transaction that first retains a lifecycle command or
// local evidence; a predecessor must not open and misproject its intent.
func controllerSchemaBound(version int) bool {
	return version == 2 || version == 4 || version == 6 || version == 8
}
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
	if version >= 3 && SupportsControllerSchema(version) {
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

// Native Backhaul activation is monotonic and includes lifecycle capability.
func (s *Store) requireNativeBackhaulSchema(ctx context.Context, tx pgx.Tx) error {
	if s.nativeBackhaulSchema.Load() {
		return nil
	}
	if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", schemaMigrationLock); err != nil {
		return diagnostic.Wrap("backhaul.schema.lock", err)
	}
	var version int
	if err := tx.QueryRow(ctx, "SELECT schema_version FROM public.controller_identity WHERE singleton FOR UPDATE").Scan(&version); err != nil {
		return diagnostic.Wrap("backhaul.schema.read", err)
	}
	if version >= 5 && SupportsControllerSchema(version) {
		return nil
	}
	if !SupportsControllerSchema(version) {
		return diagnostic.Known("backhaul.schema", "configuration", ErrConflict)
	}
	if _, err := tx.Exec(ctx, `ALTER TABLE public.controller_identity DROP CONSTRAINT IF EXISTS controller_identity_schema_version_check;
ALTER TABLE public.controller_identity ADD CONSTRAINT controller_identity_schema_version_check CHECK(schema_version IN (1,2,3,4,5,6))`); err != nil {
		return diagnostic.Wrap("backhaul.schema.constraint", err)
	}
	target := 5
	if controllerSchemaBound(version) {
		target = 6
	}
	_, err := tx.Exec(ctx, "UPDATE public.controller_identity SET schema_version=$1 WHERE singleton", target)
	return diagnostic.Wrap("backhaul.schema.activate", err)
}

// A certificate effect changes the desired native specification, not
// just activation. Earlier readers must not misproject that history.
func (s *Store) requireCertificateApplicationSchema(ctx context.Context, tx pgx.Tx) error {
	if s.certificateApplicationSchema.Load() {
		return nil
	}
	if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", schemaMigrationLock); err != nil {
		return diagnostic.Wrap("certificate.schema.lock", err)
	}
	var v int
	if err := tx.QueryRow(ctx, "SELECT schema_version FROM public.controller_identity WHERE singleton FOR UPDATE").Scan(&v); err != nil {
		return diagnostic.Wrap("certificate.schema.read", err)
	}
	if v >= 7 && SupportsControllerSchema(v) {
		return nil
	}
	if !SupportsControllerSchema(v) {
		return diagnostic.Known("certificate.schema", "configuration", ErrConflict)
	}
	if _, err := tx.Exec(ctx, `ALTER TABLE public.controller_identity DROP CONSTRAINT IF EXISTS controller_identity_schema_version_check;
ALTER TABLE public.controller_identity ADD CONSTRAINT controller_identity_schema_version_check CHECK(schema_version IN (1,2,3,4,5,6,7,8))`); err != nil {
		return diagnostic.Wrap("certificate.schema.constraint", err)
	}
	target := 7
	if controllerSchemaBound(v) {
		target = 8
	}
	_, err := tx.Exec(ctx, "UPDATE public.controller_identity SET schema_version=$1 WHERE singleton", target)
	return diagnostic.Wrap("certificate.schema.activate", err)
}
