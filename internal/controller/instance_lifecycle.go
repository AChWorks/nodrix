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
	return version == 2 || version == 4 || version == 6 || version == 8 || version == 10 || version == 12 || version == 14 || version == 16 || version == 18 || version == 20 || version == 22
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

// Native STL public configuration requires its exact retained reader.
func (s *Store) requireSTLPlainSchema(ctx context.Context, tx pgx.Tx) error {
	if s.stlPlainSchema.Load() {
		return nil
	}
	if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", schemaMigrationLock); err != nil {
		return diagnostic.Wrap("stl_plain.schema.lock", err)
	}
	var v int
	if err := tx.QueryRow(ctx, "SELECT schema_version FROM public.controller_identity WHERE singleton FOR UPDATE").Scan(&v); err != nil {
		return diagnostic.Wrap("stl_plain.schema.read", err)
	}
	if v >= 9 && SupportsControllerSchema(v) {
		return nil
	}
	if !SupportsControllerSchema(v) {
		return diagnostic.Known("stl_plain.schema", "configuration", ErrConflict)
	}
	if _, err := tx.Exec(ctx, `ALTER TABLE public.controller_identity DROP CONSTRAINT IF EXISTS controller_identity_schema_version_check;
ALTER TABLE public.controller_identity ADD CONSTRAINT controller_identity_schema_version_check CHECK(schema_version IN (1,2,3,4,5,6,7,8,9,10))`); err != nil {
		return diagnostic.Wrap("stl_plain.schema.constraint", err)
	}
	target := 9
	if controllerSchemaBound(v) {
		target = 10
	}
	_, err := tx.Exec(ctx, "UPDATE public.controller_identity SET schema_version=$1 WHERE singleton", target)
	return diagnostic.Wrap("stl_plain.schema.activate", err)
}

// Retain exact typed native tuning outcomes in the same durable reader.
func (s *Store) requireSTLTuningSchema(ctx context.Context, tx pgx.Tx) error {
	if s.stlTuningSchema.Load() {
		return nil
	}
	if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", schemaMigrationLock); err != nil {
		return diagnostic.Wrap("stl_tuning.schema.lock", err)
	}
	var v int
	if err := tx.QueryRow(ctx, "SELECT schema_version FROM public.controller_identity WHERE singleton FOR UPDATE").Scan(&v); err != nil {
		return diagnostic.Wrap("stl_tuning.schema.read", err)
	}
	if v >= 11 && SupportsControllerSchema(v) {
		return nil
	}
	if !SupportsControllerSchema(v) {
		return diagnostic.Known("stl_tuning.schema", "configuration", ErrConflict)
	}
	if _, err := tx.Exec(ctx, `ALTER TABLE public.controller_identity DROP CONSTRAINT IF EXISTS controller_identity_schema_version_check;
ALTER TABLE public.controller_identity ADD CONSTRAINT controller_identity_schema_version_check CHECK(schema_version IN (1,2,3,4,5,6,7,8,9,10,11,12))`); err != nil {
		return diagnostic.Wrap("stl_tuning.schema.constraint", err)
	}
	target := 11
	if controllerSchemaBound(v) {
		target = 12
	}
	_, err := tx.Exec(ctx, "UPDATE public.controller_identity SET schema_version=$1 WHERE singleton", target)
	return diagnostic.Wrap("stl_tuning.schema.activate", err)
}

// Protected public provider incarnations require a compatible durable reader.
func (s *Store) requireSTLProtectedSchema(ctx context.Context, tx pgx.Tx) error {
	if s.stlProtectedSchema.Load() {
		return nil
	}
	if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", schemaMigrationLock); err != nil {
		return diagnostic.Wrap("stl_protected.schema.lock", err)
	}
	var v int
	if err := tx.QueryRow(ctx, "SELECT schema_version FROM public.controller_identity WHERE singleton FOR UPDATE").Scan(&v); err != nil {
		return diagnostic.Wrap("stl_protected.schema.read", err)
	}
	if v >= 13 && SupportsControllerSchema(v) {
		return nil
	}
	if !SupportsControllerSchema(v) {
		return diagnostic.Known("stl_protected.schema", "configuration", ErrConflict)
	}
	if _, err := tx.Exec(ctx, `ALTER TABLE public.controller_identity DROP CONSTRAINT IF EXISTS controller_identity_schema_version_check;
ALTER TABLE public.controller_identity ADD CONSTRAINT controller_identity_schema_version_check CHECK(schema_version IN (1,2,3,4,5,6,7,8,9,10,11,12,13,14))`); err != nil {
		return diagnostic.Wrap("stl_protected.schema.constraint", err)
	}
	target := 13
	if controllerSchemaBound(v) {
		target = 14
	}
	_, err := tx.Exec(ctx, "UPDATE public.controller_identity SET schema_version=$1 WHERE singleton", target)
	return diagnostic.Wrap("stl_protected.schema.activate", err)
}

// Linked authority records and reviewed human workflows require a reader
// that understands their account, connection and channel generations.
func (s *Store) requireHumanAccessSchema(ctx context.Context, tx pgx.Tx) error {
	if s.humanAccessSchema.Load() {
		return nil
	}
	if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", schemaMigrationLock); err != nil {
		return diagnostic.Wrap("human.schema.lock", err)
	}
	var v int
	if err := tx.QueryRow(ctx, "SELECT schema_version FROM public.controller_identity WHERE singleton FOR UPDATE").Scan(&v); err != nil {
		return diagnostic.Wrap("human.schema.read", err)
	}
	if !SupportsControllerSchema(v) {
		return accessConflict()
	}
	if v >= 15 {
		return nil
	}
	if _, err := tx.Exec(ctx, `ALTER TABLE public.controller_identity DROP CONSTRAINT IF EXISTS controller_identity_schema_version_check;
ALTER TABLE public.controller_identity ADD CONSTRAINT controller_identity_schema_version_check CHECK(schema_version BETWEEN 1 AND 16)`); err != nil {
		return diagnostic.Wrap("human.schema.constraint", err)
	}
	target := 15
	if controllerSchemaBound(v) {
		target = 16
	}
	_, err := tx.Exec(ctx, "UPDATE public.controller_identity SET schema_version=$1 WHERE singleton", target)
	return diagnostic.Wrap("human.schema.activate", err)
}

// The first persisted generated-result pairing command or reviewed plan
// requires a reader that understands the incomplete input projection and
// the actual verified output. No startup-only activation.
func (s *Store) requireSTLQuickPairingSchema(ctx context.Context, tx pgx.Tx) error {
	if s.stlQuickPairingSchema.Load() {
		return nil
	}
	if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", schemaMigrationLock); err != nil {
		return diagnostic.Wrap("stl_quick_pairing.schema.lock", err)
	}
	var v int
	if err := tx.QueryRow(ctx, "SELECT schema_version FROM public.controller_identity WHERE singleton FOR UPDATE").Scan(&v); err != nil {
		return diagnostic.Wrap("stl_quick_pairing.schema.read", err)
	}
	if !SupportsControllerSchema(v) {
		return diagnostic.Known("stl_quick_pairing.schema", "configuration", ErrConflict)
	}
	if v >= 17 {
		return nil
	}
	if _, err := tx.Exec(ctx, `ALTER TABLE public.controller_identity DROP CONSTRAINT IF EXISTS controller_identity_schema_version_check;
ALTER TABLE public.controller_identity ADD CONSTRAINT controller_identity_schema_version_check CHECK(schema_version BETWEEN 1 AND 18)`); err != nil {
		return diagnostic.Wrap("stl_quick_pairing.schema.constraint", err)
	}
	target := 17
	if controllerSchemaBound(v) {
		target = 18
	}
	_, err := tx.Exec(ctx, "UPDATE public.controller_identity SET schema_version=$1 WHERE singleton", target)
	return diagnostic.Wrap("stl_quick_pairing.schema.activate", err)
}

// A durable guarded removal requires a reader that honors its arbitration boundary.
func (s *Store) requireCreationCleanupSchema(ctx context.Context, tx pgx.Tx) error {
	if s.creationCleanupSchema.Load() {
		return nil
	}
	if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", schemaMigrationLock); err != nil {
		return diagnostic.Wrap("creation_cleanup.schema.lock", err)
	}
	var v int
	if err := tx.QueryRow(ctx, "SELECT schema_version FROM public.controller_identity WHERE singleton FOR UPDATE").Scan(&v); err != nil {
		return diagnostic.Wrap("creation_cleanup.schema.read", err)
	}
	if !SupportsControllerSchema(v) {
		return diagnostic.Known("creation_cleanup.schema", "configuration", ErrConflict)
	}
	if v >= 19 {
		return nil
	}
	if _, err := tx.Exec(ctx, `ALTER TABLE public.controller_identity DROP CONSTRAINT IF EXISTS controller_identity_schema_version_check;
ALTER TABLE public.controller_identity ADD CONSTRAINT controller_identity_schema_version_check CHECK(schema_version BETWEEN 1 AND 20)`); err != nil {
		return diagnostic.Wrap("creation_cleanup.schema.constraint", err)
	}
	target := 19
	if controllerSchemaBound(v) {
		target = 20
	}
	_, err := tx.Exec(ctx, "UPDATE public.controller_identity SET schema_version=$1 WHERE singleton", target)
	return diagnostic.Wrap("creation_cleanup.schema.activate", err)
}

func (s *Store) requireCreationMaterialSchema(ctx context.Context, tx pgx.Tx) error {
	if s.creationMaterialSchema.Load() {
		return nil
	}
	if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", schemaMigrationLock); err != nil {
		return diagnostic.Wrap("creation_material.schema.lock", err)
	}
	var v int
	if err := tx.QueryRow(ctx, "SELECT schema_version FROM public.controller_identity WHERE singleton FOR UPDATE").Scan(&v); err != nil {
		return diagnostic.Wrap("creation_material.schema.read", err)
	}
	if !SupportsControllerSchema(v) {
		return diagnostic.Known("creation_material.schema", "configuration", ErrConflict)
	}
	if v >= 21 {
		return nil
	}
	if _, err := tx.Exec(ctx, `ALTER TABLE public.controller_identity DROP CONSTRAINT IF EXISTS controller_identity_schema_version_check;
ALTER TABLE public.controller_identity ADD CONSTRAINT controller_identity_schema_version_check CHECK(schema_version BETWEEN 1 AND 22)`); err != nil {
		return diagnostic.Wrap("creation_material.schema.constraint", err)
	}
	target := 21
	if controllerSchemaBound(v) {
		target = 22
	}
	_, err := tx.Exec(ctx, "UPDATE public.controller_identity SET schema_version=$1 WHERE singleton", target)
	return diagnostic.Wrap("creation_material.schema.activate", err)
}
