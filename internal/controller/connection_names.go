package controller

import (
	"context"
	"errors"

	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

// The initial display name is signed with the creation review. Subsequent
// names are independent metadata revisions of that same workflow; they
// never revise a reviewed stage or duplicate native membership.
func readWorkflowConnectionName(ctx context.Context, q rowReader, id string) (out ConnectionRecord, err error) {
	out.Kind = connectionWorkflow
	err = q.QueryRow(ctx, "SELECT workflow_id,revision,writer_generation,name,change_sha256,actor,created_at FROM connection_workflow_names WHERE workflow_id=$1 ORDER BY revision DESC LIMIT 1", id).Scan(&out.ID, &out.Revision, &out.WriterGeneration, &out.Name, &out.changeDigest, &out.UpdatedBy, &out.UpdatedAt)
	if err != nil {
		return out, err
	}
	v := ConnectionChange{Kind: connectionWorkflow, ID: out.ID, CatalogEdit: CatalogEdit{WriterGeneration: out.WriterGeneration, ExpectedRevision: out.Revision - 1}, ConnectionDocument: ConnectionDocument{Name: out.Name}}
	digest, err := catalogDigest(v, out.UpdatedBy)
	if err != nil || out.Revision <= 0 || !validConnectionName(out.Name) || !v.CatalogEdit.valid() || out.UpdatedBy == "" || digest != out.changeDigest {
		return ConnectionRecord{}, connectionIntegrity()
	}
	return out, nil
}

func (s *Store) saveWorkflowConnectionName(ctx context.Context, v ConnectionChange, actor string, allow connectionAuthorize) (out ConnectionRecord, err error) {
	if !v.CatalogEdit.valid() || !protocol.ValidID(v.ID) || !validConnectionName(v.Name) || v.Pair != nil || len(v.Members) != 0 || v.Retired || actor == "" {
		return out, catalogInvalid("connection")
	}
	v.Members = nil
	if v.WriterGeneration != s.writerGeneration {
		return out, catalogConflict("connection")
	}
	digest, err := catalogDigest(v, actor)
	if err != nil {
		return out, err
	}
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return out, err
	}
	defer tx.Rollback(ctx)
	// Serialize against creation/correction/retirement and writer changes.
	if err = lockCreationWorkflow(ctx, tx, v.ID); err != nil {
		return out, err
	}
	plans, history, err := s.readCreationPlansFrom(ctx, tx, v.ID)
	if err != nil {
		return out, err
	}
	if len(plans) == 0 || plans[0].Pair == nil {
		return out, pgx.ErrNoRows
	}
	if allow != nil {
		scope := ConnectionDetail{}
		scope.ID, scope.Evidence.Pair = v.ID, plans[0].Pair
		if err = allow(connectionReadScope(scope, creationPairMembers(plans, history))); err != nil {
			return out, err
		}
	}
	if err = s.requireConnectionNameSchema(ctx, tx); err != nil {
		return out, err
	}
	var active bool
	if err = tx.QueryRow(ctx, "SELECT writer_generation=$1 FROM controller_identity WHERE singleton FOR SHARE", v.WriterGeneration).Scan(&active); err != nil {
		return out, err
	}
	if !active {
		return out, catalogConflict("connection")
	}
	old, e := readWorkflowConnectionName(ctx, tx, v.ID)
	if e != nil && !errors.Is(e, pgx.ErrNoRows) {
		return out, e
	}
	retry, e := v.CatalogEdit.next("connection", old.Revision, old.changeDigest, digest)
	if e != nil {
		return out, e
	}
	if err = s.checkHumanRequest(ctx, tx); err != nil {
		return out, err
	}
	if retry {
		return old, nil
	}
	if err = requireDurableCommit(ctx, tx); err != nil {
		return out, err
	}
	_, err = tx.Exec(ctx, "INSERT INTO connection_workflow_names(workflow_id,revision,writer_generation,name,change_sha256,actor) VALUES($1,$2,$3,$4,$5,$6)", v.ID, v.ExpectedRevision+1, s.writerGeneration, v.Name, digest, actor)
	if err != nil {
		return out, err
	}
	out, err = readWorkflowConnectionName(ctx, tx, v.ID)
	if err != nil {
		return out, err
	}
	if err = tx.Commit(ctx); err != nil {
		return ConnectionRecord{}, err
	}
	s.connectionNameSchema.Store(true)
	return out, nil
}

func (s *Store) requireConnectionNameSchema(ctx context.Context, tx pgx.Tx) error {
	if s.connectionNameSchema.Load() {
		return nil
	}
	if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", schemaMigrationLock); err != nil {
		return err
	}
	var active bool
	var version int
	if err := tx.QueryRow(ctx, "SELECT writer_generation=$1,schema_version FROM controller_identity WHERE singleton FOR UPDATE", s.writerGeneration).Scan(&active, &version); err != nil {
		return err
	}
	if !active || !SupportsControllerSchema(version) {
		return catalogConflict("connection")
	}
	if version >= 29 {
		return nil
	}
	if _, err := tx.Exec(ctx, "ALTER TABLE public.controller_identity DROP CONSTRAINT IF EXISTS controller_identity_schema_version_check; ALTER TABLE public.controller_identity ADD CONSTRAINT controller_identity_schema_version_check CHECK(schema_version BETWEEN 1 AND 30)"); err != nil {
		return err
	}
	target := 29
	if controllerSchemaBound(version) {
		target = 30
	}
	_, err := tx.Exec(ctx, "UPDATE public.controller_identity SET schema_version=$1 WHERE singleton", target)
	return err
}
