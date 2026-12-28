package controller

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

// Internal contract for already authorized, reviewed stage admissions.
// Stages may use direct connectivity, existing dependencies or newly created
// connectivity. No provider classification, fixed stage count, mandatory
// verification probe or protected handoff is introduced here. The caller
// retains responsibility for choosing and authorizing each native operation.
type CreationStageSubmission struct {
	WorkflowID       string
	ExpectedRevision int64
	StageID          string
	Commands         []protocol.Command
	Dependencies     []InspectSelection
}

type CreationOperationRef struct {
	ID          string `json:"id"`
	Fingerprint string `json:"fingerprint"`
}

type CreationStageRecord struct {
	WorkflowID       string                 `json:"workflow_id"`
	Revision         int64                  `json:"revision"`
	PlanRevision     int64                  `json:"plan_revision,omitempty"`
	StageID          string                 `json:"stage_id"`
	Epoch            string                 `json:"epoch"`
	WriterGeneration string                 `json:"writer_generation"`
	Actor            string                 `json:"actor"`
	Operations       []CreationOperationRef `json:"operations"`
	Dependencies     []InspectSelection     `json:"dependencies"`
}

type CreationStageChild struct {
	Reference CreationOperationRef
	// Nil means missing history, not proof of absence or permission to retry.
	Job *Job
}

type CreationStageView struct {
	Record   CreationStageRecord
	Children []CreationStageChild
	// Historical receipts never certify current native or payload health.
	WriterState string
	EffectState string
}

type CreationWorkflowView struct {
	terminalFailure *CreationFailureFinding
	Retirement      *ConnectionRetirementRecord `json:"retirement,omitempty"`
	Deletion        *ConnectionDeleteRecord     `json:"deletion,omitempty"`
	ID              string
	Revision        int64
	Stages          []CreationStageView
}

func creationConflict(stage string) error {
	return diagnostic.Known("creation."+stage, "conflict", ErrConflict)
}

func (s *Store) prepareCreationStage(p CreationStageSubmission, actor string) (CreationStageRecord, []protocol.Command, error) {
	return s.prepareCreationStageMode(p, actor, false)
}

func (s *Store) prepareCreationStageMode(p CreationStageSubmission, actor string, review bool) (CreationStageRecord, []protocol.Command, error) {
	var r CreationStageRecord
	if !protocol.ValidID(p.WorkflowID) || !protocol.ValidID(p.StageID) || p.ExpectedRevision < 0 {
		return r, nil, diagnostic.Known("creation.selection", "validation", errors.New("select workflow, stage and expected revision"))
	}
	commands, err := s.prepareStageCommandsMode(p.Commands, actor, review)
	if err != nil {
		return r, nil, err
	}
	r = CreationStageRecord{WorkflowID: p.WorkflowID, StageID: p.StageID, Revision: p.ExpectedRevision + 1,
		Epoch: s.epoch, WriterGeneration: s.writerGeneration, Actor: actor,
		Operations: []CreationOperationRef{}, Dependencies: append([]InspectSelection{}, p.Dependencies...)}
	if r.Revision <= 0 {
		return r, nil, creationConflict("revision")
	}
	// Identical children are one immutable Job; conflicting duplicates must
	// not obscure membership or be admitted as new effects.
	seen := map[string]string{}
	unique := make([]protocol.Command, 0, len(commands))
	for _, c := range commands {
		if c.CreationMaterial != nil && c.CreationMaterial.WorkflowID != p.WorkflowID {
			return r, nil, creationConflict("material_scope")
		}
		fp := c.Fingerprint()
		if prior, ok := seen[c.ID]; ok {
			if prior != fp {
				return r, nil, creationConflict("operation_identity")
			}
			continue
		}
		seen[c.ID] = fp
		r.Operations = append(r.Operations, CreationOperationRef{c.ID, fp})
		unique = append(unique, c)
	}
	for _, dep := range r.Dependencies {
		if err = s.validateStageDependency(dep); err != nil {
			return r, nil, err
		}
	}
	return r, unique, nil
}

func (r CreationStageRecord) encoded() ([]byte, string, error) {
	raw, err := json.Marshal(r)
	return raw, protocol.Digest(raw), err
}

func decodeCreationStage(raw []byte, fp, id string, revision int64) (CreationStageRecord, error) {
	var r CreationStageRecord
	if err := json.Unmarshal(raw, &r); err != nil {
		return r, err
	}
	_, actual, err := r.encoded()
	if err != nil || actual != fp || r.WorkflowID != id || r.Revision != revision || r.PlanRevision < 0 ||
		!protocol.ValidID(r.StageID) || !protocol.ValidID(r.Epoch) || !protocol.ValidWriterGeneration(r.WriterGeneration) ||
		r.Actor == "" || len(r.Operations) == 0 || r.Dependencies == nil {
		return r, diagnostic.Known("creation.retained_selection", "integrity", errors.New("invalid retained creation stage"))
	}
	seen := map[string]bool{}
	for _, ref := range r.Operations {
		if !protocol.ValidID(ref.ID) || !protocol.ValidDigest(ref.Fingerprint) || seen[ref.ID] {
			return r, diagnostic.Known("creation.retained_operation", "integrity", errors.New("invalid retained stage membership"))
		}
		seen[ref.ID] = true
	}
	return r, nil
}

// SubmitCreationStage appends a reviewed stage attempt to the selected
// workflow revision. New jobs, their authority/schema changes and membership
// commit in one transaction. Exact old-revision replay is a read of the
// original admission, not another effect, even after later revisions.
// There is no automatic compensation, retry, advancement or workflow-wide
// claim of native readiness. Corrected attempts are explicit new revisions.
func (s *Store) SubmitCreationStage(ctx context.Context, p CreationStageSubmission, actor string) (CreationStageRecord, error) {
	r, commands, err := s.prepareCreationStage(p, actor)
	if err != nil {
		return CreationStageRecord{}, err
	}
	_, fp, err := r.encoded()
	if err != nil {
		return CreationStageRecord{}, err
	}
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return CreationStageRecord{}, err
	}
	defer tx.Rollback(ctx)
	// Same lock ordering for all workflow admissions; ordinary jobs never
	// acquire this lock. Schema and sorted node locks remain owned by the
	// existing admission primitive.
	if err = lockCreationWorkflow(ctx, tx, p.WorkflowID); err != nil {
		return CreationStageRecord{}, err
	}
	var previous []byte
	var previousFP string
	err = tx.QueryRow(ctx, "SELECT selection,selection_sha256 FROM creation_workflow_stages WHERE workflow_id=$1 AND revision=$2", p.WorkflowID, r.Revision).Scan(&previous, &previousFP)
	if err == nil {
		old, err := decodeCreationStage(previous, previousFP, p.WorkflowID, r.Revision)
		if err != nil {
			return CreationStageRecord{}, err
		}
		if previousFP != fp {
			return CreationStageRecord{}, creationConflict("replay")
		}
		// Lost ACK recovery must not recreate a missing child or re-admit
		// dependencies after the original atomic submission.
		for _, c := range commands {
			found, err := exactRetainedJob(ctx, tx, c)
			if err != nil {
				return CreationStageRecord{}, err
			}
			if !found {
				return CreationStageRecord{}, creationConflict("missing_history")
			}
			child, err := readCreationChild(ctx, tx, old, CreationOperationRef{c.ID, c.Fingerprint()})
			if err != nil {
				return CreationStageRecord{}, err
			}
			if child.Job == nil {
				return CreationStageRecord{}, creationConflict("missing_history")
			}
		}
		return old, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return CreationStageRecord{}, err
	}
	// A retained reviewed plan owns its own future stage selection. The
	// lower-level admission primitive cannot append an unreviewed stage.
	var planned bool
	if err = tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM creation_workflow_plans WHERE workflow_id=$1) OR EXISTS(SELECT 1 FROM creation_workflow_stages WHERE workflow_id=$1 AND selection ? 'plan_revision')", p.WorkflowID).Scan(&planned); err != nil {
		return CreationStageRecord{}, err
	}
	if planned {
		return CreationStageRecord{}, creationConflict("reviewed_plan")
	}
	if err = s.admitCreationStageTx(ctx, tx, r, commands); err != nil {
		return CreationStageRecord{}, err
	}
	if err = tx.Commit(ctx); err != nil {
		return CreationStageRecord{}, diagnostic.Wrap("creation.commit", err)
	}
	return r, nil
}

func lockCreationWorkflow(ctx context.Context, tx pgx.Tx, id string) error {
	_, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1,0))", "nodrix:creation-workflow:"+id)
	return err
}

// Caller holds the workflow lock and owns the transaction and post-commit
// schema cache publication. All effect admission still uses ordinary Jobs.
func (s *Store) admitCreationStageTx(ctx context.Context, tx pgx.Tx, r CreationStageRecord, commands []protocol.Command, retained ...InspectSelection) error {
	var latest, count int64
	if err := tx.QueryRow(ctx, "SELECT COALESCE(MAX(revision),0),count(*) FROM creation_workflow_stages WHERE workflow_id=$1", r.WorkflowID).Scan(&latest, &count); err != nil {
		return err
	}
	if latest != count || latest != r.Revision-1 {
		return creationConflict("revision")
	}
	raw, fp, err := r.encoded()
	if err != nil {
		return err
	}
	if err = requireDurableCommit(ctx, tx); err != nil {
		return err
	}
	dependencies := append(append([]InspectSelection{}, r.Dependencies...), retained...)
	if err = s.enqueueCommandsTx(ctx, tx, commands, dependencies, r.WorkflowID); err != nil {
		return err
	}
	_, err = tx.Exec(ctx, "INSERT INTO creation_workflow_stages(workflow_id,revision,selection,selection_sha256) VALUES($1,$2,$3,$4)", r.WorkflowID, r.Revision, raw, fp)
	return err
}

// A missing Job ID still referenced by a retained creation stage is
// not a new operation. This protects ordinary as well as grouped admission.
func checkMissingCreationJob(ctx context.Context, reader rowReader, id string) error {
	var retained bool
	if err := reader.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM creation_workflow_stages
		WHERE selection->'operations' @> jsonb_build_array(jsonb_build_object('id',$1::text)))
		OR EXISTS (SELECT 1 FROM creation_workflow_plans p
		WHERE p.selection->'stages' @> jsonb_build_array(jsonb_build_object('commands',jsonb_build_array(jsonb_build_object('id',$1::text))))
		AND EXISTS (SELECT 1 FROM jsonb_array_elements(p.selection->'stages') WITH ORDINALITY AS stage(value,ord)
			WHERE stage.ord <= p.admitted_through - (p.selection->>'base_stage_revision')::bigint
			AND stage.value->'commands' @> jsonb_build_array(jsonb_build_object('id',$1::text))))
        OR EXISTS(SELECT 1 FROM creation_workflow_plans p
          WHERE p.deletion->'steps' @> jsonb_build_array(jsonb_build_object('inspection',jsonb_build_object('id',$1::text)))
          OR p.deletion->'steps' @> jsonb_build_array(jsonb_build_object('reconcile',jsonb_build_object('id',$1::text)))
          OR p.deletion->'steps' @> jsonb_build_array(jsonb_build_object('removal',jsonb_build_object('id',$1::text)))
          OR p.deletion->'steps' @> jsonb_build_array(jsonb_build_object('recovery',jsonb_build_object('id',$1::text)))
          OR (p.deletion ? 'retries' AND (
            p.deletion->'retries' @> jsonb_build_array(jsonb_build_object('previous',jsonb_build_array(jsonb_build_object('inspection',jsonb_build_object('id',$1::text)))))
            OR p.deletion->'retries' @> jsonb_build_array(jsonb_build_object('previous',jsonb_build_array(jsonb_build_object('reconcile',jsonb_build_object('id',$1::text)))))
            OR p.deletion->'retries' @> jsonb_build_array(jsonb_build_object('previous',jsonb_build_array(jsonb_build_object('removal',jsonb_build_object('id',$1::text)))))
            OR p.deletion->'retries' @> jsonb_build_array(jsonb_build_object('previous',jsonb_build_array(jsonb_build_object('recovery',jsonb_build_object('id',$1::text))))))))`, id).Scan(&retained); err != nil {
		return diagnostic.Wrap("creation.check_job_reference", err)
	}
	if retained {
		return creationConflict("missing_history")
	}
	return nil
}

// ReadCreationWorkflow reads exact immutable membership and independently
// updated ordinary receipts from one snapshot. A missing child is explicit;
// corrupt fingerprints/receipts are never promoted to successful effects.
func (s *Store) ReadCreationWorkflow(ctx context.Context, id string) (CreationWorkflowView, error) {
	out := CreationWorkflowView{ID: id, Stages: []CreationStageView{}}
	if !protocol.ValidID(id) {
		return out, diagnostic.Known("creation.read_selection", "validation", errors.New("select workflow identity"))
	}
	tx, _, err := beginBrowse(ctx, s)
	if err != nil {
		return out, err
	}
	defer tx.Rollback(ctx)
	return s.readCreationWorkflowFrom(ctx, tx, id)
}

func (s *Store) readCreationWorkflowFrom(ctx context.Context, tx pgx.Tx, id string) (CreationWorkflowView, error) {
	out := CreationWorkflowView{ID: id, Stages: []CreationStageView{}}
	rows, err := tx.Query(ctx, "SELECT revision,selection,selection_sha256 FROM creation_workflow_stages WHERE workflow_id=$1 ORDER BY revision", id)
	if err != nil {
		return out, err
	}
	defer rows.Close()
	for rows.Next() {
		var revision int64
		var raw []byte
		var fp string
		if err = rows.Scan(&revision, &raw, &fp); err != nil {
			return out, err
		}
		if revision != out.Revision+1 {
			return out, diagnostic.Known("creation.history_gap", "integrity", errors.New("retained workflow revisions are incomplete"))
		}
		r, err := decodeCreationStage(raw, fp, id, revision)
		if err != nil {
			return out, err
		}
		v := CreationStageView{Record: r, WriterState: "current", Children: []CreationStageChild{}}
		if r.Epoch != s.epoch || r.WriterGeneration != s.writerGeneration {
			v.WriterState = "historical"
		}
		out.Stages = append(out.Stages, v)
		out.Revision = revision
	}
	if err = rows.Err(); err != nil {
		return out, err
	}
	rows.Close()
	if out.Revision == 0 {
		return out, pgx.ErrNoRows
	}
	for i := range out.Stages {
		v := &out.Stages[i]
		for _, ref := range v.Record.Operations {
			child, err := readCreationChild(ctx, tx, v.Record, ref)
			if err != nil {
				return out, err
			}
			v.Children = append(v.Children, child)
		}
		v.EffectState = creationEffectState(v.Children)
	}
	return out, nil
}

func readCreationChild(ctx context.Context, reader rowReader, r CreationStageRecord, ref CreationOperationRef) (CreationStageChild, error) {
	child := CreationStageChild{Reference: ref}
	j, err := readJob(ctx, reader, ref.ID)
	if errors.Is(err, pgx.ErrNoRows) {
		return child, nil
	}
	if err != nil {
		return child, err
	}
	return validateCreationChild(r, ref, j)
}

func validateCreationChild(r CreationStageRecord, ref CreationOperationRef, j Job) (CreationStageChild, error) {
	child := CreationStageChild{Reference: ref}
	c := j.Command
	if c.Validate() != nil || c.ID != ref.ID || c.Fingerprint() != ref.Fingerprint ||
		c.Actor != r.Actor || c.Epoch != r.Epoch || c.WriterGeneration != r.WriterGeneration {
		return child, creationConflict("retained_job")
	}
	if err := validatePreparedStageJob(j); err != nil {
		return child, err
	}
	child.Job = &j
	return child, nil
}

// Keep each actual child outcome. In particular uncertainty takes
// precedence over a partial success, and missing history is not a failure
// receipt or proof of no effect.
func creationEffectState(children []CreationStageChild) string {
	var verified, rejected, pending, uncertain, missing bool
	for _, child := range children {
		if child.Job == nil {
			missing = true
			continue
		}
		switch child.Job.State {
		case "verified":
			verified = true
		case "rejected":
			rejected = true
		case "uncertain":
			uncertain = true
		case "queued", "dispatched":
			pending = true
		default:
			missing = true
		}
	}
	switch {
	case missing:
		return "history_missing"
	case uncertain:
		return "uncertain"
	case pending:
		return "pending"
	case verified && rejected:
		return "partial"
	case rejected:
		return "rejected"
	case verified:
		return "verified"
	default:
		return "history_missing"
	}
}
