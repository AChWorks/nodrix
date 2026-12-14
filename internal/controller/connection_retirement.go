package controller

import (
	"context"
	"encoding/json"
	"errors"
	"slices"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

// Retirement closes a logical workflow, not an engine instance. Only
// existing exact removal receipts establish verified cleanup. Detach never
// submits a native operation.
const (
	ConnectionRetirementCleanup = "verified_cleanup"
	ConnectionRetirementDetach  = "detach"
	ConnectionRetirementDelete  = "delete"
)

type ConnectionRetirementSelection struct {
	WorkflowID       string `json:"workflow_id"`
	PlanRevision     int64  `json:"plan_revision"`
	StageRevision    int64  `json:"stage_revision"`
	WriterGeneration string `json:"writer_generation"`
}
type ConnectionRetirementFinding struct {
	OperationID           string `json:"operation_id"`
	Node                  string `json:"node,omitempty"`
	Resource              string `json:"resource,omitempty"`
	State                 string `json:"state"`
	RemovalOperationID    string `json:"removal_operation_id,omitempty"`
	InspectionOperationID string `json:"inspection_operation_id,omitempty"`
}
type ConnectionRetirementReview struct {
	Selection       ConnectionRetirementSelection `json:"selection"`
	Findings        []ConnectionRetirementFinding `json:"findings"`
	CleanupVerified bool                          `json:"cleanup_verified"`
	Actor           string                        `json:"actor"`
}
type ConnectionRetirementRecord struct {
	Review ConnectionRetirementReview `json:"review"`
	Mode   string                     `json:"mode"`
}

func retirementEncoded(r ConnectionRetirementRecord) ([]byte, string, error) {
	raw, err := json.Marshal(r)
	return raw, protocol.Digest(raw), err
}
func decodeConnectionRetirement(raw []byte, digest *string, id string, revision, through int64) (*ConnectionRetirementRecord, error) {
	if len(raw) == 0 && digest == nil {
		return nil, nil
	}
	var r ConnectionRetirementRecord
	if digest == nil || json.Unmarshal(raw, &r) != nil {
		return nil, creationPlanIntegrity()
	}
	_, fp, err := retirementEncoded(r)
	sel := r.Review.Selection
	if err != nil || fp != *digest || sel.WorkflowID != id || sel.PlanRevision != revision || sel.StageRevision != through ||
		!protocol.ValidWriterGeneration(sel.WriterGeneration) || r.Review.Actor == "" || r.Review.Findings == nil ||
		(r.Mode != ConnectionRetirementCleanup && r.Mode != ConnectionRetirementDetach && r.Mode != ConnectionRetirementDelete) {
		return nil, creationPlanIntegrity()
	}
	clean := true
	seen := map[string]bool{}
	for _, f := range r.Review.Findings {
		if !protocol.ValidID(f.OperationID) || seen[f.OperationID] {
			return nil, creationPlanIntegrity()
		}
		seen[f.OperationID] = true
		switch f.State {
		case "verified_absent":
			if !protocol.ValidID(f.RemovalOperationID) || f.InspectionOperationID != "" || !protocol.ValidID(f.Node) || f.Resource == "" {
				return nil, creationPlanIntegrity()
			}
		case deleteNoEffect:
			if r.Mode != ConnectionRetirementDelete || !protocol.ValidID(f.InspectionOperationID) || f.RemovalOperationID != "" || !protocol.ValidID(f.Node) || f.Resource == "" {
				return nil, creationPlanIntegrity()
			}
		case deletePreserved:
			if r.Mode != ConnectionRetirementDelete || f.InspectionOperationID != "" || f.RemovalOperationID != "" || !protocol.ValidID(f.Node) || f.Resource == "" {
				return nil, creationPlanIntegrity()
			}
			clean = false
		case "unresolved", "unverified":
			if r.Mode == ConnectionRetirementDelete || f.InspectionOperationID != "" || f.RemovalOperationID != "" {
				return nil, creationPlanIntegrity()
			}
			clean = false
		default:
			return nil, creationPlanIntegrity()
		}
	}
	if clean != r.Review.CleanupVerified || r.Mode == ConnectionRetirementCleanup && !clean {
		return nil, creationPlanIntegrity()
	}
	return &r, nil
}
func (s *Store) retirementFinding(ctx context.Context, tx pgx.Tx, j Job) (ConnectionRetirementFinding, error) {
	c := j.Command
	f := ConnectionRetirementFinding{OperationID: c.ID, Node: c.Node, Resource: c.Resource.Key(), State: "unverified"}
	if j.State != "verified" && j.State != "rejected" {
		f.State = "unresolved"
		return f, nil
	}
	if c.Epoch != s.epoch || c.WriterGeneration != s.writerGeneration {
		return f, nil
	}
	var current bool
	err := tx.QueryRow(ctx, "SELECT writer_generation=$2 AND NOT revoked FROM nodes WHERE id=$1", c.Node, s.writerGeneration).Scan(&current)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && !current {
		return f, nil
	}
	if err != nil {
		return f, err
	}
	r, err := readCurrentResourceRecord(ctx, tx, c.Node, c.Resource.Key(), c.Fence)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && (r.localAuthority || r.source != "central" || r.present == nil || *r.present) {
		return f, nil
	}
	if err != nil {
		return f, err
	}
	resource, err := r.resource(c.Resource.Key())
	if err != nil {
		return f, err
	}
	var removed Job
	var raw []byte
	var fp string
	var later bool
	err = tx.QueryRow(ctx, `SELECT j.command,j.state,j.receipt,j.fingerprint,j.seq>=original.seq FROM jobs j
 JOIN jobs original ON original.id=$2
 WHERE j.id=$1 AND j.node=original.node AND j.resource=original.resource`, r.operation, c.ID).Scan(&removed.Command, &removed.State, &raw, &fp, &later)
	if errors.Is(err, pgx.ErrNoRows) {
		return f, nil
	}
	if err != nil {
		return f, err
	}
	if len(raw) > 0 {
		removed.Receipt = &protocol.Receipt{}
		if err = json.Unmarshal(raw, removed.Receipt); err != nil {
			return f, err
		}
	}
	if removed.Command.Fingerprint() != fp || validatePreparedStageJob(removed) != nil {
		return f, creationPlanIntegrity()
	}
	rc := removed.Command
	if !later || removed.State != "verified" || removed.Receipt == nil || removed.Receipt.Observed != "absent" ||
		!rc.RemovesResource() || rc.Epoch != c.Epoch || rc.WriterGeneration != c.WriterGeneration || rc.Fence != c.Fence ||
		rc.Node != c.Node || rc.Resource.Key() != c.Resource.Key() {
		return f, nil
	}
	actual, err := removed.Receipt.VerifiedResource(rc)
	if err != nil {
		return f, err
	}
	a, _ := json.Marshal(actual)
	b, _ := json.Marshal(resource)
	if protocol.Digest(a) != protocol.Digest(b) {
		return f, creationPlanIntegrity()
	}
	var pending bool
	if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM jobs WHERE node=$1 AND resource=$2
 AND coalesce(command->>'writer_generation','')=$3 AND state IN ('queued','dispatched','uncertain'))`, c.Node, c.Resource.Key(), s.writerGeneration).Scan(&pending); err != nil {
		return f, err
	}
	if pending {
		f.State = "unresolved"
		return f, nil
	}
	f.State, f.RemovalOperationID = "verified_absent", rc.ID
	return f, nil
}
func (s *Store) connectionRetirementReview(ctx context.Context, tx pgx.Tx, sel ConnectionRetirementSelection, actor string, plans []retainedCreationPlan, history CreationWorkflowView) (ConnectionRetirementReview, error) {
	out := ConnectionRetirementReview{Selection: sel, Actor: actor, Findings: []ConnectionRetirementFinding{}, CleanupVerified: true}
	if !protocol.ValidID(sel.WorkflowID) || len(plans) == 0 || plans[len(plans)-1].Pair == nil || actor == "" ||
		sel.PlanRevision != int64(len(plans)) || sel.StageRevision != history.Revision || sel.WriterGeneration != s.writerGeneration || history.Retirement != nil {
		return out, creationConflict("retirement_selection")
	}
	// Include all admitted children, even superseded attempts. Reuse
	// dependencies are not native mutations by this workflow.
	seen := map[string]bool{}
	for _, stage := range history.Stages {
		for _, ch := range stage.Children {
			if seen[ch.Reference.ID] {
				continue
			}
			seen[ch.Reference.ID] = true
			f := ConnectionRetirementFinding{OperationID: ch.Reference.ID, State: "unverified"}
			if ch.Job != nil {
				if ch.Job.Command.ReadOnlyOperation() {
					continue
				}
				var err error
				f, err = s.retirementFinding(ctx, tx, *ch.Job)
				if err != nil {
					return out, err
				}
			}
			out.Findings = append(out.Findings, f)
			out.CleanupVerified = out.CleanupVerified && f.State == "verified_absent"
		}
	}
	return out, nil
}

// The authenticated Owner panel owns preview and exact confirmation.
// This action grants no additional delegated permission.
func (s *Store) PreviewPanelConnectionRetirement(ctx context.Context, sel ConnectionRetirementSelection, owner string) (ConnectionRetirementReview, error) {
	if owner == "" {
		return ConnectionRetirementReview{}, accessDenied()
	}
	return s.previewConnectionRetirement(ctx, sel, creationPanelActor(owner))
}

func (s *Store) previewConnectionRetirement(ctx context.Context, sel ConnectionRetirementSelection, actor string) (ConnectionRetirementReview, error) {
	var out ConnectionRetirementReview
	tx, _, err := beginBrowse(ctx, s)
	if err != nil {
		return out, err
	}
	defer tx.Rollback(ctx)
	plans, history, err := s.readCreationPlansFrom(ctx, tx, sel.WorkflowID)
	if err != nil {
		return out, err
	}
	return s.connectionRetirementReview(ctx, tx, sel, actor, plans, history)
}
func (s *Store) ConfirmPanelConnectionRetirement(ctx context.Context, review ConnectionRetirementReview, mode, owner string) (ConnectionRetirementRecord, error) {
	if owner == "" {
		return ConnectionRetirementRecord{}, accessDenied()
	}
	return s.confirmConnectionRetirement(ctx, review, mode, creationPanelActor(owner))
}

func (s *Store) confirmConnectionRetirement(ctx context.Context, review ConnectionRetirementReview, mode, actor string) (ConnectionRetirementRecord, error) {
	var out ConnectionRetirementRecord
	if actor == "" || review.Actor != actor {
		return out, accessDenied()
	}
	sel := review.Selection
	if !protocol.ValidID(sel.WorkflowID) || sel.WriterGeneration != s.writerGeneration || (mode != ConnectionRetirementCleanup && mode != ConnectionRetirementDetach) {
		return out, creationConflict("retirement_selection")
	}
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return out, err
	}
	defer tx.Rollback(ctx)
	if err = lockCreationWorkflow(ctx, tx, sel.WorkflowID); err != nil {
		return out, err
	}
	// Same lock order as creation admission and writer recovery. A reader
	// that does not understand retirement must not reopen a closed plan.
	if _, err = tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", schemaMigrationLock); err != nil {
		return out, err
	}
	var active bool
	var version int
	if err = tx.QueryRow(ctx, "SELECT writer_generation=$1,schema_version FROM controller_identity WHERE singleton FOR UPDATE", s.writerGeneration).Scan(&active, &version); err != nil {
		return out, err
	}
	if !active || !SupportsControllerSchema(version) {
		return out, creationConflict("retirement_writer")
	}
	if version < 23 {
		if _, err = tx.Exec(ctx, `ALTER TABLE public.controller_identity DROP CONSTRAINT IF EXISTS controller_identity_schema_version_check;
ALTER TABLE public.controller_identity ADD CONSTRAINT controller_identity_schema_version_check CHECK(schema_version BETWEEN 1 AND 24)`); err != nil {
			return out, err
		}
		target := 23
		if controllerSchemaBound(version) {
			target = 24
		}
		if _, err = tx.Exec(ctx, "UPDATE public.controller_identity SET schema_version=$1 WHERE singleton", target); err != nil {
			return out, err
		}
	}
	if err = requireDurableCommit(ctx, tx); err != nil {
		return out, err
	}
	plans, history, err := s.readCreationPlansFrom(ctx, tx, sel.WorkflowID)
	if err != nil {
		return out, err
	}
	request := ConnectionRetirementRecord{Review: review, Mode: mode}
	raw, fp, err := retirementEncoded(request)
	if err != nil {
		return out, err
	}
	if history.Retirement != nil {
		_, oldFP, e := retirementEncoded(*history.Retirement)
		if e != nil || fp != oldFP {
			return out, creationConflict("retirement_replay")
		}
		return *history.Retirement, nil
	}
	if len(plans) == 0 || plans[len(plans)-1].Pair == nil {
		return out, creationConflict("retirement_selection")
	}
	pair := plans[len(plans)-1].Pair
	nodes := []string{pair.NodeA, pair.NodeB}
	slices.Sort(nodes)
	for _, node := range nodes {
		// Metadata closure remains available offline. Serialize with ordinary
		// node admission/receipts without requiring active enrollment.
		if _, err = tx.Exec(ctx, "SELECT id FROM nodes WHERE id=$1 FOR NO KEY UPDATE", node); err != nil {
			return out, err
		}
	}
	plans, history, err = s.readCreationPlansFrom(ctx, tx, sel.WorkflowID)
	if err != nil {
		return out, err
	}
	current, err := s.connectionRetirementReview(ctx, tx, sel, review.Actor, plans, history)
	if err != nil {
		return out, err
	}
	_, currentFP, err := retirementEncoded(ConnectionRetirementRecord{Review: current, Mode: mode})
	if err != nil || currentFP != fp {
		return out, creationConflict("retirement_review_changed")
	}
	if mode == ConnectionRetirementCleanup && !current.CleanupVerified {
		return out, diagnostic.WithDetail("connection.retirement.cleanup", "conflict", "native removal is not verified for all admitted operations; reconcile and remove eligible resources or explicitly detach the association", ErrConflict)
	}
	if err = s.checkHumanRequest(ctx, tx); err != nil {
		return out, err
	}
	tag, err := tx.Exec(ctx, "UPDATE creation_workflow_plans SET retirement=$3,retirement_sha256=$4 WHERE workflow_id=$1 AND revision=$2 AND retirement IS NULL", sel.WorkflowID, sel.PlanRevision, raw, fp)
	if err != nil {
		return out, err
	}
	if tag.RowsAffected() != 1 {
		return out, creationConflict("retirement_selection")
	}
	if err = tx.Commit(ctx); err != nil {
		return out, err
	}
	return request, nil
}
