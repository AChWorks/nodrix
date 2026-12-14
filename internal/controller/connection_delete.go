package controller

import (
	"context"
	"encoding/json"
	"errors"
	"slices"

	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

// Delete is one reviewed workflow commitment. The record owns only the
// operator selection and references to ordinary Jobs, not another queue or
// native executor. Existing creation stages and receipts remain immutable.
type ConnectionDeleteTarget struct {
	Origin           CreationOperationRef `json:"origin"`
	Node             string               `json:"node"`
	Resource         string               `json:"resource"`
	Fence            int64                `json:"fence"`
	StageRevision    int64                `json:"stage_revision"`
	OriginalState    string               `json:"original_state"`
	CurrentOperation string               `json:"current_operation,omitempty"`
	Specification    string               `json:"specification,omitempty"`
	NativeIdentity   string               `json:"native_identity,omitempty"`
	Disposition      string               `json:"disposition"`
	Reason           string               `json:"reason,omitempty"`
	Evidence         string               `json:"evidence,omitempty"`
}

type ConnectionDeleteReview struct {
	Selection ConnectionRetirementSelection `json:"selection"`
	Actor     string                        `json:"actor"`
	Targets   []ConnectionDeleteTarget      `json:"targets"`
}

type ConnectionDeleteStep struct {
	State      string                `json:"state"`
	Reason     string                `json:"reason,omitempty"`
	Reconcile  *CreationOperationRef `json:"reconcile,omitempty"`
	Inspection *CreationOperationRef `json:"inspection,omitempty"`
	Removal    *CreationOperationRef `json:"removal,omitempty"`
	Recovery   *CreationOperationRef `json:"recovery,omitempty"`
	Evidence   string                `json:"evidence,omitempty"`
}

type ConnectionDeleteRecord struct {
	Review ConnectionDeleteReview `json:"review"`
	Steps  []ConnectionDeleteStep `json:"steps"`
}

const (
	deleteWaiting   = "waiting"
	deletePreserved = "preserved"
	deleteAbsent    = "verified_absent"
	deleteNoEffect  = "verified_no_effect"
	deleteBlocked   = "blocked"
)

func deleteSettled(state string) bool {
	return state == deletePreserved || state == deleteAbsent || state == deleteNoEffect
}
func deleteEncoded(v any) ([]byte, string, error) {
	raw, err := json.Marshal(v)
	return raw, protocol.Digest(raw), err
}
func deletionJobID(review ConnectionDeleteReview, t ConnectionDeleteTarget, phase string) string {
	_, fp, _ := deleteEncoded(review)
	return "delete-" + protocol.Digest([]byte(fp+"\x00"+t.Origin.ID+"\x00"+phase))
}
func decodeConnectionDelete(raw []byte, digest *string, id string, revision, through int64) (*ConnectionDeleteRecord, error) {
	if len(raw) == 0 && digest == nil {
		return nil, nil
	}
	var d ConnectionDeleteRecord
	if digest == nil || json.Unmarshal(raw, &d) != nil {
		return nil, creationPlanIntegrity()
	}
	_, fp, err := deleteEncoded(d)
	sel := d.Review.Selection
	if err != nil || fp != *digest || sel.WorkflowID != id || sel.PlanRevision != revision || sel.StageRevision != through ||
		!protocol.ValidWriterGeneration(sel.WriterGeneration) || d.Review.Actor == "" || d.Review.Targets == nil || d.Steps == nil || len(d.Review.Targets) != len(d.Steps) {
		return nil, creationPlanIntegrity()
	}
	seen := map[accessPair]bool{}
	for i, t := range d.Review.Targets {
		step := d.Steps[i]
		key := accessPair{t.Node, t.Resource}
		if !protocol.ValidID(t.Origin.ID) || !protocol.ValidDigest(t.Origin.Fingerprint) || !protocol.ValidID(t.Node) || t.Resource == "" || t.Fence < 0 || t.StageRevision <= 0 || t.StageRevision > through || seen[key] {
			return nil, creationPlanIntegrity()
		}
		seen[key] = true
		if t.Disposition != deleteWaiting && t.Disposition != deletePreserved && t.Disposition != deleteAbsent && t.Disposition != deleteBlocked {
			return nil, creationPlanIntegrity()
		}
		if step.State != deleteWaiting && step.State != deleteBlocked && !deleteSettled(step.State) {
			return nil, creationPlanIntegrity()
		}
		if deleteSettled(t.Disposition) && (step.State != t.Disposition || step.Evidence != t.Evidence || step.Reconcile != nil || step.Inspection != nil || step.Removal != nil || step.Recovery != nil) {
			return nil, creationPlanIntegrity()
		}
		if t.Disposition == deleteWaiting && !protocol.ValidDigest(t.Specification) {
			return nil, creationPlanIntegrity()
		}
		if t.NativeIdentity != "" && !protocol.ValidDigest(t.NativeIdentity) {
			return nil, creationPlanIntegrity()
		}
		if (step.State == deleteAbsent || step.State == deleteNoEffect) && !protocol.ValidID(step.Evidence) {
			return nil, creationPlanIntegrity()
		}
		for phase, ref := range map[string]*CreationOperationRef{"reconcile": step.Reconcile, "inspect": step.Inspection, "remove": step.Removal, "recover": step.Recovery} {
			if ref != nil && (ref.ID != deletionJobID(d.Review, t, phase) || !protocol.ValidDigest(ref.Fingerprint)) {
				return nil, creationPlanIntegrity()
			}
		}
	}
	return &d, nil
}

// Select current intent from the exact admitted member. A later independent
// Ensure/adoption/retirement or authority return is not the selected member.
// Ordinary lifecycle and configuration changes remain individually manageable;
// their current receipt can select the same retained member for Delete.
func deleteCurrentResource(ctx context.Context, tx pgx.Tx, j Job) (protocol.Resource, string, string, bool, error) {
	c := j.Command
	resource := c.Resource
	var native string
	if j.Receipt != nil && j.State == "verified" {
		v, e := j.Receipt.VerifiedResource(c)
		if e != nil {
			return resource, "", "", false, e
		}
		resource = v
		native = j.Receipt.CreationNativeIdentity
	}
	record, err := readCurrentResourceRecord(ctx, tx, c.Node, c.Resource.Key(), c.Fence)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && record.localAuthority {
		return resource, "", "", false, nil
	}
	if err != nil {
		return resource, "", "", false, err
	}
	if record.present == nil {
		// A rejected or uncertain first creation can have owned partial
		// artifacts even though no verified central desired row exists.
		return resource, "", native, j.State != "verified" && c.QuickPairing == nil, nil
	}
	if record.source != "central" {
		return resource, "", "", false, nil
	}
	current, err := record.resource(c.Resource.Key())
	if err != nil {
		return resource, "", "", false, err
	}
	if !*record.present {
		return current, record.operation, "", false, nil
	}
	if record.operation != c.ID {
		if j.State != "verified" {
			return current, record.operation, "", false, nil
		}
		var independent bool
		err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM jobs original JOIN jobs later ON later.node=original.node AND later.resource=original.resource AND later.seq>original.seq
 WHERE original.id=$1 AND later.state='verified' AND later.command->>'action' IN ('ensure','adopt','detach','remove','takeover','release','engine_migrate','route_switch'))`, c.ID).Scan(&independent)
		if err != nil || independent {
			return current, record.operation, "", false, err
		}
		latest, e := readJob(ctx, tx, record.operation)
		if e != nil {
			return current, record.operation, "", false, e
		}
		if latest.State != "verified" || validatePreparedStageJob(latest) != nil || latest.Command.Node != c.Node || latest.Command.Fence != c.Fence || latest.Command.Epoch != c.Epoch || latest.Command.WriterGeneration != c.WriterGeneration {
			return current, record.operation, "", false, creationPlanIntegrity()
		}
		if latest.Receipt.NativeInstanceIdentity != "" {
			native = latest.Receipt.NativeInstanceIdentity
		}
	}
	return current, record.operation, native, true, nil
}

// Known reuse is not ownership. Fresh creation evidence permits an ordinary
// explicitly reviewed Delete after an old incarnation was removed; otherwise
// preserve a key with earlier independently admitted mutating intent.
func deletePriorUse(ctx context.Context, tx pgx.Tx, workflow string, j Job) (bool, error) {
	if j.Receipt != nil && j.Receipt.HasCreationProof(j.Command) {
		return false, nil
	}
	if j.Receipt != nil && protocol.ValidDigest(j.Receipt.EnsureContinuity) {
		var own bool
		err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM jobs origin JOIN creation_workflow_stages st
 ON st.selection->'operations' @> jsonb_build_array(jsonb_build_object('id',origin.id))
 WHERE origin.fingerprint=$1 AND origin.node=$2 AND origin.resource=$3 AND st.workflow_id=$4)`, j.Receipt.EnsureContinuity, j.Command.Node, j.Command.Resource.Key(), workflow).Scan(&own)
		if err != nil || !own {
			return !own, err
		}
	}
	var used bool
	err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM jobs original JOIN jobs prior ON prior.node=original.node AND prior.resource=original.resource AND prior.seq<original.seq
 WHERE original.id=$1 AND prior.state IN ('queued','dispatched','verified','uncertain')
 AND prior.command->>'action' NOT IN ('inspect','measure','route_prepare','reconcile','remove')
 AND NOT EXISTS(SELECT 1 FROM creation_workflow_stages st WHERE st.workflow_id=$2
 AND st.selection->'operations' @> jsonb_build_array(jsonb_build_object('id',prior.id))))
 OR EXISTS(SELECT 1 FROM returned_state r WHERE r.node=$3 AND r.resource=$4 AND r.present)`, j.Command.ID, workflow, j.Command.Node, j.Command.Resource.Key()).Scan(&used)
	return used, err
}

func (s *Store) reviewConnectionDelete(ctx context.Context, tx pgx.Tx, sel ConnectionRetirementSelection, actor string, plans []retainedCreationPlan, history CreationWorkflowView) (ConnectionDeleteReview, error) {
	out := ConnectionDeleteReview{Selection: sel, Actor: actor, Targets: []ConnectionDeleteTarget{}}
	if !protocol.ValidID(sel.WorkflowID) || len(plans) == 0 || plans[len(plans)-1].Pair == nil || actor == "" ||
		sel.PlanRevision != int64(len(plans)) || sel.StageRevision != history.Revision || sel.WriterGeneration != s.writerGeneration || history.Retirement != nil || history.Deletion != nil {
		return out, creationConflict("delete_selection")
	}
	if plans[len(plans)-1].Epoch != s.epoch || plans[len(plans)-1].WriterGeneration != s.writerGeneration || creationHistoryMissing(history) {
		return out, creationConflict("delete_history")
	}
	seen := map[accessPair]bool{}
	// Reverse admitted stages: remove dependents before their own underlay.
	// A selected reused dependency that was never admitted as an effect is
	// not a deletion target.
	for i := len(history.Stages) - 1; i >= 0; i-- {
		st := history.Stages[i]
		for k := len(st.Children) - 1; k >= 0; k-- {
			ch := st.Children[k]
			if ch.Job == nil {
				return out, creationConflict("delete_history")
			}
			j := *ch.Job
			c := j.Command
			if c.ReadOnlyOperation() {
				continue
			}
			key := accessPair{c.Node, c.Resource.Key()}
			if seen[key] {
				continue
			}
			seen[key] = true
			if c.Fingerprint() != ch.Reference.Fingerprint || validatePreparedStageJob(j) != nil {
				return out, creationPlanIntegrity()
			}
			t := ConnectionDeleteTarget{Origin: ch.Reference, Node: c.Node, Resource: c.Resource.Key(), Fence: c.Fence, StageRevision: st.Record.Revision, OriginalState: j.State, Disposition: deletePreserved, Reason: "independent"}
			if c.Epoch != s.epoch || c.WriterGeneration != s.writerGeneration || c.Action != "ensure" || !c.Resource.IsEngineInstance() {
				out.Targets = append(out.Targets, t)
				continue
			}
			f, e := s.retirementFinding(ctx, tx, j)
			if e != nil {
				return out, e
			}
			if f.State == "verified_absent" {
				t.Disposition, t.Reason, t.Evidence = deleteAbsent, "", f.RemovalOperationID
				out.Targets = append(out.Targets, t)
				continue
			}
			resource, current, native, ok, e := deleteCurrentResource(ctx, tx, j)
			if e != nil {
				return out, e
			}
			prior, e := deletePriorUse(ctx, tx, sel.WorkflowID, j)
			if e != nil {
				return out, e
			}
			shared, e := connectionRemovalUsed(ctx, tx, sel.WorkflowID, c.Node, resource, false)
			if e != nil {
				return out, e
			}
			switch {
			case shared || prior:
				t.Reason = "shared_or_reused"
			case !ok && (j.State == "uncertain" || j.State == "queued" || j.State == "dispatched"):
				t.Disposition, t.Reason = deleteBlocked, "creation_unresolved"
			case !ok:
				t.Reason = "selection_changed"
			default:
				t.Disposition, t.Reason = deleteWaiting, ""
				t.CurrentOperation, t.NativeIdentity = current, native
				_, t.Specification, e = deleteEncoded(resource)
				if e != nil {
					return out, e
				}
			}
			out.Targets = append(out.Targets, t)
		}
	}
	return out, nil
}

func (s *Store) PreviewPanelConnectionDelete(ctx context.Context, sel ConnectionRetirementSelection, owner string) (ConnectionDeleteReview, error) {
	if owner == "" {
		return ConnectionDeleteReview{}, accessDenied()
	}
	return s.previewConnectionDelete(ctx, sel, creationPanelActor(owner))
}
func (s *Store) previewConnectionDelete(ctx context.Context, sel ConnectionRetirementSelection, actor string) (ConnectionDeleteReview, error) {
	tx, _, err := beginBrowse(ctx, s)
	if err != nil {
		return ConnectionDeleteReview{}, err
	}
	defer tx.Rollback(ctx)
	plans, history, err := s.readCreationPlansFrom(ctx, tx, sel.WorkflowID)
	if err != nil {
		return ConnectionDeleteReview{}, err
	}
	return s.reviewConnectionDelete(ctx, tx, sel, actor, plans, history)
}

func lockDeleteNodes(ctx context.Context, tx pgx.Tx, pair *CreationPair) error {
	if pair == nil {
		return creationConflict("delete_selection")
	}
	nodes := []string{pair.NodeA, pair.NodeB}
	slices.Sort(nodes)
	for _, node := range nodes {
		if _, err := tx.Exec(ctx, "SELECT id FROM nodes WHERE id=$1 FOR NO KEY UPDATE", node); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) ConfirmPanelConnectionDelete(ctx context.Context, review ConnectionDeleteReview, owner string) (ConnectionDeleteRecord, error) {
	if owner == "" {
		return ConnectionDeleteRecord{}, accessDenied()
	}
	return s.confirmConnectionDelete(ctx, review, creationPanelActor(owner))
}
func (s *Store) confirmConnectionDelete(ctx context.Context, review ConnectionDeleteReview, actor string) (ConnectionDeleteRecord, error) {
	var out ConnectionDeleteRecord
	sel := review.Selection
	if actor == "" || actor != review.Actor {
		return out, accessDenied()
	}
	if !protocol.ValidID(sel.WorkflowID) || sel.WriterGeneration != s.writerGeneration {
		return out, creationConflict("delete_selection")
	}
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return out, err
	}
	defer tx.Rollback(ctx)
	if err = lockCreationWorkflow(ctx, tx, sel.WorkflowID); err != nil {
		return out, err
	}
	if _, err = tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", schemaMigrationLock); err != nil {
		return out, err
	}
	var active bool
	var version int
	if err = tx.QueryRow(ctx, "SELECT writer_generation=$1,schema_version FROM controller_identity WHERE singleton FOR UPDATE", s.writerGeneration).Scan(&active, &version); err != nil {
		return out, err
	}
	if !active || !SupportsControllerSchema(version) {
		return out, creationConflict("delete_writer")
	}
	plans, history, err := s.readCreationPlansFrom(ctx, tx, sel.WorkflowID)
	if err != nil {
		return out, err
	}
	_, fp, err := deleteEncoded(review)
	if err != nil {
		return out, err
	}
	if history.Deletion != nil {
		_, old, _ := deleteEncoded(history.Deletion.Review)
		if old != fp {
			return out, creationConflict("delete_replay")
		}
		return *history.Deletion, nil
	}
	if len(plans) == 0 {
		return out, pgx.ErrNoRows
	}
	if err = lockDeleteNodes(ctx, tx, plans[len(plans)-1].Pair); err != nil {
		return out, err
	}
	plans, history, err = s.readCreationPlansFrom(ctx, tx, sel.WorkflowID)
	if err != nil {
		return out, err
	}
	current, err := s.reviewConnectionDelete(ctx, tx, sel, actor, plans, history)
	if err != nil {
		return out, err
	}
	_, actual, _ := deleteEncoded(current)
	if actual != fp {
		return out, creationConflict("delete_review_changed")
	}
	if err = s.checkHumanRequest(ctx, tx); err != nil {
		return out, err
	}
	if version < 25 {
		if _, err = tx.Exec(ctx, `ALTER TABLE public.controller_identity DROP CONSTRAINT IF EXISTS controller_identity_schema_version_check;
ALTER TABLE public.controller_identity ADD CONSTRAINT controller_identity_schema_version_check CHECK(schema_version BETWEEN 1 AND 26)`); err != nil {
			return out, err
		}
		target := 25
		if controllerSchemaBound(version) {
			target = 26
		}
		if _, err = tx.Exec(ctx, "UPDATE public.controller_identity SET schema_version=$1 WHERE singleton", target); err != nil {
			return out, err
		}
	}
	out = ConnectionDeleteRecord{Review: current, Steps: []ConnectionDeleteStep{}}
	for _, t := range current.Targets {
		out.Steps = append(out.Steps, ConnectionDeleteStep{State: t.Disposition, Reason: t.Reason, Evidence: t.Evidence})
	}
	if err = s.saveConnectionDelete(ctx, tx, out); err != nil {
		return out, err
	}
	return out, tx.Commit(ctx)
}

// Store only exact selection/progress and Job references. Terminal closure
// retains separate outcome evidence; a preserved member is never called
// removed. Existing explicit association-only detach remains available.
func (s *Store) saveConnectionDelete(ctx context.Context, tx pgx.Tx, d ConnectionDeleteRecord) error {
	if err := requireDurableCommit(ctx, tx); err != nil {
		return err
	}
	sel := d.Review.Selection
	raw, fp, err := deleteEncoded(d)
	if err != nil {
		return err
	}
	tag, err := tx.Exec(ctx, "UPDATE creation_workflow_plans SET deletion=$3,deletion_sha256=$4 WHERE workflow_id=$1 AND revision=$2 AND retirement IS NULL", sel.WorkflowID, sel.PlanRevision, raw, fp)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return creationConflict("delete_selection")
	}
	record, settled := deleteRetirementRecord(d)
	if !settled {
		return nil
	}
	raw, fp, err = retirementEncoded(record)
	if err != nil {
		return err
	}
	tag, err = tx.Exec(ctx, "UPDATE creation_workflow_plans SET retirement=$3,retirement_sha256=$4 WHERE workflow_id=$1 AND revision=$2 AND retirement IS NULL", sel.WorkflowID, sel.PlanRevision, raw, fp)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return creationConflict("delete_selection")
	}
	return nil
}

func deleteRetirementRecord(d ConnectionDeleteRecord) (ConnectionRetirementRecord, bool) {
	sel := d.Review.Selection
	findings := []ConnectionRetirementFinding{}
	clean := true
	for i, step := range d.Steps {
		if !deleteSettled(step.State) {
			return ConnectionRetirementRecord{}, false
		}
		t := d.Review.Targets[i]
		f := ConnectionRetirementFinding{OperationID: t.Origin.ID, Node: t.Node, Resource: t.Resource, State: step.State}
		if step.State == deleteAbsent {
			f.RemovalOperationID = step.Evidence
		}
		if step.State == deleteNoEffect {
			f.InspectionOperationID = step.Evidence
		}
		clean = clean && step.State != deletePreserved
		findings = append(findings, f)
	}
	return ConnectionRetirementRecord{Review: ConnectionRetirementReview{Selection: sel, Findings: findings, CleanupVerified: clean, Actor: d.Review.Actor}, Mode: ConnectionRetirementDelete}, true
}

// Only ordinary authenticated Agent polls advance a committed Delete.
// A lost response redelivers the retained Job, not a second mutation.
func (s *Store) admitDeleteForPoll(ctx context.Context, node string, features []string) error {
	authority := s.creationCleanupAuthority.Load()
	if authority == nil || !slices.Contains(features, protocol.ResourceFeatureInstanceLifecycle) {
		return nil
	}
	rows, err := s.db.Query(ctx, `SELECT workflow_id FROM creation_workflow_plans
 WHERE deletion IS NOT NULL AND retirement IS NULL
 AND selection->>'epoch'=$2 AND selection->>'writer_generation'=$3
 AND deletion#>'{review,targets}' @> jsonb_build_array(jsonb_build_object('node',$1::text))
 ORDER BY workflow_id`, node, s.epoch, s.writerGeneration)
	if err != nil {
		return err
	}
	var ids []string
	for rows.Next() {
		var id string
		if err = rows.Scan(&id); err != nil {
			rows.Close()
			return err
		}
		ids = append(ids, id)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	for _, id := range ids {
		if err = s.advanceConnectionDelete(ctx, node, id, features, *authority); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) advanceConnectionDelete(ctx context.Context, node, id string, features []string, authority creationCleanupAuthority) error {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if err = lockCreationWorkflow(ctx, tx, id); err != nil {
		return err
	}
	var active bool
	if err = tx.QueryRow(ctx, `SELECT writer_generation=$1 AND schema_version>=25 FROM controller_identity WHERE singleton FOR SHARE`, s.writerGeneration).Scan(&active); err != nil {
		return err
	}
	if !active {
		return nil
	}
	v, err := s.readCreationPlanFrom(ctx, tx, id)
	if err != nil {
		return err
	}
	if v.History.Deletion == nil || v.History.Retirement != nil || v.Plan.Epoch != s.epoch || v.Plan.WriterGeneration != s.writerGeneration {
		return nil
	}
	d := *v.History.Deletion
	if err = lockDeleteNodes(ctx, tx, v.Plan.Pair); err != nil {
		return err
	}
	if err = s.lockActiveNode(ctx, tx, node); errors.Is(err, ErrDenied) {
		return nil
	} else if err != nil {
		return err
	}
	// Re-read receipts and ownership after the arbitration locks.
	v, err = s.readCreationPlanFrom(ctx, tx, id)
	if err != nil {
		return err
	}
	if v.History.Deletion == nil || v.History.Retirement != nil {
		return nil
	}
	d = *v.History.Deletion
	origin := creationPanelOwnerOrigin
	if _, ok := creationOwnerUID(d.Review.Actor); ok {
		origin = creationLocalOwnerOrigin
	}
	authorize := creationHumanAuthorizer(origin, d.Review.Actor, authority.owner, authority.panelOwner)
	if authorizeCreationStage(ctx, authorize, CreationPlannedStage{ID: "delete"}) != nil {
		return nil
	}
	_, before, _ := deleteEncoded(d)
	for i, t := range d.Review.Targets {
		if t.Node != node || deleteSettled(d.Steps[i].State) {
			continue
		}
		// Reverse dependency stages, not global endpoint serialization. A
		// same-stage peer can proceed even when the other peer is offline.
		laterPending := false
		for k, other := range d.Review.Targets {
			if other.StageRevision > t.StageRevision && !deleteSettled(d.Steps[k].State) {
				laterPending = true
				break
			}
		}
		if laterPending {
			continue
		}
		if d.Steps[i].Removal == nil && deletePreservedDependency(v.History, d, t) {
			d.Steps[i].State, d.Steps[i].Reason = deletePreserved, "shared_or_reused"
			continue
		}
		if err = s.advanceDeleteTarget(ctx, tx, d.Review, t, &d.Steps[i], features, authorize); err != nil {
			return err
		}
	}
	_, after, _ := deleteEncoded(d)
	if before == after {
		return nil
	}
	if err = s.saveConnectionDelete(ctx, tx, d); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// A retained downstream relationship still needs its reviewed underlay,
// even when no successful desired receipt exists for the downstream member.
func deletePreservedDependency(history CreationWorkflowView, d ConnectionDeleteRecord, t ConnectionDeleteTarget) bool {
	for k, other := range d.Review.Targets {
		if other.StageRevision <= t.StageRevision || d.Steps[k].State != deletePreserved {
			continue
		}
		for _, stage := range history.Stages {
			if stage.Record.Revision != other.StageRevision {
				continue
			}
			for _, dep := range stage.Record.Dependencies {
				if dep.Node == t.Node && dep.Resource == t.Resource {
					return true
				}
			}
		}
	}
	return false
}

func readDeleteJob(ctx context.Context, tx pgx.Tx, ref CreationOperationRef, t ConnectionDeleteTarget, epoch, writer, actor, action string) (Job, error) {
	j, err := readJob(ctx, tx, ref.ID)
	if err != nil {
		return j, err
	}
	c := j.Command
	if c.Fingerprint() != ref.Fingerprint || c.ID != ref.ID || c.Node != t.Node || c.Resource.Key() != t.Resource || c.Fence != t.Fence || c.Epoch != epoch || c.WriterGeneration != writer ||
		actor != "" && c.Actor != actor || action != "" && c.Action != action || validatePreparedStageJob(j) != nil {
		return j, creationPlanIntegrity()
	}
	return j, nil
}

func (s *Store) deletePending(ctx context.Context, tx pgx.Tx, t ConnectionDeleteTarget, except string) (bool, error) {
	var pending bool
	err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM jobs WHERE node=$1 AND resource=$2 AND id<>$3 AND command->>'epoch'=$4 AND coalesce(command->>'writer_generation','')=$5 AND state IN ('queued','dispatched','uncertain'))`, t.Node, t.Resource, except, s.epoch, s.writerGeneration).Scan(&pending)
	return pending, err
}

func (s *Store) admitDeleteJob(ctx context.Context, tx pgx.Tx, review ConnectionDeleteReview, t ConnectionDeleteTarget, phase string, c protocol.Command, features []string, authorize CreationStageAuthorizer, ref **CreationOperationRef) (bool, error) {
	if *ref != nil {
		return false, creationPlanIntegrity()
	}
	c.ID = deletionJobID(review, t, phase)
	c.Actor = review.Actor
	c.Version = c.WireVersion()
	if c.Node != t.Node || c.Resource.Key() != t.Resource || c.Fence != t.Fence || c.Epoch != s.epoch || c.WriterGeneration != s.writerGeneration || c.Validate() != nil {
		return false, creationPlanIntegrity()
	}
	if !c.ResourceFeatureSupported(features) {
		return false, nil
	}
	if err := authorizeCreationStage(ctx, authorize, CreationPlannedStage{ID: "delete", Commands: []protocol.Command{c}}); err != nil {
		return false, err
	}
	// A deterministic ID collision without the committed reference is not
	// permission to adopt another independently submitted Job.
	var exists bool
	if err := tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM jobs WHERE id=$1)", c.ID).Scan(&exists); err != nil {
		return false, err
	}
	if exists {
		return false, creationPlanIntegrity()
	}
	raw, err := json.Marshal(c)
	if err != nil {
		return false, err
	}
	if err = s.enqueueCommandTx(ctx, tx, c, raw); err != nil {
		return false, err
	}
	tag, err := tx.Exec(ctx, "UPDATE jobs SET state='dispatched' WHERE id=$1 AND state='queued'", c.ID)
	if err != nil {
		return false, err
	}
	if tag.RowsAffected() != 1 {
		return false, creationPlanIntegrity()
	}
	*ref = &CreationOperationRef{ID: c.ID, Fingerprint: c.Fingerprint()}
	return true, nil
}

func (s *Store) advanceDeleteTarget(ctx context.Context, tx pgx.Tx, review ConnectionDeleteReview, t ConnectionDeleteTarget, step *ConnectionDeleteStep, features []string, authorize CreationStageAuthorizer) error {
	set := func(state, reason, evidence string) { step.State, step.Reason, step.Evidence = state, reason, evidence }
	original, err := readDeleteJob(ctx, tx, t.Origin, t, s.epoch, s.writerGeneration, "", "ensure")
	if errors.Is(err, pgx.ErrNoRows) {
		set(deleteBlocked, "history_missing", "")
		return nil
	}
	if err != nil {
		return err
	}
	c := original.Command
	// A confirmed ordinary removal receipt is evidence even if an
	// independent resource has since been admitted at the same key.
	if step.Removal != nil {
		removed, e := readDeleteJob(ctx, tx, *step.Removal, t, s.epoch, s.writerGeneration, review.Actor, "remove")
		if errors.Is(e, pgx.ErrNoRows) {
			set(deleteBlocked, "history_missing", "")
			return nil
		}
		if e != nil {
			return e
		}
		switch removed.State {
		case "verified":
			if removed.Receipt.Observed != "absent" {
				return creationPlanIntegrity()
			}
			set(deleteAbsent, "", removed.Command.ID)
			return nil
		case "queued", "dispatched":
			set(deleteWaiting, "removal_dispatched", "")
			return nil
		case "uncertain":
			if step.Recovery != nil {
				recovery, e := readDeleteJob(ctx, tx, *step.Recovery, t, s.epoch, s.writerGeneration, review.Actor, "reconcile")
				if errors.Is(e, pgx.ErrNoRows) {
					set(deleteBlocked, "history_missing", "")
					return nil
				}
				if e != nil {
					return e
				}
				if recovery.State == "queued" || recovery.State == "dispatched" {
					set(deleteWaiting, "reconciling_removal", "")
				} else {
					set(deleteBlocked, "removal_unresolved", "")
				}
				return nil
			}
			pending, e := s.deletePending(ctx, tx, t, removed.Command.ID)
			if e != nil {
				return e
			}
			if pending {
				set(deleteWaiting, "other_jobs_pending", "")
				return nil
			}
			if e = deleteAuthorityCurrent(ctx, tx, c); e != nil {
				if errors.Is(e, ErrConflict) {
					set(deleteBlocked, "authority_changed", "")
					return nil
				}
				return e
			}
			cmd := protocol.Command{Node: t.Node, Epoch: s.epoch, WriterGeneration: s.writerGeneration, Fence: t.Fence, Action: "reconcile", Resource: removed.Command.Resource}
			admitted, e := s.admitDeleteJob(ctx, tx, review, t, "recover", cmd, features, authorize, &step.Recovery)
			if e != nil {
				return e
			}
			if admitted {
				set(deleteWaiting, "reconciling_removal", "")
			}
			return nil
		}
		// An operator may separately resolve a rejected removal. Never retry
		// an already attempted mutation under the old inspection.
		f, e := s.retirementFinding(ctx, tx, original)
		if e != nil {
			return e
		}
		if f.State == "verified_absent" {
			set(deleteAbsent, "", f.RemovalOperationID)
		} else {
			set(deleteBlocked, "removal_rejected", "")
		}
		return nil
	}
	f, err := s.retirementFinding(ctx, tx, original)
	if err != nil {
		return err
	}
	if f.State == "verified_absent" {
		set(deleteAbsent, "", f.RemovalOperationID)
		return nil
	}
	if t.Disposition == deleteBlocked {
		set(deleteBlocked, t.Reason, "")
		return nil
	}
	if original.State == "queued" || original.State == "dispatched" {
		set(deleteWaiting, "creation_pending", "")
		return nil
	}
	if err = deleteAuthorityCurrent(ctx, tx, c); err != nil {
		if errors.Is(err, ErrConflict) {
			set(deleteBlocked, "authority_changed", "")
			return nil
		}
		return err
	}
	if original.State == "uncertain" {
		if c.QuickPairing != nil {
			set(deleteBlocked, "pairing_recovery_required", "")
			return nil
		}
		if step.Reconcile != nil {
			recovery, e := readDeleteJob(ctx, tx, *step.Reconcile, t, s.epoch, s.writerGeneration, review.Actor, "reconcile")
			if errors.Is(e, pgx.ErrNoRows) {
				set(deleteBlocked, "history_missing", "")
				return nil
			}
			if e != nil {
				return e
			}
			if recovery.State == "queued" || recovery.State == "dispatched" {
				set(deleteWaiting, "reconciling_creation", "")
			} else {
				set(deleteBlocked, "creation_unresolved", "")
			}
			return nil
		}
		pending, e := s.deletePending(ctx, tx, t, c.ID)
		if e != nil {
			return e
		}
		if pending {
			set(deleteWaiting, "other_jobs_pending", "")
			return nil
		}
		cmd := protocol.Command{Node: t.Node, Epoch: s.epoch, WriterGeneration: s.writerGeneration, Fence: t.Fence, Action: "reconcile", Resource: c.Resource}
		admitted, e := s.admitDeleteJob(ctx, tx, review, t, "reconcile", cmd, features, authorize, &step.Reconcile)
		if e != nil {
			return e
		}
		if admitted {
			set(deleteWaiting, "reconciling_creation", "")
		}
		return nil
	}
	pending, err := s.deletePending(ctx, tx, t, "")
	if err != nil {
		return err
	}
	if pending {
		set(deleteWaiting, "other_jobs_pending", "")
		return nil
	}
	resource, current, native, ok, err := deleteCurrentResource(ctx, tx, original)
	if err != nil {
		return err
	}
	_, spec, err := deleteEncoded(resource)
	if err != nil {
		return err
	}
	// A previously unresolved first creation can settle as the original
	// admitted operation. No later independent effect is selected.
	currentMatch := current == t.CurrentOperation || t.CurrentOperation == "" && current == c.ID
	if !ok || spec != t.Specification || !currentMatch || t.NativeIdentity != "" && native != t.NativeIdentity {
		set(deleteBlocked, "selection_changed", "")
		return nil
	}
	prior, err := deletePriorUse(ctx, tx, review.Selection.WorkflowID, original)
	if err != nil {
		return err
	}
	shared, err := connectionRemovalUsed(ctx, tx, review.Selection.WorkflowID, t.Node, resource, true)
	if err != nil {
		return err
	}
	if prior || shared {
		set(deletePreserved, "shared_or_reused", "")
		return nil
	}
	if step.Inspection == nil {
		cmd := protocol.Command{Node: t.Node, Epoch: s.epoch, WriterGeneration: s.writerGeneration, Fence: t.Fence, Action: "inspect", Resource: resource, InstanceLifecycle: &protocol.InstanceLifecycleSelection{}}
		admitted, e := s.admitDeleteJob(ctx, tx, review, t, "inspect", cmd, features, authorize, &step.Inspection)
		if e != nil {
			return e
		}
		if admitted {
			set(deleteWaiting, "inspecting", "")
		}
		return nil
	}
	observed, err := readDeleteJob(ctx, tx, *step.Inspection, t, s.epoch, s.writerGeneration, review.Actor, "inspect")
	if errors.Is(err, pgx.ErrNoRows) {
		set(deleteBlocked, "history_missing", "")
		return nil
	}
	if err != nil {
		return err
	}
	if observed.State == "queued" || observed.State == "dispatched" {
		set(deleteWaiting, "inspecting", "")
		return nil
	}
	if observed.State != "verified" {
		set(deleteBlocked, "inspection_unresolved", "")
		return nil
	}
	r := observed.Receipt
	if r.DesiredLifecycle == protocol.InstanceAbsent && r.NativeLifecycle == protocol.InstanceAbsent && r.Observed == "absent" {
		if current != "" {
			set(deleteBlocked, "managed_intent_unresolved", "")
			return nil
		}
		set(deleteNoEffect, "", observed.Command.ID)
		return nil
	}
	if r.DesiredLifecycle == protocol.InstanceDetached || r.DesiredLifecycle == protocol.InstanceUnmanaged {
		set(deletePreserved, "not_managed", "")
		return nil
	}
	if r.NativeLifecycle != protocol.InstanceAbsent && (t.NativeIdentity != "" && r.NativeInstanceIdentity != t.NativeIdentity || native != "" && r.NativeInstanceIdentity != native) {
		set(deleteBlocked, "native_identity_changed", "")
		return nil
	}
	remove, err := protocol.InstanceActionFromInspection(observed.Command, *r, deletionJobID(review, t, "remove"), "remove")
	if err != nil {
		set(deleteBlocked, "inspection_not_removable", "")
		return nil
	}
	admitted, err := s.admitDeleteJob(ctx, tx, review, t, "remove", remove, features, authorize, &step.Removal)
	if err != nil {
		return err
	}
	if admitted {
		set(deleteWaiting, "removal_dispatched", "")
	}
	return nil
}

func deleteAuthorityCurrent(ctx context.Context, tx pgx.Tx, c protocol.Command) error {
	r, err := readCurrentResourceRecord(ctx, tx, c.Node, c.Resource.Key(), c.Fence)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && r.localAuthority {
		return creationConflict("delete_authority")
	}
	return err
}

func validateDeleteHistory(history CreationWorkflowView) error {
	d := history.Deletion
	for _, t := range d.Review.Targets {
		found := false
		for _, stage := range history.Stages {
			if stage.Record.Revision != t.StageRevision {
				continue
			}
			for _, ch := range stage.Children {
				if ch.Reference != t.Origin {
					continue
				}
				if ch.Job != nil && (ch.Job.Command.Node != t.Node || ch.Job.Command.Resource.Key() != t.Resource || ch.Job.Command.Fence != t.Fence) {
					return creationPlanIntegrity()
				}
				found = true
			}
		}
		if !found {
			return creationPlanIntegrity()
		}
	}
	record, settled := deleteRetirementRecord(*d)
	if history.Retirement == nil {
		if settled {
			return creationPlanIntegrity()
		}
		return nil
	}
	if history.Retirement.Mode == ConnectionRetirementDelete {
		if !settled {
			return creationPlanIntegrity()
		}
		_, fp, _ := retirementEncoded(record)
		_, actual, _ := retirementEncoded(*history.Retirement)
		if fp != actual {
			return creationPlanIntegrity()
		}
	}
	return nil
}
