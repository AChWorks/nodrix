package controller

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

// Internal application contract. Each ordered stage is an exact reviewed
// ordinary command selection. The application chooses the topology and any
// dependencies; the Store neither generates native configuration nor infers
// a managed link from external connectivity.
type CreationPlannedStage struct {
	ID           string             `json:"id"`
	Commands     []protocol.Command `json:"commands"`
	Dependencies []InspectSelection `json:"dependencies"`
}

type CreationPlanSubmission struct {
	WorkflowID            string                 `json:"workflow_id"`
	Name                  string                 `json:"name,omitempty"`
	ExpectedPlanRevision  int64                  `json:"expected_plan_revision"`
	ExpectedStageRevision int64                  `json:"expected_stage_revision"`
	Pair                  *CreationPair          `json:"pair,omitempty"`
	Stages                []CreationPlannedStage `json:"stages"`
}

// The reviewed intent is retained in the same private Controller database
// as ordinary commands (including ordinary engine configuration). This is
// not a public read model, credential-transfer contract, or effect queue.
type CreationPlanRecord struct {
	WorkflowID          string                 `json:"workflow_id"`
	Name                string                 `json:"name,omitempty"`
	Revision            int64                  `json:"revision"`
	BaseStageRevision   int64                  `json:"base_stage_revision"`
	Epoch               string                 `json:"epoch"`
	WriterGeneration    string                 `json:"writer_generation"`
	Actor               string                 `json:"actor"`
	Origin              string                 `json:"origin,omitempty"`
	AuthorityGeneration int64                  `json:"authority_generation,omitempty"`
	HumanAuthority      *HumanAuthorityBinding `json:"human_authority,omitempty"`
	Pair                *CreationPair          `json:"pair,omitempty"`
	Stages              []CreationPlannedStage `json:"stages"`
}

// Supply the application's existing authenticated authority checks. The
// callback is a pure scope decision for the exact stage, not a second
// confirmation, persisted grant, or database operation. The application
// resolves current authority before invoking the consumer (also after
// restart); actor text or retained plan alone is not authorization.
type CreationStageAuthorizer func(context.Context, CreationPlannedStage) error

type CreationPlanProgress struct {
	WorkflowID    string
	PlanRevision  int64
	StageRevision int64
	State         string
	NextStageID   string
	Failure       *CreationFailureFinding `json:",omitempty"`
}

type CreationPlanView struct {
	Plan     CreationPlanRecord
	History  CreationWorkflowView
	Progress CreationPlanProgress
}

func (s *Store) prepareCreationPlan(p CreationPlanSubmission, actor string) (CreationPlanRecord, error) {
	return s.prepareCreationPlanOrigin(p, actor, "")
}

func (s *Store) prepareCreationPlanOrigin(p CreationPlanSubmission, actor, origin string) (CreationPlanRecord, error) {
	return s.prepareCreationPlanBound(p, actor, origin, 0, nil)
}
func (s *Store) prepareCreationPlanBound(p CreationPlanSubmission, actor, origin string, authorityGeneration int64, binding *HumanAuthorityBinding) (CreationPlanRecord, error) {
	var r CreationPlanRecord
	if !protocol.ValidID(p.WorkflowID) || p.ExpectedPlanRevision < 0 || p.ExpectedStageRevision < 0 || len(p.Stages) == 0 || actor == "" {
		return r, diagnostic.Known("creation.plan.selection", "validation", errors.New("select exact workflow revision and reviewed stages"))
	}
	if p.Name != "" && (p.Pair == nil || !validConnectionName(p.Name)) {
		return r, catalogInvalid("connection")
	}
	switch origin {
	case creationDelegatedOrigin:
		if binding != nil || !validDelegatedCreationIdentity(actor, authorityGeneration) {
			return r, accessDenied()
		}
	case creationHumanAccountOrigin:
		if binding == nil || !binding.valid() || actor != "human:"+binding.Account || authorityGeneration != binding.AccountGeneration {
			return r, accessDenied()
		}
	default:
		if binding != nil || authorityGeneration != 0 {
			return r, creationPlanIntegrity()
		}
	}
	r = CreationPlanRecord{WorkflowID: p.WorkflowID, Name: p.Name, Revision: p.ExpectedPlanRevision + 1, BaseStageRevision: p.ExpectedStageRevision,
		Epoch: s.epoch, WriterGeneration: s.writerGeneration, Actor: actor, Origin: origin, AuthorityGeneration: authorityGeneration, HumanAuthority: binding, Pair: p.Pair, Stages: []CreationPlannedStage{}}
	if r.Revision <= 0 {
		return r, creationConflict("plan_revision")
	}
	stages, operations := map[string]bool{}, map[string]string{}
	for i, stage := range p.Stages {
		_, commands, err := s.prepareCreationStageMode(CreationStageSubmission{WorkflowID: p.WorkflowID,
			ExpectedRevision: p.ExpectedStageRevision + int64(i), StageID: stage.ID, Commands: stage.Commands, Dependencies: stage.Dependencies}, actor, true)
		if err != nil {
			return r, err
		}
		if stages[stage.ID] {
			return r, creationConflict("plan_stage_identity")
		}
		stages[stage.ID] = true
		for _, c := range commands {
			fp := c.Fingerprint()
			if prior, ok := operations[c.ID]; ok && prior != fp {
				return r, creationConflict("plan_operation_identity")
			}
			operations[c.ID] = fp
		}
		r.Stages = append(r.Stages, CreationPlannedStage{ID: stage.ID, Commands: commands, Dependencies: append([]InspectSelection{}, stage.Dependencies...)})
	}
	if err := validateCreationPair(r.Pair, r.Stages); err != nil {
		return CreationPlanRecord{}, err
	}
	// Detach the reviewed value from caller-owned pointers and slices.
	raw, _, err := r.encoded()
	if err != nil {
		return r, err
	}
	var copy CreationPlanRecord
	err = json.Unmarshal(raw, &copy)
	return copy, err
}

func (r CreationPlanRecord) encoded() ([]byte, string, error) {
	raw, err := json.Marshal(r)
	return raw, protocol.Digest(raw), err
}

func decodeCreationPlan(raw []byte, fp, id string, revision int64) (CreationPlanRecord, error) {
	var r CreationPlanRecord
	if err := json.Unmarshal(raw, &r); err != nil {
		return r, diagnostic.Wrap("creation.plan.decode", err)
	}
	_, actual, err := r.encoded()
	if err != nil || actual != fp || r.WorkflowID != id || r.Revision != revision || revision <= 0 ||
		!protocol.ValidID(r.Epoch) || !protocol.ValidWriterGeneration(r.WriterGeneration) ||
		r.Origin != "" && r.Origin != creationLocalOwnerOrigin && r.Origin != creationPanelOwnerOrigin && r.Origin != creationDelegatedOrigin && r.Origin != creationHumanAccountOrigin {
		return r, creationPlanIntegrity()
	}
	// Validate against the recorded writer, not the current writer. Old
	// reviews remain readable and must never be silently rebound.
	historical := Store{epoch: r.Epoch, writerGeneration: r.WriterGeneration}
	canonical, err := historical.prepareCreationPlanBound(CreationPlanSubmission{WorkflowID: id, Name: r.Name, ExpectedPlanRevision: revision - 1,
		ExpectedStageRevision: r.BaseStageRevision, Pair: r.Pair, Stages: r.Stages}, r.Actor, r.Origin, r.AuthorityGeneration, r.HumanAuthority)
	if err != nil {
		return r, creationPlanIntegrity()
	}
	_, normalized, err := canonical.encoded()
	if err != nil || normalized != fp {
		return r, creationPlanIntegrity()
	}
	return r, nil
}

func creationPlanIntegrity() error {
	return diagnostic.Known("creation.plan.history", "integrity", errors.New("retained reviewed plan and admitted stage history differ"))
}

func (r CreationPlanRecord) stageRecord(i int, selected []protocol.Command) (CreationStageRecord, []protocol.Command, error) {
	stage := r.Stages[i]
	historical := Store{epoch: r.Epoch, writerGeneration: r.WriterGeneration}
	record, commands, err := historical.prepareCreationStage(CreationStageSubmission{WorkflowID: r.WorkflowID,
		ExpectedRevision: r.BaseStageRevision + int64(i), StageID: stage.ID, Commands: selected, Dependencies: stage.Dependencies}, r.Actor)
	record.PlanRevision = r.Revision
	return record, commands, err
}

// Validate both revision histories. A confirmed recovery review may
// await its first stage's exact original delivery without admitting
// any Jobs. All other plans commit with their first stage. A missing
// plan, stage, wrong plan
// revision or changed membership is not permission to re-create effects.
type retainedCreationPlan struct {
	CreationPlanRecord
	AdmittedThrough int64
}

func validateCreationPlanHistory(plans []retainedCreationPlan, history CreationWorkflowView) error {
	base := history.Revision
	if len(plans) > 0 {
		base = plans[0].BaseStageRevision
	}
	if base < 0 || base > history.Revision || int64(len(history.Stages)) != history.Revision {
		return creationPlanIntegrity()
	}
	for i := int64(0); i < base; i++ {
		if history.Stages[i].Record.PlanRevision != 0 {
			return creationPlanIntegrity()
		}
	}
	for i, plan := range plans {
		if (plan.Pair != nil && i == 0 && base != 0) ||
			(i > 0 && (!equalCreationPair(plan.Pair, plans[i-1].Pair) || plan.Name != "")) {
			return creationPlanIntegrity()
		}
		end := plan.AdmittedThrough
		if i+1 < len(plans) && end != plans[i+1].BaseStageRevision || i+1 == len(plans) && end != history.Revision {
			return creationPlanIntegrity()
		}
		if plan.Revision != int64(i)+1 || plan.BaseStageRevision != base || end < base || end > history.Revision || end-base > int64(len(plan.Stages)) ||
			end == base && (base == 0 || !plan.Stages[0].hasRecoveryDelivery()) {
			return creationPlanIntegrity()
		}
		if end == base {
			prior := CreationWorkflowView{ID: history.ID, Revision: base, Stages: history.Stages[:base]}
			if err := validateQuickPairingReferences(plan.CreationPlanRecord, prior); err != nil {
				return creationPlanIntegrity()
			}
			if err := validateCreationCorrection(plan.CreationPlanRecord, prior); err != nil {
				return creationPlanIntegrity()
			}
		}
		for j := base; j < end; j++ {
			prior := CreationWorkflowView{ID: history.ID, Revision: j, Stages: history.Stages[:j]}
			expected, err := plan.expectedCreationStage(int(j-base), prior, history.Stages[j])
			if err != nil {
				return creationPlanIntegrity()
			}
			_, fp, err := expected.encoded()
			if err != nil {
				return err
			}
			_, actual, err := history.Stages[j].Record.encoded()
			if err != nil || fp != actual {
				return creationPlanIntegrity()
			}
			// Every admitted stage except the final one of this plan
			// must have settled verified before it could advance.
			if j+1 < end && history.Stages[j].EffectState != "verified" && history.Stages[j].EffectState != "history_missing" {
				return creationPlanIntegrity()
			}
		}
		base = end
	}
	return nil
}

func (s *Store) readCreationPlansFrom(ctx context.Context, tx pgx.Tx, id string) ([]retainedCreationPlan, CreationWorkflowView, error) {
	history, err := s.readCreationWorkflowFrom(ctx, tx, id)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return nil, history, err
	}
	rows, err := tx.Query(ctx, "SELECT revision,admitted_through,selection,selection_sha256,retirement,retirement_sha256,deletion,deletion_sha256 FROM creation_workflow_plans WHERE workflow_id=$1 ORDER BY revision", id)
	if err != nil {
		return nil, history, err
	}
	defer rows.Close()
	var plans []retainedCreationPlan
	for rows.Next() {
		var revision, through int64
		var raw []byte
		var fp string
		var retirement []byte
		var retirementFP *string
		var deletion []byte
		var deletionFP *string
		if err = rows.Scan(&revision, &through, &raw, &fp, &retirement, &retirementFP, &deletion, &deletionFP); err != nil {
			return nil, history, err
		}
		r, err := decodeCreationPlan(raw, fp, id, revision)
		if err != nil {
			return nil, history, err
		}
		if history.Retirement != nil || history.Deletion != nil {
			return nil, history, creationPlanIntegrity()
		}
		history.Retirement, err = decodeConnectionRetirement(retirement, retirementFP, id, revision, through)
		if err != nil {
			return nil, history, err
		}
		history.Deletion, err = decodeConnectionDelete(deletion, deletionFP, id, revision, through)
		if err != nil {
			return nil, history, err
		}
		if history.Deletion == nil && history.Retirement != nil && history.Retirement.Mode == ConnectionRetirementDelete {
			return nil, history, creationPlanIntegrity()
		}
		plans = append(plans, retainedCreationPlan{r, through})
	}
	if err = rows.Err(); err != nil {
		return nil, history, err
	}
	if err = validateCreationPlanHistory(plans, history); err != nil {
		return nil, history, err
	}
	if history.Deletion != nil {
		if err = validateDeleteHistory(history); err != nil {
			return nil, history, err
		}
	}
	rows.Close()
	if err = s.observeCreationFailure(ctx, tx, plans, &history); err != nil {
		return nil, history, err
	}
	return plans, history, nil
}

func creationHistoryMissing(history CreationWorkflowView) bool {
	for _, v := range history.Stages {
		if v.EffectState == "history_missing" {
			return true
		}
	}
	return false
}

// A corrected attempt retains the exact verified sibling, never replaces
// that Job with a new identity or retries a terminal rejected Job. This
// applies to correction of a partially applied logical stage, not to
// ordinary explicitly chosen new stages or independent workflows.
func validateCreationCorrection(plan CreationPlanRecord, history CreationWorkflowView) error {
	if history.Retirement != nil || history.Deletion != nil {
		return creationConflict("retired")
	}
	if history.terminalFailure != nil {
		return diagnostic.Known("creation.correction.terminal_failure", "conflict", ErrConflict)
	}
	if creationHistoryMissing(history) {
		return creationConflict("missing_history")
	}
	if history.Revision == 0 {
		return nil
	}
	last := history.Stages[len(history.Stages)-1]
	switch last.EffectState {
	case "verified":
		return nil
	case "pending", "uncertain":
		return creationConflict("reconcile_before_correction")
	case "partial", "rejected":
		stage := plan.Stages[0]
		if stage.ID != last.Record.StageID {
			return creationConflict("correction_stage")
		}
		historical := last.Record.Epoch != plan.Epoch || last.Record.WriterGeneration != plan.WriterGeneration
		selected := map[string]string{}
		for _, c := range stage.Commands {
			selected[c.ID] = c.Fingerprint()
		}
		for _, child := range last.Children {
			j := child.Job
			if j == nil {
				return creationConflict("missing_history")
			}
			if j.State == "verified" {
				if historical {
					// Historical successful Jobs remain in their original stage.
					// They cannot belong to a newly admitted writer's stage.
					if _, ok := selected[j.Command.ID]; ok {
						return creationConflict("correction_preserve_verified")
					}
				} else if selected[j.Command.ID] != j.Command.Fingerprint() {
					return creationConflict("correction_preserve_verified")
				}
				for _, c := range stage.Commands {
					if c.ID != j.Command.ID {
						// Exact same effect envelope with a different ID
						// is not a correction to the rejected sibling.
						c.ID = j.Command.ID
						if historical {
							c.Epoch, c.WriterGeneration, c.Actor = j.Command.Epoch, j.Command.WriterGeneration, j.Command.Actor
						}
						if c.Fingerprint() == j.Command.Fingerprint() {
							return creationConflict("correction_duplicate_effect")
						}
					}
				}
			} else if _, ok := selected[j.Command.ID]; ok {
				return creationConflict("correction_rejected_identity")
			}
		}
		return nil
	default:
		return creationPlanIntegrity()
	}
}

func authorizeCreationStage(ctx context.Context, authorize CreationStageAuthorizer, stage CreationPlannedStage) error {
	if authorize == nil {
		return accessDenied()
	}
	// Authorizer receives detached data, not mutable retained intent.
	raw, err := json.Marshal(stage)
	if err != nil {
		return err
	}
	var copy CreationPlannedStage
	if err = json.Unmarshal(raw, &copy); err != nil {
		return err
	}
	return authorize(ctx, copy)
}

// ConfirmCreationPlan records one authorized exact review and atomically
// admits its first stage, or prepares its selected successor delivery.
// Subsequent stages are not Jobs until the
// consumer observes the selected predecessors settled and authorizes the
// next admission. Replaying a confirmation never queues a second effect.
func (s *Store) ConfirmCreationPlan(ctx context.Context, p CreationPlanSubmission, actor string, authorize CreationStageAuthorizer) (CreationPlanRecord, error) {
	plan, err := s.prepareCreationPlan(p, actor)
	if err != nil {
		return CreationPlanRecord{}, err
	}
	return s.confirmCreationPlan(ctx, plan, authorize)
}

func (s *Store) confirmCreationPlan(ctx context.Context, plan CreationPlanRecord, authorize CreationStageAuthorizer) (CreationPlanRecord, error) {
	return s.confirmCreationPlanWithAccess(ctx, plan, authorize, nil)
}

func (s *Store) confirmCreationPlanWithAccess(ctx context.Context, plan CreationPlanRecord, authorize CreationStageAuthorizer, principal *accessPrincipal) (CreationPlanRecord, error) {
	if scopedCreationOrigin(plan.Origin) && principal == nil {
		return CreationPlanRecord{}, accessDenied()
	}
	var empty CreationPlanRecord
	var err error
	for _, stage := range plan.Stages {
		if err = authorizeCreationStage(ctx, authorize, stage); err != nil {
			return empty, err
		}
	}
	raw, fp, err := plan.encoded()
	if err != nil {
		return empty, err
	}
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return empty, err
	}
	defer tx.Rollback(ctx)
	if err = lockCreationWorkflow(ctx, tx, plan.WorkflowID); err != nil {
		return empty, err
	}
	plans, history, err := s.readCreationPlansFrom(ctx, tx, plan.WorkflowID)
	if err != nil {
		return empty, err
	}
	if scopedCreationOrigin(plan.Origin) {
		if !ownsScopedCreation(plans, history, plan.Actor, plan.Origin) {
			return empty, accessDenied()
		}
	}
	if creationHistoryMissing(history) {
		return empty, creationConflict("missing_history")
	}
	if plan.Revision <= int64(len(plans)) {
		if scopedCreationOrigin(plan.Origin) {
			if err = s.checkDelegatedCreationAdmission(ctx, tx, plan, plan.Stages, nil, principal); err != nil {
				return empty, err
			}
		}
		old := plans[plan.Revision-1].CreationPlanRecord
		_, oldFP, err := old.encoded()
		if err != nil || fp != oldFP {
			return empty, creationConflict("plan_replay")
		}
		return old, nil
	}
	if plan.Revision != int64(len(plans))+1 || plan.BaseStageRevision != history.Revision {
		return empty, creationConflict("plan_revision")
	}
	if err = validateCreationPairContinuation(plan, plans, history); err != nil {
		return empty, err
	}
	if err = checkCreationPairNodes(ctx, tx, plan.Pair); err != nil {
		return empty, err
	}
	if err = validateCreationCorrection(plan, history); err != nil {
		return empty, err
	}
	if err = validateQuickPairingReferences(plan, history); err != nil {
		return empty, err
	}
	if err = validateCreationBindSelections(plan); err != nil {
		return empty, err
	}
	if plan.Name != "" {
		if err = s.requireConnectionNameSchema(ctx, tx); err != nil {
			return empty, err
		}
	}
	if plan.hasCreationMaterial() {
		if err = s.requireCreationMaterialSchema(ctx, tx); err != nil {
			return empty, err
		}
	}
	if plan.hasQuickPairing() {
		if err = s.requireSTLQuickPairingSchema(ctx, tx); err != nil {
			return empty, err
		}
	}
	record, commands, waiting, err := s.resolveCreationStage(ctx, tx, plan, 0, history)
	if err != nil {
		return empty, err
	}
	if waiting && !plan.Stages[0].hasRecoveryDelivery() {
		return empty, errPairingWaiting
	}
	if scopedCreationOrigin(plan.Origin) {
		if err = s.checkDelegatedCreationAdmission(ctx, tx, plan, plan.Stages, commands, principal); err != nil {
			return empty, err
		}
	}
	for _, c := range commands {
		if err = s.requireCommandSchema(ctx, tx, c); err != nil {
			return empty, err
		}
	}
	if plan.hasQuickPairing() {
		if err = s.lockHandoffWriter(ctx, tx); err != nil {
			return empty, err
		}
	}
	var selectedUses []accessPair
	for _, stage := range plan.Stages {
		for _, c := range stage.Commands {
			selectedUses = append(selectedUses, commandCleanupUses(c)...)
			if c.QuickPairing != nil {
				selectedUses = append(selectedUses, accessPair{c.QuickPairing.Selection.Handoff.Sender, ""}, accessPair{c.QuickPairing.Selection.Handoff.Recipient, ""})
			}
		}
		for _, dep := range stage.Dependencies {
			selectedUses = append(selectedUses, accessPair{dep.Node, dep.Resource})
		}
	}
	// Include every actual stage node in the sorted lock order, even if
	// its resource is not an engine instance. Do not invert enqueue's
	// node lock order or impose an extra enrollment prerequisite.
	for _, stage := range plan.Stages {
		for _, c := range stage.Commands {
			selectedUses = append(selectedUses, accessPair{c.Node, ""})
		}
		for _, dep := range stage.Dependencies {
			selectedUses = append(selectedUses, accessPair{dep.Node, ""})
		}
	}
	for _, j := range correctionRetainedJobs(plan.Pair, plan.Epoch, plan.WriterGeneration, history) {
		selectedUses = append(selectedUses, accessPair{j.Command.Node, j.Command.Resource.Key()})
	}
	if err = lockCleanupReferenceNodes(ctx, tx, selectedUses); err != nil {
		return empty, err
	}
	retained, err := confirmCorrectionMembers(ctx, tx, plan, history)
	if err != nil {
		return empty, err
	}
	admittedThrough := history.Revision
	if waiting {
		if err = s.preparePairingRecoveryTransfers(ctx, tx, plan.Stages[0], history); err != nil {
			return empty, err
		}
	} else {
		if err = s.admitCreationStageTx(ctx, tx, record, commands, retained...); err != nil {
			return empty, err
		}
		admittedThrough = record.Revision
	}
	if _, err = tx.Exec(ctx, "INSERT INTO creation_workflow_plans(workflow_id,revision,admitted_through,selection,selection_sha256) VALUES($1,$2,$3,$4,$5)", plan.WorkflowID, plan.Revision, admittedThrough, raw, fp); err != nil {
		return empty, err
	}
	if scopedCreationOrigin(plan.Origin) {
		if _, err = s.delegatedCreationPrincipal(ctx, tx, plan, false, principal); err != nil {
			return empty, err
		}
	}
	if err = tx.Commit(ctx); err != nil {
		return empty, diagnostic.Wrap("creation.plan.commit", err)
	}
	s.recordEnqueuedSchemas(commands)
	if plan.Name != "" {
		s.connectionNameSchema.Store(true)
	}
	if plan.hasCreationMaterial() {
		s.recordCommandSchema(protocol.Command{Version: protocol.CommandCreationMaterialVersion})
	}
	if plan.hasQuickPairing() {
		s.recordCommandSchema(protocol.Command{Version: protocol.CommandSTLQuickPairingVersion})
	}
	return plan, nil
}

func (s *Store) creationPlanProgress(plan CreationPlanRecord, history CreationWorkflowView) CreationPlanProgress {
	out := CreationPlanProgress{WorkflowID: plan.WorkflowID, PlanRevision: plan.Revision, StageRevision: history.Revision}
	switch {
	case history.Retirement != nil:
		out.State, out.Failure = "retired", history.terminalFailure
	case history.Deletion != nil:
		out.State = "deleting"
		for _, step := range history.Deletion.Steps {
			if step.State == deleteBlocked {
				out.State = "delete_blocked"
				break
			}
		}
	case creationHistoryMissing(history):
		out.State = "history_missing"
	case history.terminalFailure != nil:
		out.State, out.Failure = "failed", history.terminalFailure
	case plan.Epoch != s.epoch || plan.WriterGeneration != s.writerGeneration:
		out.State = "historical"
	case history.Revision == plan.BaseStageRevision && plan.Stages[0].hasRecoveryDelivery():
		out.State, out.NextStageID = "ready", plan.Stages[0].ID
	default:
		last := history.Stages[len(history.Stages)-1]
		if last.EffectState != "verified" {
			out.State = last.EffectState
		} else if done := history.Revision - plan.BaseStageRevision; done == int64(len(plan.Stages)) {
			out.State = "complete"
		} else {
			out.State, out.NextStageID = "ready", plan.Stages[done].ID
		}
	}
	return out
}

// Internal retained intent readback. Exposing an external projection and
// its scope checks is a separate application/interface responsibility.
func (s *Store) ReadCreationPlan(ctx context.Context, id string) (CreationPlanView, error) {
	var out CreationPlanView
	if !protocol.ValidID(id) {
		return out, creationConflict("plan_selection")
	}
	tx, _, err := beginBrowse(ctx, s)
	if err != nil {
		return out, err
	}
	defer tx.Rollback(ctx)
	return s.readCreationPlanFrom(ctx, tx, id)
}

func (s *Store) readCreationPlanFrom(ctx context.Context, tx pgx.Tx, id string) (CreationPlanView, error) {
	plans, history, err := s.readCreationPlansFrom(ctx, tx, id)
	if err != nil {
		return CreationPlanView{}, err
	}
	return s.creationPlanView(plans, history)
}

func (s *Store) creationPlanView(plans []retainedCreationPlan, history CreationWorkflowView) (CreationPlanView, error) {
	var out CreationPlanView
	if len(plans) == 0 {
		return out, pgx.ErrNoRows
	}
	plan := plans[len(plans)-1].CreationPlanRecord
	return CreationPlanView{Plan: plan, History: history, Progress: s.creationPlanProgress(plan, history)}, nil
}

// AdvanceCreationPlan is the engine-neutral, resumable orchestration
// consumer. Each invocation admits at most the next reviewed stage. It
// needs no original caller commands or new confirmation; current scope
// authorization is required. A concurrent consumer, lost ACK, process
// restart or repeated receipt observation cannot advance twice. Waiting,
// partial, uncertain and historical states produce no native effects.
func (s *Store) AdvanceCreationPlan(ctx context.Context, id, actor string, authorize CreationStageAuthorizer) (CreationPlanProgress, error) {
	return s.advanceCreationPlan(ctx, id, actor, 0, "", authorize)
}

func (s *Store) advanceCreationPlan(ctx context.Context, id, actor string, revision int64, origin string, authorize CreationStageAuthorizer) (CreationPlanProgress, error) {
	var out CreationPlanProgress
	if !protocol.ValidID(id) {
		return out, creationConflict("plan_selection")
	}
	if authorize == nil && !scopedCreationOrigin(origin) {
		return out, accessDenied()
	}
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return out, err
	}
	defer tx.Rollback(ctx)
	if revision == 0 {
		if err = lockCreationWorkflow(ctx, tx, id); err != nil {
			return out, err
		}
	} else {
		// Background discovery must not wait behind a concurrent review
		// or another driver. The next scan re-observes the exact plan.
		var locked bool
		if err = tx.QueryRow(ctx, "SELECT pg_try_advisory_xact_lock(hashtextextended($1,0))", "nodrix:creation-workflow:"+id).Scan(&locked); err != nil {
			return out, err
		}
		if !locked {
			out.WorkflowID, out.State = id, "busy"
			return out, nil
		}
	}
	plans, history, err := s.readCreationPlansFrom(ctx, tx, id)
	if err != nil {
		return out, err
	}
	if len(plans) == 0 {
		return out, pgx.ErrNoRows
	}
	plan := plans[len(plans)-1].CreationPlanRecord
	if revision != 0 && (plan.Revision != revision || plan.Origin != origin) {
		// The candidate was superseded during discovery. Never advance a
		// replacement review using the previous selection.
		out.WorkflowID, out.State = id, "superseded"
		return out, nil
	}
	if plan.Actor != actor {
		return out, accessDenied()
	}
	out = s.creationPlanProgress(plan, history)
	if out.State != "ready" {
		return out, nil
	}
	i := int(history.Revision - plan.BaseStageRevision)
	record, commands, waiting, err := s.resolveCreationStage(ctx, tx, plan, i, history)
	if err != nil {
		return out, err
	}
	if waiting && !plan.Stages[i].hasRecoveryDelivery() {
		out.State = "waiting_handoff"
		return out, nil
	}
	if scopedCreationOrigin(plan.Origin) {
		if err = s.checkDelegatedCreationAdmission(ctx, tx, plan, plan.Stages[i:i+1], commands, nil); err != nil {
			return out, err
		}
	} else if err = authorizeCreationStage(ctx, authorize, plan.Stages[i]); err != nil {
		return out, err
	}
	if waiting {
		if err = s.preparePairingRecoveryTransfers(ctx, tx, plan.Stages[i], history); err != nil {
			return out, err
		}
		if scopedCreationOrigin(plan.Origin) {
			if _, err = s.delegatedCreationPrincipal(ctx, tx, plan, false, nil); err != nil {
				return out, err
			}
		}
		out.State = "waiting_handoff"
		return out, tx.Commit(ctx)
	}
	if err = s.admitCreationStageTx(ctx, tx, record, commands); err != nil {
		return out, err
	}
	tag, err := tx.Exec(ctx, "UPDATE creation_workflow_plans SET admitted_through=$3 WHERE workflow_id=$1 AND revision=$2 AND admitted_through=$4", id, plan.Revision, record.Revision, history.Revision)
	if err != nil {
		return out, err
	}
	if tag.RowsAffected() != 1 {
		return out, creationPlanIntegrity()
	}
	if scopedCreationOrigin(plan.Origin) {
		if _, err = s.delegatedCreationPrincipal(ctx, tx, plan, false, nil); err != nil {
			return out, err
		}
	}
	if err = tx.Commit(ctx); err != nil {
		return out, diagnostic.Wrap("creation.plan.advance_commit", err)
	}
	s.recordEnqueuedSchemas(commands)
	out.State, out.StageRevision, out.NextStageID = "admitted", record.Revision, ""
	return out, nil
}
