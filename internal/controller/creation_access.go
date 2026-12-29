package controller

import (
	"context"
	"errors"
	"strings"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

func validDelegatedCreationIdentity(actor string, generation int64) bool {
	id, ok := strings.CutPrefix(actor, "api-client:")
	return ok && protocol.ValidID(id) && generation > 0
}

// An independent delegated principal can revise only its own reviewed
// workflow, not adopt a local, human or another client's prior effects.
func scopedCreationOrigin(origin string) bool {
	return origin == creationDelegatedOrigin || origin == creationHumanAccountOrigin
}
func (p accessPrincipal) creationOrigin() string {
	if p.human != nil {
		return creationHumanAccountOrigin
	}
	return creationDelegatedOrigin
}
func ownsScopedCreation(plans []retainedCreationPlan, history CreationWorkflowView, actor, origin string) bool {
	if len(plans) == 0 {
		return history.Revision == 0
	}
	p := plans[len(plans)-1]
	return p.Origin == origin && p.Actor == actor
}

// A reviewed plan retains the principal's authority lifetime, not the
// bearer, grant snapshot or credential revision. Read the one existing
// client record; current grants govern each not-yet-admitted stage.
func (s *Store) delegatedCreationPrincipal(ctx context.Context, q rowReader, plan CreationPlanRecord, lock bool, caller *accessPrincipal) (accessPrincipal, error) {
	if plan.Origin == creationHumanAccountOrigin {
		if plan.HumanAuthority == nil || plan.Actor != "human:"+plan.HumanAuthority.Account || plan.AuthorityGeneration != plan.HumanAuthority.AccountGeneration {
			return accessPrincipal{}, accessDenied()
		}
		p, e := s.humanBoundPrincipal(ctx, q, *plan.HumanAuthority, lock)
		if e != nil {
			return accessPrincipal{}, e
		}
		if caller != nil && (caller.human == nil || *caller.human != *p.human || caller.credentialDigest != p.credentialDigest || caller.passwordGeneration != p.passwordGeneration) {
			return accessPrincipal{}, accessDenied()
		}
		return p, nil
	}

	if !validDelegatedCreationIdentity(plan.Actor, plan.AuthorityGeneration) || plan.Origin != creationDelegatedOrigin {
		return accessPrincipal{}, accessDenied()
	}
	id, _ := strings.CutPrefix(plan.Actor, "api-client:")
	// Serialize the admission with grant edits/revocation/rotation, using
	// the same lock ordering as accessTransaction (writer then client).
	// No outside IO or bearer token is involved in worker admission.
	query := "SELECT " + accessColumns + " FROM api_clients WHERE id=$2 AND human_account_id IS NULL"
	if lock {
		var active bool
		if err := q.QueryRow(ctx, "SELECT writer_generation=$1 FROM controller_identity WHERE singleton FOR SHARE", s.writerGeneration).Scan(&active); err != nil {
			return accessPrincipal{}, diagnostic.Wrap("creation.access.writer", err)
		}
		if !active {
			return accessPrincipal{}, accessDenied()
		}
		query += " FOR SHARE"
	}
	r, err := scanAccess(q.QueryRow(ctx, query, s.writerGeneration, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return accessPrincipal{}, accessDenied()
	}
	if err != nil {
		return accessPrincipal{}, diagnostic.Wrap("creation.access.read", err)
	}
	if r.State != "active" || r.authorityGeneration != plan.AuthorityGeneration {
		return accessPrincipal{}, diagnostic.Known("creation.access.renew_review", "denied", ErrDenied)
	}
	// The authenticating credential is checked again only for a live
	// confirmation request. Rotation invalidates the old bearer, not a
	// review in the same authority lifetime. The worker has no bearer.
	if caller != nil && (caller.ID != id || caller.credentialDigest != r.digest || caller.AuthorityGeneration != r.authorityGeneration) {
		return accessPrincipal{}, accessDenied()
	}
	return r.principal(), nil
}

// The same operation grant covers each command and its native dependencies.
// An explicit retained dependency is a read selection: the matching grant
// may authorize the stage action or actionless evidence. No separate
// mandatory permission set is introduced for the orchestration worker.
func (p accessPrincipal) creationStage(op string, stage CreationPlannedStage, byAction bool) error {
	for _, c := range stage.Commands {
		if err := p.command(op, c, byAction); err != nil {
			return err
		}
	}
	for _, dep := range stage.Dependencies {
		if p.allows(op, dep.Node, dep.Resource, "") {
			continue
		}
		allowed := false
		if byAction {
			for _, c := range stage.Commands {
				if p.allows(op, dep.Node, dep.Resource, c.Action) {
					allowed = true
					break
				}
			}
		}
		if !allowed {
			return accessDenied()
		}
	}
	return nil
}

func (p accessPrincipal) creationStages(op string, stages []CreationPlannedStage, byAction bool) error {
	for _, stage := range stages {
		if err := p.creationStage(op, stage, byAction); err != nil {
			return err
		}
	}
	return nil
}

// Revalidate delegated authority in the admission transaction.
func (s *Store) checkDelegatedCreationAdmission(ctx context.Context, tx pgx.Tx, plan CreationPlanRecord, stages []CreationPlannedStage, caller *accessPrincipal) error {
	p, err := s.delegatedCreationPrincipal(ctx, tx, plan, true, caller)
	if err != nil {
		return err
	}
	if caller != nil && plan.Revision == 1 {
		if err = p.creationPairScope("creation_confirm", plan.Pair); err != nil {
			return err
		}
	}
	return p.creationStages("creation_confirm", stages, true)
}

// Confirmation and preview share the normal exact prepared command and
// workflow codec. The delegated client may review or correct only its
// own prior plans; independent owners still have the existing local
// administration path.
// Pair-only participants are user-selected identities. At the initial
// review they must be within some matching operation grant on the node,
// even if there is no native command for that side. Do not demand a
// wildcard resource grant just to select a known node.
func (p accessPrincipal) creationPairScope(op string, pair *CreationPair) error {
	if pair == nil {
		return nil
	}
	for _, node := range []string{pair.NodeA, pair.NodeB} {
		allowed := false
		for _, g := range p.Grants {
			if accessMatch(g.Operation, op) && accessMatch(g.Node, node) {
				allowed = true
				break
			}
		}
		if !allowed {
			return accessDenied()
		}
	}
	return nil
}

func (s *Store) previewDelegatedCreation(ctx context.Context, p accessPrincipal, draft CreationPlanSubmission, operation string) (CreationOwnerReview, error) {
	if draft.ExpectedPlanRevision == 0 {
		if err := p.creationPairScope(operation, draft.Pair); err != nil {
			return CreationOwnerReview{}, err
		}
	}
	if err := p.creationStages(operation, draft.Stages, true); err != nil {
		return CreationOwnerReview{}, err
	}
	tx, _, err := beginBrowse(ctx, s)
	if err != nil {
		return CreationOwnerReview{}, err
	}
	defer tx.Rollback(ctx)
	plans, history, err := s.readCreationPlansFrom(ctx, tx, draft.WorkflowID)
	if err != nil {
		return CreationOwnerReview{}, p.recordError(operation, err)
	}
	return s.previewHumanCreationFrom(ctx, tx, draft, p.actor(), p.creationOrigin(), p.AuthorityGeneration, p.human, plans, history)
}

func (s *Store) previewDelegatedCorrection(ctx context.Context, p accessPrincipal, d CreationCorrectionDraft) (CreationOwnerReview, error) {
	const op = "creation_correction_preview"
	tx, _, err := beginBrowse(ctx, s)
	if err != nil {
		return CreationOwnerReview{}, err
	}
	defer tx.Rollback(ctx)
	plans, history, err := s.readCreationPlansFrom(ctx, tx, d.WorkflowID)
	if err != nil {
		return CreationOwnerReview{}, p.recordError(op, err)
	}
	v, err := s.creationPlanView(plans, history)
	if err != nil {
		return CreationOwnerReview{}, p.recordError(op, err)
	}
	if v.Plan.Actor != p.actor() || v.Plan.Origin != p.creationOrigin() {
		return CreationOwnerReview{}, accessDenied()
	}
	var draft CreationPlanSubmission
	// A completed predecessor can leave unchanged remaining intent
	// after a revoked/expired grant is renewed. Explicitly re-review
	// that frontier without forcing an artificial parameter change.
	if len(d.Operations)+len(d.Dependencies) == 0 && v.Progress.State == "ready" {
		if d.ExpectedPlanRevision != v.Plan.Revision || d.ExpectedStageRevision != history.Revision {
			return CreationOwnerReview{}, creationConflict("plan_revision")
		}
		draft = CreationPlanSubmission{WorkflowID: d.WorkflowID, ExpectedPlanRevision: d.ExpectedPlanRevision, ExpectedStageRevision: d.ExpectedStageRevision, Pair: v.Plan.Pair, Stages: v.Plan.Stages[history.Revision-v.Plan.BaseStageRevision:]}
	} else {
		draft, err = compileCreationCorrection(v, d)
		if err != nil {
			return CreationOwnerReview{}, err
		}
	}
	if err = p.creationStages(op, draft.Stages, true); err != nil {
		return CreationOwnerReview{}, err
	}
	return s.previewHumanCreationFrom(ctx, tx, draft, p.actor(), p.creationOrigin(), p.AuthorityGeneration, p.human, plans, history)
}

func (s *Store) checkedDelegatedReview(p accessPrincipal, v CreationOwnerReview) (CreationPlanRecord, error) {
	plan := v.Plan
	if plan.Origin != p.creationOrigin() || plan.Actor != p.actor() || plan.AuthorityGeneration != p.AuthorityGeneration ||
		plan.Epoch != s.epoch || plan.WriterGeneration != s.writerGeneration {
		return CreationPlanRecord{}, creationConflict("review_identity")
	}
	if (plan.HumanAuthority == nil) != (p.human == nil) || p.human != nil && *plan.HumanAuthority != *p.human {
		return CreationPlanRecord{}, creationConflict("review_connection")
	}
	if plan.Revision == 1 {
		if err := p.creationPairScope("creation_confirm", plan.Pair); err != nil {
			return CreationPlanRecord{}, err
		}
	}
	if err := p.creationStages("creation_confirm", plan.Stages, true); err != nil {
		return CreationPlanRecord{}, err
	}
	raw, actual, err := plan.encoded()
	if err != nil {
		return CreationPlanRecord{}, err
	}
	if actual != v.Digest {
		return CreationPlanRecord{}, creationConflict("review_digest")
	}
	plan, err = decodeCreationPlan(raw, v.Digest, plan.WorkflowID, plan.Revision)
	if err != nil {
		return CreationPlanRecord{}, err
	}
	return plan, nil
}

func (s *Store) confirmDelegatedCreation(ctx context.Context, p accessPrincipal, v CreationOwnerReview) (CreationPlanRecord, error) {
	plan, err := s.checkedDelegatedReview(p, v)
	if err != nil {
		return CreationPlanRecord{}, err
	}
	return s.admitDelegatedCreation(ctx, p, plan)
}

func (s *Store) admitDelegatedCreation(ctx context.Context, p accessPrincipal, plan CreationPlanRecord) (CreationPlanRecord, error) {
	return s.confirmCreationPlanWithAccess(ctx, plan, func(_ context.Context, stage CreationPlannedStage) error {
		return p.creationStage("creation_confirm", stage, true)
	}, &p)
}

func (s *Store) readDelegatedCreation(ctx context.Context, p accessPrincipal, id string) (CreationOwnerStatus, error) {
	const op = "creation_status"
	if !protocol.ValidID(id) {
		return CreationOwnerStatus{}, accessInvalid()
	}
	tx, _, err := beginBrowse(ctx, s)
	if err != nil {
		return CreationOwnerStatus{}, err
	}
	defer tx.Rollback(ctx)
	plans, history, err := s.readCreationPlansFrom(ctx, tx, id)
	if err != nil {
		return CreationOwnerStatus{}, p.recordError(op, err)
	}
	if len(plans) == 0 {
		return CreationOwnerStatus{}, p.recordError(op, pgx.ErrNoRows)
	}
	if err = p.authorizeCreationStatus(plans, history); err != nil {
		return CreationOwnerStatus{}, err
	}
	return s.creationStatusFrom(ctx, tx, plans, history, nil, "")
}

// Use the same exact current and retained scope for the workflow status
// destination and for deciding whether to advertise that destination.
func (p accessPrincipal) authorizeCreationStatus(plans []retainedCreationPlan, history CreationWorkflowView) error {
	const op = "creation_status"
	if len(plans) == 0 {
		return pgx.ErrNoRows
	}
	if err := p.creationPairScope(op, plans[len(plans)-1].Pair); err != nil {
		return err
	}
	// Scope the latest selection and admitted historical membership
	// from this one immutable snapshot. Even when an old Job is missing,
	// the retained reviewed command can still authorize its reference;
	// do not invent a global permission prerequisite for recovery.
	if err := p.creationStages(op, plans[len(plans)-1].Stages, false); err != nil {
		return err
	}
	for _, stage := range history.Stages {
		revision := stage.Record.PlanRevision
		if revision == 0 {
			// A trusted owner may have admitted a stage before retaining
			// the first review. Scope its exact ordinary history instead.
			for _, dep := range stage.Record.Dependencies {
				if err := p.require(op, dep.Node, dep.Resource, ""); err != nil {
					return err
				}
			}
			for _, child := range stage.Children {
				if child.Job == nil {
					return accessDenied()
				}
				if err := p.command(op, child.Job.Command, false); err != nil {
					return err
				}
			}
			continue
		}
		if revision < 0 || revision > int64(len(plans)) {
			return creationPlanIntegrity()
		}
		prior := plans[revision-1]
		index := stage.Record.Revision - prior.BaseStageRevision - 1
		if index < 0 || index >= int64(len(prior.Stages)) {
			return creationPlanIntegrity()
		}
		if err := p.creationStage(op, prior.Stages[index], false); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) registerAccessCreation(reg accessRegistry) error {
	return errors.Join(
		s.registerAccessConnections(reg),
		addAccess(reg, "creation_batch_preview", "Review independent paths to one Node B. Uses creation_pair_preview grants on each path.", "all selected pairs, commands and dependencies", false, func(ctx context.Context, p accessPrincipal, d CreationBatchDraft) (CreationBatchReview, error) {
			return s.previewBatchWithInventory(ctx, d, &p, func(d PairCreationDraft) (CreationOwnerReview, error) {
				draft, err := d.submission()
				if err != nil {
					return CreationOwnerReview{}, err
				}
				return s.previewDelegatedCreation(ctx, p, draft, "creation_pair_preview")
			})
		}),
		addAccess(reg, "creation_batch_confirm", "Confirm reviewed paths independently under creation_confirm grants. Inspect each result, then use creation_status for actual execution.", "all selected pairs, commands and dependencies", true, func(ctx context.Context, p accessPrincipal, v CreationBatchReview) (CreationBatchResult, error) {
			return confirmCreationBatch(ctx, v, func(r CreationOwnerReview) (CreationPlanRecord, error) {
				return s.checkedDelegatedReview(p, r)
			}, func(plan CreationPlanRecord) (CreationPlanRecord, error) {
				return s.admitDelegatedCreation(ctx, p, plan)
			})
		}),
		addAccess(reg, "creation_preview", "Review exact remaining native stages; no native effects.", "all selected commands and dependencies", false, func(ctx context.Context, p accessPrincipal, v CreationPlanSubmission) (CreationOwnerReview, error) {
			return s.previewDelegatedCreation(ctx, p, v, "creation_preview")
		}),
		addAccess(reg, "creation_pair_preview", "Review a two-node connection with optional existing or new connectivity and transfer.", "all selected commands and dependencies", false, func(ctx context.Context, p accessPrincipal, v PairCreationDraft) (CreationOwnerReview, error) {
			draft, err := v.submission()
			if err != nil {
				return CreationOwnerReview{}, err
			}
			return s.previewDelegatedCreation(ctx, p, draft, "creation_pair_preview")
		}),
		addAccess(reg, "creation_correction_preview", "Review changed remaining intent or explicitly re-review an unchanged ready frontier after authority renewal.", "selected remaining commands and dependencies", false, func(ctx context.Context, p accessPrincipal, v CreationCorrectionDraft) (CreationOwnerReview, error) {
			return s.previewDelegatedCorrection(ctx, p, v)
		}),
		addAccess(reg, "creation_confirm", "Confirm exact reviewed intent; later stages continue under current effective grants.", "selected commands and dependencies", true, func(ctx context.Context, p accessPrincipal, v CreationOwnerReview) (CreationPlanRecord, error) {
			return s.confirmDelegatedCreation(ctx, p, v)
		}),
		addAccess(reg, "creation_status", "Read exact scoped workflow, retained effects and current admission finding.", "all returned commands and dependencies", false, func(ctx context.Context, p accessPrincipal, v accessID) (CreationOwnerStatus, error) {
			return s.readDelegatedCreation(ctx, p, v.ID)
		}),
	)
}
