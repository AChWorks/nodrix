package controller

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/localapi"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

// Origin is assigned by the existing authenticated Unix owner boundary,
// never inferred from a generic internal submission or an actor string.
// It is review provenance, not a credential or an independent grant.
const (
	creationLocalOwnerOrigin   = "local-owner"
	creationPanelOwnerOrigin   = "panel-owner"
	creationDelegatedOrigin    = "api-client"
	creationHumanAccountOrigin = "human-account"
)

// The configured human principal, rather than its temporary browser
// session or password generation, owns already confirmed intent.
func creationPanelActor(owner string) string { return "panel-owner:" + owner }

func creationPanelAuthorizer(actor, owner string) CreationStageAuthorizer {
	return func(_ context.Context, stage CreationPlannedStage) error {
		if owner == "" || actor != creationPanelActor(owner) {
			return accessDenied()
		}
		for _, c := range stage.Commands {
			if c.Actor != actor {
				return accessDenied()
			}
		}
		return nil
	}
}

func creationHumanAuthorizer(origin, actor string, local func(uint32) bool, panel string) CreationStageAuthorizer {
	switch origin {
	case creationLocalOwnerOrigin:
		return creationOwnerAuthorizer(actor, local)
	case creationPanelOwnerOrigin:
		return creationPanelAuthorizer(actor, panel)
	default:
		return nil
	}
}

type CreationOwnerReview struct {
	// Advisory only. Never use these client-echoed findings for admission.
	InventoryIncomplete bool `json:"inventory_incomplete,omitempty"`
	ExistingResource    bool `json:"existing_resource,omitempty"`
	AddressOverlap      bool `json:"address_overlap,omitempty"`

	Plan                       CreationPlanRecord    `json:"plan"`
	Digest                     string                `json:"digest"`
	BindFindings               []CreationBindFinding `json:"bind_findings,omitempty"`
	BindObservationUnavailable bool                  `json:"bind_observation_unavailable,omitempty"`
	// RetainedJobs records already admitted exact commands in the review snapshot.
	// Presentation only; confirmation rechecks the signed plan independently.
	RetainedJobs map[string]string `json:"retained_jobs,omitempty"`
}

func creationOwnerUID(actor string) (uint32, bool) {
	raw, ok := strings.CutPrefix(actor, "local-uid:")
	if !ok {
		return 0, false
	}
	n, err := strconv.ParseUint(raw, 10, 32)
	return uint32(n), err == nil && raw == strconv.FormatUint(n, 10)
}

func creationOwnerAuthorizer(actor string, owner func(uint32) bool) CreationStageAuthorizer {
	return func(_ context.Context, stage CreationPlannedStage) error {
		uid, ok := creationOwnerUID(actor)
		if !ok || owner == nil || !owner(uid) {
			return accessDenied()
		}
		for _, c := range stage.Commands {
			if c.Actor != actor {
				return accessDenied()
			}
		}
		return nil
	}
}

// The caller is an authenticated Unix owner, not an API client or a
// controller process acting solely on stored identity text.
func localCreationActor(ctx context.Context, owner func(uint32) bool) (string, error) {
	if uid, ok := localapi.UID(ctx); !ok || owner == nil || !owner(uid) {
		return "", accessDenied()
	}
	return localapi.Actor(ctx), nil
}

// Prepare a new exact review using the ordinary command preview. Existing
// Jobs (including a successful child of a failed stage) retain their exact
// command, not a newly prepared replacement. A planned dependency names an
// earlier selected command; its fence/writer come from that prepared command.
// Existing connections require an explicit current retained selection.
func (s *Store) previewOwnerCreation(ctx context.Context, p CreationPlanSubmission, actor string) (CreationOwnerReview, error) {
	return s.previewHumanCreation(ctx, p, actor, creationLocalOwnerOrigin)
}

func (s *Store) previewHumanCreation(ctx context.Context, p CreationPlanSubmission, actor, origin string) (CreationOwnerReview, error) {
	var out CreationOwnerReview
	tx, _, err := beginBrowse(ctx, s)
	if err != nil {
		return out, err
	}
	defer tx.Rollback(ctx)
	plans, history, err := s.readCreationPlansFrom(ctx, tx, p.WorkflowID)
	if err != nil {
		return out, err
	}
	return s.previewHumanCreationFrom(ctx, tx, p, actor, origin, 0, nil, plans, history)
}

func (s *Store) previewHumanCreationFrom(ctx context.Context, tx pgx.Tx, p CreationPlanSubmission, actor, origin string, authorityGeneration int64, binding *HumanAuthorityBinding, plans []retainedCreationPlan, history CreationWorkflowView) (CreationOwnerReview, error) {
	var out CreationOwnerReview
	var err error
	if scopedCreationOrigin(origin) && !ownsScopedCreation(plans, history, actor, origin) {
		return out, accessDenied()
	}
	if history.Retirement != nil || history.Deletion != nil {
		return out, creationConflict("retired")
	}
	if p.ExpectedPlanRevision != int64(len(plans)) || p.ExpectedStageRevision != history.Revision {
		return out, creationConflict("plan_revision")
	}
	// Generic correction keeps the already selected pair; it cannot
	// silently relabel an existing workflow or adopt a third server.
	if p.Pair == nil && len(plans) > 0 {
		p.Pair = plans[len(plans)-1].Pair
	}
	if len(plans) > 0 && p.Name != "" {
		if p.Name != plans[0].Name {
			return out, creationConflict("connection_name_changed")
		}
		p.Name = "" // The initial name is retained once; corrections are native intent only.
	}
	if err = checkCreationPairNodes(ctx, tx, p.Pair); err != nil {
		return out, err
	}
	// A refreshed retained member is part of the exact review, not
	// an implicit rebind at confirmation.
	p.Stages = append([]CreationPlannedStage{}, p.Stages...)
	if err = reviewCorrectionMembers(ctx, tx, &p, s.epoch, s.writerGeneration, history); err != nil {
		return out, err
	}
	stages := make([]CreationPlannedStage, 0, len(p.Stages))
	earlier := map[string]protocol.Command{}
	retainedJobs := map[string]string{}
	for _, stage := range p.Stages {
		v := CreationPlannedStage{ID: stage.ID, Commands: []protocol.Command{}, Dependencies: []InspectSelection{}}
		for _, c := range stage.Commands {
			j, err := readJob(ctx, tx, c.ID)
			switch {
			case err == nil:
				if j.Command.Fingerprint() != c.Fingerprint() || j.Command.Actor != actor {
					return out, creationConflict("preview_retained_job")
				}
				if err = validatePreparedStageJob(j); err != nil {
					return out, err
				}
				c = j.Command
				retainedJobs[c.ID] = j.State
			case errors.Is(err, pgx.ErrNoRows):
				if err = checkMissingCreationJob(ctx, tx, c.ID); err != nil {
					return out, err
				}
				c, err = s.normalizeOperationPreviewMode(c, actor, true)
				if err == nil {
					c, err = s.previewOperationFrom(ctx, tx, c)
				}
				if err != nil {
					return out, err
				}
			default:
				return out, err
			}
			if c.QuickPairing != nil && c.QuickPairing.IsReference() && c.QuickPairing.UsesHistoricalSource() {
				c, err = s.reviewHistoricalPairingDelivery(ctx, tx, c, history, p.WorkflowID, p.ExpectedPlanRevision+1)
				if err != nil {
					return out, err
				}
			}
			v.Commands = append(v.Commands, c)
		}
		for _, dep := range stage.Dependencies {
			if c, ok := earlier[dep.OperationID]; ok {
				if dep.Source != "central" || dep.Node != c.Node || dep.Resource != c.Resource.Key() ||
					!c.UpdatesDesiredResource() || c.RemovesResource() ||
					(dep.Epoch != "" && dep.Epoch != c.Epoch) ||
					(dep.WriterGeneration != "" && dep.WriterGeneration != c.WriterGeneration) ||
					(dep.Fence != 0 && dep.Fence != c.Fence) {
					return out, creationConflict("preview_planned_dependency")
				}
				dep.Epoch, dep.WriterGeneration, dep.Fence = c.Epoch, c.WriterGeneration, c.Fence
			} else {
				// Re-review may select the exact already verified native
				// pairing endpoint after an admitted writer handover. Bind
				// the new dependency selection, never its old Job/receipt.
				if len(plans) > 0 && plans[len(plans)-1].WriterGeneration != s.writerGeneration {
					dep, err = s.reviewHistoricalPairingDependency(ctx, tx, dep, history)
					if err != nil {
						return out, err
					}
				}
				if err := s.validateStageDependency(dep); err != nil {
					return out, err
				}
				if err := checkStageDependency(ctx, tx, dep); err != nil {
					return out, err
				}
			}
			v.Dependencies = append(v.Dependencies, dep)
		}
		for _, c := range v.Commands {
			earlier[c.ID] = c
		}
		stages = append(stages, v)
	}
	p.Stages = stages
	plan, err := s.prepareCreationPlanBound(p, actor, origin, authorityGeneration, binding)
	if err != nil {
		return out, err
	}
	if err = validateQuickPairingReferences(plan, history); err != nil {
		return out, err
	}
	if err = validateCreationPairContinuation(plan, plans, history); err != nil {
		return out, err
	}
	if err = validateCreationCorrection(plan, history); err != nil {
		return out, err
	}
	if err = validateCreationBindSelections(plan); err != nil {
		return out, err
	}
	_, fp, err := plan.encoded()
	if err != nil {
		return out, err
	}
	findings, available := observeCreationBindSelections(ctx, tx, plan)
	return CreationOwnerReview{Plan: plan, Digest: fp, BindFindings: findings, BindObservationUnavailable: !available, RetainedJobs: retainedJobs}, nil
}

// Confirmation consumes exactly the reviewed record. The digest detects a
// changed selection; it is not an authorization token. Re-check current
// writer, actor and all existing admission checks, without re-previewing.
func (s *Store) confirmOwnerCreation(ctx context.Context, v CreationOwnerReview, actor string, owner func(uint32) bool) (CreationPlanRecord, error) {
	return s.confirmHumanCreation(ctx, v, actor, creationLocalOwnerOrigin, creationOwnerAuthorizer(actor, func(uid uint32) bool {
		actual, ok := localapi.UID(ctx)
		return ok && actual == uid && owner != nil && owner(uid)
	}))
}

func (s *Store) confirmHumanCreation(ctx context.Context, v CreationOwnerReview, actor, origin string, authorize CreationStageAuthorizer) (CreationPlanRecord, error) {
	plan, err := s.checkedHumanReview(v, actor, origin)
	if err != nil {
		return CreationPlanRecord{}, err
	}
	return s.confirmCreationPlan(ctx, plan, authorize)
}

func (s *Store) checkedHumanReview(v CreationOwnerReview, actor, origin string) (CreationPlanRecord, error) {
	plan := v.Plan
	if plan.Origin != origin || plan.Actor != actor || plan.Epoch != s.epoch || plan.WriterGeneration != s.writerGeneration {
		return CreationPlanRecord{}, creationConflict("review_identity")
	}
	raw, _, err := plan.encoded()
	if err != nil {
		return CreationPlanRecord{}, err
	}
	return decodeCreationPlan(raw, v.Digest, plan.WorkflowID, plan.Revision)
}

// Read-only operator projection. Ready means eligible from receipt history,
// not that a future transaction will be admitted or traffic is healthy.
type CreationOwnerStatus struct {
	CreationPlanView
	NextAdmission *CreationAdmissionFinding `json:"next_admission,omitempty"`
	PairDetails   *CreationPairDetails      `json:"pair_details,omitempty"`
}

type CreationAdmissionFinding struct {
	State string `json:"state"`
	Class string `json:"class,omitempty"`
	Stage string `json:"stage,omitempty"`
}

func (s *Store) readOwnerCreation(ctx context.Context, id string, owner func(uint32) bool) (CreationOwnerStatus, error) {
	return s.readHumanCreation(ctx, id, owner, "")
}

func (s *Store) readHumanCreation(ctx context.Context, id string, owner func(uint32) bool, panelOwner string) (CreationOwnerStatus, error) {
	var out CreationOwnerStatus
	if !protocol.ValidID(id) {
		return out, creationConflict("plan_selection")
	}
	tx, _, err := beginBrowse(ctx, s)
	if err != nil {
		return out, err
	}
	defer tx.Rollback(ctx)
	plans, history, err := s.readCreationPlansFrom(ctx, tx, id)
	if err != nil {
		return out, err
	}
	return s.creationStatusFrom(ctx, tx, plans, history, owner, panelOwner)
}

func (s *Store) creationStatusFrom(ctx context.Context, tx pgx.Tx, plans []retainedCreationPlan, history CreationWorkflowView, owner func(uint32) bool, panelOwner string) (CreationOwnerStatus, error) {
	var out CreationOwnerStatus
	v, err := s.creationPlanView(plans, history)
	if err != nil {
		return out, err
	}
	return s.creationStatusForView(ctx, tx, plans, v, owner, panelOwner)
}

func (s *Store) creationStatusForView(ctx context.Context, tx pgx.Tx, plans []retainedCreationPlan, v CreationPlanView, owner func(uint32) bool, panelOwner string) (CreationOwnerStatus, error) {
	history := v.History
	out := CreationOwnerStatus{CreationPlanView: v}
	if v.Plan.Pair != nil {
		details, err := s.creationPairDetails(ctx, tx, plans, history)
		if err != nil {
			return out, err
		}
		out.PairDetails = &details
	}
	if v.Progress.State != "ready" {
		return out, nil
	}
	authorize := creationHumanAuthorizer(v.Plan.Origin, v.Plan.Actor, owner, panelOwner)
	if scopedCreationOrigin(v.Plan.Origin) {
		// Read-only advisory observation of the current authority. The
		// actual admission repeats this under a transaction row lock.
		authorize = func(ctx context.Context, stage CreationPlannedStage) error {
			principal, err := s.delegatedCreationPrincipal(ctx, tx, v.Plan, false, nil)
			if err != nil {
				return err
			}
			return principal.creationStage("creation_confirm", stage, true)
		}
	}
	if authorize == nil {
		out.NextAdmission = &CreationAdmissionFinding{State: "not_driven"}
		return out, nil
	}
	// A local owner read has no observation of the loaded panel authority
	// (and conversely). Do not falsely report a permission denial.
	if (v.Plan.Origin == creationPanelOwnerOrigin && panelOwner == "") ||
		(v.Plan.Origin == creationLocalOwnerOrigin && owner == nil) {
		out.NextAdmission = &CreationAdmissionFinding{State: "authority_unobserved"}
		return out, nil
	}
	next := v.Plan.Stages[v.History.Revision-v.Plan.BaseStageRevision]
	if err := authorize(ctx, next); err != nil {
		d := diagnostic.Describe(err)
		out.NextAdmission = &CreationAdmissionFinding{State: "blocked", Class: d.Class, Stage: d.Stage}
		return out, nil
	}
	// The retained review can reference an earlier native result which
	// is not yet a dispatchable command. Report actual delivery waiting,
	// rather than implying import can be admitted before its original.
	_, resolved, waiting, err := s.resolveCreationStage(ctx, tx, v.Plan, int(v.History.Revision-v.Plan.BaseStageRevision), history)
	if err != nil {
		d := diagnostic.Describe(err)
		out.NextAdmission = &CreationAdmissionFinding{State: "blocked", Class: d.Class, Stage: d.Stage}
		return out, nil
	}
	if waiting {
		out.NextAdmission = &CreationAdmissionFinding{State: "waiting_handoff"}
		return out, nil
	}
	next.Commands = resolved
	// This is advisory only. Reuse ordinary exact replay, dependency and
	// native operation preview in the same read-only history snapshot.
	replay, err := exactStageReplay(ctx, tx, next.Commands)
	if err == nil && !replay {
		for _, dep := range next.Dependencies {
			if err = checkStageDependency(ctx, tx, dep); err != nil {
				break
			}
		}
	}
	if err == nil {
		for _, c := range next.Commands {
			var retained bool
			retained, err = exactRetainedJob(ctx, tx, c)
			if err != nil {
				break
			}
			if retained {
				continue
			}
			var current protocol.Command
			current, err = s.previewOperationFrom(ctx, tx, c)
			if err == nil && current.Fingerprint() != c.Fingerprint() {
				err = creationConflict("reviewed_command_changed")
			}
			if err != nil {
				break
			}
		}
	}
	if err != nil {
		d := diagnostic.Describe(err)
		out.NextAdmission = &CreationAdmissionFinding{State: "blocked", Class: d.Class, Stage: d.Stage}
		return out, nil
	}
	out.NextAdmission = &CreationAdmissionFinding{State: "preview_current"}
	return out, nil
}

func (s *Store) registerCreationOwnerOperations(m *http.ServeMux, timeout time.Duration, owner func(uint32) bool) {
	s.registerCreationPairOperations(m, timeout, owner)
	s.registerCreationCorrection(m, timeout, owner)
	s.registerCreationEvidence(m, timeout, owner)
	for _, action := range []string{"preview", "confirm"} {
		m.HandleFunc("POST /v1/creation-plans/"+action, func(w http.ResponseWriter, r *http.Request) {
			ctx, cancel := context.WithTimeout(r.Context(), timeout)
			defer cancel()
			actor, err := localCreationActor(ctx, owner)
			if err != nil {
				s.sendError(w, r, err)
				return
			}
			if action == "preview" {
				var p CreationPlanSubmission
				if err = localapi.Decode(r, &p); err != nil {
					s.invalid(w, r, "creation.preview.decode", err, "invalid creation plan")
					return
				}
				v, err := s.previewOwnerCreation(ctx, p, actor)
				if err != nil {
					s.sendError(w, r, err, identityAttrs("", "", p.WorkflowID)...)
					return
				}
				localapi.JSON(w, http.StatusOK, v)
				return
			}
			var p CreationOwnerReview
			if err = localapi.Decode(r, &p); err != nil {
				s.invalid(w, r, "creation.confirm.decode", err, "invalid reviewed creation plan")
				return
			}
			v, err := s.confirmOwnerCreation(ctx, p, actor, owner)
			if err != nil {
				s.sendError(w, r, err, identityAttrs("", "", p.Plan.WorkflowID)...)
				return
			}
			localapi.JSON(w, http.StatusAccepted, v)
		})
	}
	m.HandleFunc("GET /v1/creation-plans/{id}", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), timeout)
		defer cancel()
		if _, err := localCreationActor(ctx, owner); err != nil {
			s.sendError(w, r, err)
			return
		}
		v, err := s.readOwnerCreation(ctx, r.PathValue("id"), owner)
		if errors.Is(err, pgx.ErrNoRows) {
			s.failure(w, r, http.StatusNotFound, err, errors.New("unknown creation plan"))
			return
		}
		if err != nil {
			s.sendError(w, r, err, identityAttrs("", "", r.PathValue("id"))...)
			return
		}
		localapi.JSON(w, http.StatusOK, v)
	})
}
