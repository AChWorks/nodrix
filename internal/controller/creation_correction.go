package controller

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/localapi"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

// An operator edits only the affected native selection, not the previously
// verified children or the entire remaining orchestration. An omitted
// Resource explicitly retries the selected rejected Ensure with its same
// settings, under a new operation identity. This convenience for ordinary
// creation does not replace the general corrected plan path.
type CreationCorrectionDraft struct {
	WorkflowID            string                     `json:"workflow_id"`
	ExpectedPlanRevision  int64                      `json:"expected_plan_revision"`
	ExpectedStageRevision int64                      `json:"expected_stage_revision"`
	Operations            []CreationOperationChange  `json:"operations"`
	Dependencies          []CreationDependencyChange `json:"dependencies"`
}
type CreationOperationChange struct {
	OperationID string             `json:"operation_id"`
	Resource    *protocol.Resource `json:"resource,omitempty"`
}
type CreationDependencyChange struct {
	StageID string           `json:"stage_id"`
	Before  InspectSelection `json:"before"`
	After   InspectSelection `json:"after"`
}

func correctionSelectionError() error {
	return diagnostic.Known("creation.correction.selection", "validation", errors.New("select affected remaining operations or exact dependencies; keep verified effects unchanged"))
}

// CorrectionRemainingStages shares the compiler's stage boundary. It is
// a presentation projection, never authority to admit or modify effects.
func (v CreationPlanView) CorrectionRemainingStages() []CreationPlannedStage {
	stages, _ := v.correctionStages()
	return stages
}

// CanRetryRejected distinguishes a settled rejection from a review of
// future stages. Historical progress alone does not distinguish the two.
func (v CreationPlanView) CanRetryRejected() bool {
	_, retry := v.correctionStages()
	return retry
}

func (v CreationPlanView) correctionStages() ([]CreationPlannedStage, bool) {
	if v.History.Deletion != nil || v.History.Retirement != nil || v.Progress.Failure != nil || len(v.Plan.Stages) == 0 {
		return nil, false
	}
	first, ready, err := correctionStart(v)
	if err != nil || first >= int64(len(v.Plan.Stages)) {
		return nil, false
	}
	return v.Plan.Stages[first:], !ready
}

func correctionStart(v CreationPlanView) (int64, bool, error) {
	if v.Progress.State != "partial" && v.Progress.State != "rejected" && v.Progress.State != "ready" && v.Progress.State != "historical" {
		return 0, false, creationConflict("correction_state")
	}
	admitted := v.History.Revision - v.Plan.BaseStageRevision
	if admitted < 0 || admitted > int64(len(v.Plan.Stages)) || v.History.Revision != int64(len(v.History.Stages)) {
		return 0, false, creationPlanIntegrity()
	}
	if admitted == 0 {
		if v.Plan.BaseStageRevision > 0 && v.Plan.Stages[0].hasRecoveryDelivery() {
			return 0, true, nil
		}
		return 0, false, creationPlanIntegrity()
	}
	// A retired writer cannot drive its old review. A new review may
	// continue a settled stage or explicitly retry its rejected children.
	// Keep verified historical children as evidence, not new Jobs.
	historical := v.Progress.State == "historical"
	state := v.Progress.State
	if historical {
		state = v.History.Stages[v.History.Revision-1].EffectState
		switch state {
		case "verified":
			state = "ready"
		case "partial", "rejected":
		default:
			return 0, false, creationConflict("correction_state")
		}
	}
	ready := state == "ready"
	first := admitted
	if !ready {
		first--
	}
	return first, ready, nil
}

// Build from the exact retained latest review. The caller supplies current
// revisions, explicit affected native changes and explicit dependency
// replacements. No native effect, automatic retry or new authority.
func compileCreationCorrection(v CreationPlanView, d CreationCorrectionDraft) (CreationPlanSubmission, error) {
	out := CreationPlanSubmission{WorkflowID: d.WorkflowID, ExpectedPlanRevision: d.ExpectedPlanRevision, ExpectedStageRevision: d.ExpectedStageRevision, Pair: v.Plan.Pair}
	if d.WorkflowID != v.Plan.WorkflowID || d.ExpectedPlanRevision != v.Plan.Revision || d.ExpectedStageRevision != v.History.Revision {
		return out, creationConflict("plan_revision")
	}
	first, ready, err := correctionStart(v)
	if err != nil {
		return out, err
	}
	admitted := v.History.Revision - v.Plan.BaseStageRevision
	historical := v.Progress.State == "historical"
	rejected := map[string]bool{}
	verified := map[string]bool{}
	verifiedCommands := map[string]protocol.Command{}
	admittedOperations := map[string]bool{}
	for _, stage := range v.History.Stages {
		for _, child := range stage.Children {
			if historical {
				admittedOperations[child.Reference.ID] = true
			}
			if child.Job != nil && child.Job.State == "verified" {
				verified[child.Job.Command.ID] = true
				verifiedCommands[child.Job.Command.ID] = child.Job.Command
			}
		}
	}
	if !ready {
		for _, child := range v.History.Stages[v.History.Revision-1].Children {
			if child.Job == nil {
				return out, creationConflict("missing_history")
			}
			switch child.Job.State {
			case "verified":
				verified[child.Job.Command.ID] = true
			case "rejected":
				rejected[child.Job.Command.ID] = true
			default:
				return out, creationConflict("correction_state")
			}
		}
	}
	if first >= int64(len(v.Plan.Stages)) || ((!historical || !ready) && admitted != 0 && len(d.Operations)+len(d.Dependencies) == 0) {
		return out, correctionSelectionError()
	}
	// Deep copy so deriving a corrected review never changes retained
	// command pointers or dependencies in the read model.
	raw, err := json.Marshal(v.Plan.Stages[first:])
	if err != nil {
		return out, err
	}
	if err = json.Unmarshal(raw, &out.Stages); err != nil {
		return out, err
	}
	if historical && !ready {
		commands := out.Stages[0].Commands[:0]
		for _, c := range out.Stages[0].Commands {
			if !verified[c.ID] {
				commands = append(commands, c)
			}
		}
		out.Stages[0].Commands = commands
	}
	changes := map[string]CreationOperationChange{}
	for _, c := range d.Operations {
		if !protocol.ValidID(c.OperationID) || verified[c.OperationID] {
			return out, correctionSelectionError()
		}
		if _, ok := changes[c.OperationID]; ok {
			return out, correctionSelectionError()
		}
		changes[c.OperationID] = c
	}
	// Rejected children must be explicitly selected for this retry task.
	// The general corrected plan remains available for explicit alternate
	// topology or abandonment decisions; do not invent a retry policy.
	for id := range rejected {
		if _, ok := changes[id]; !ok {
			return out, correctionSelectionError()
		}
	}
	replacements := map[string]protocol.Command{}
	for i := range out.Stages {
		for j, c := range out.Stages[i].Commands {
			change, ok := changes[c.ID]
			if prior, exists := replacements[c.ID]; exists {
				out.Stages[i].Commands[j] = prior
				continue
			}
			if !ok {
				if actual, exists := verifiedCommands[c.ID]; exists && c.QuickPairing != nil && c.QuickPairing.IsReference() {
					out.Stages[i].Commands[j] = actual
				}
				continue
			}
			if c.Action != "ensure" || i == 0 && first < admitted && !rejected[c.ID] {
				return out, correctionSelectionError()
			}
			oldID := c.ID
			if change.Resource != nil {
				if c.QuickPairing != nil || change.Resource.Key() != c.Resource.Key() || change.Resource.Validate() != nil {
					return out, correctionSelectionError()
				}
				c.Resource = *change.Resource
				if c.CreationMaterial != nil {
					c.CreationMaterial = c.CreationMaterial.RetainSelected(c.Resource, c.Node)
				}
			}
			// A new identity is required for a terminal rejected operation
			// and for explicitly changed future intent. Never reuse a
			// rejected ID or implicitly re-run an already verified sibling.
			c.ID = "correction-" + protocol.Digest([]byte(d.WorkflowID+"\x00"+strconv.FormatInt(d.ExpectedPlanRevision+1, 10)+"\x00"+oldID))
			c.Version, c.Fence, c.Actor, c.Epoch, c.WriterGeneration = 0, 0, "", "", ""
			out.Stages[i].Commands[j] = c
			replacements[oldID] = c
			delete(changes, oldID)
		}
	}
	if len(changes) != 0 {
		return out, correctionSelectionError()
	}
	// Explicit replacements take precedence over mechanically updating
	// references to the very same corrected native endpoint.
	used := make([]bool, len(d.Dependencies))
	// Only references to not-yet-admitted commands within this reviewed
	// suffix can be prepared against the new writer automatically. Exact
	// already admitted resource selections are left unchanged unless
	// the caller explicitly selects their current retained record.
	earlier := map[string]protocol.Command{}
	for i := range out.Stages {
		for j, c := range out.Stages[i].Commands {
			if c.QuickPairing == nil || !c.QuickPairing.IsReference() {
				continue
			}
			if source, ok := replacements[c.QuickPairing.SourceOperation]; ok {
				if !isPairingCreator(source) || !source.QuickPairing.Selection.Equal(c.QuickPairing.Selection) {
					return out, correctionSelectionError()
				}
				q := *c.QuickPairing
				q.SourceOperation = source.ID
				q.HistoricalSourceFingerprint, q.HistoricalSourceWriter, q.RecoveryDelivery = "", "", nil
				c.QuickPairing = &q
				out.Stages[i].Commands[j] = c
			} else if historical {
				if source, ok := verifiedCommands[c.QuickPairing.SourceOperation]; ok && isPairingCreator(source) {
					q := *c.QuickPairing
					q.HistoricalSourceFingerprint, q.HistoricalSourceWriter = source.Fingerprint(), source.WriterGeneration
					c.QuickPairing = &q
					out.Stages[i].Commands[j] = c
				}
			}
		}
		for j, dep := range out.Stages[i].Dependencies {
			matched := -1
			for k, change := range d.Dependencies {
				if change.StageID == out.Stages[i].ID && samePairSelection(change.Before, dep) {
					if matched >= 0 || used[k] {
						return out, correctionSelectionError()
					}
					matched = k
				}
			}
			if matched >= 0 {
				used[matched] = true
				dep = d.Dependencies[matched].After
			}
			if c, ok := replacements[dep.OperationID]; ok {
				if dep.Source != "central" || dep.Node != c.Node || dep.Resource != c.Resource.Key() {
					return out, correctionSelectionError()
				}
				dep.OperationID, dep.Fence, dep.Epoch, dep.WriterGeneration = c.ID, 0, "", ""
			} else if historical && matched < 0 {
				if c, ok := earlier[dep.OperationID]; ok && !admittedOperations[c.ID] &&
					dep.Source == "central" && dep.Node == c.Node && dep.Resource == c.Resource.Key() &&
					dep.Epoch == c.Epoch && dep.WriterGeneration == c.WriterGeneration && dep.Fence == c.Fence {
					// The ordinary preview binds this planned dependency
					// to the newly prepared earlier command. No existing
					// resource's writer, fence or receipt is changed.
					dep.Fence, dep.Epoch, dep.WriterGeneration = 0, "", ""
				}
			}
			out.Stages[i].Dependencies[j] = dep
		}
		if historical {
			for _, c := range v.Plan.Stages[int(first)+i].Commands {
				earlier[c.ID] = c
			}
		}
	}
	for _, ok := range used {
		if !ok {
			return out, correctionSelectionError()
		}
	}
	return out, nil
}

func (s *Store) previewCreationCorrection(ctx context.Context, d CreationCorrectionDraft, actor string) (CreationOwnerReview, error) {
	return s.previewHumanCorrection(ctx, d, actor, creationLocalOwnerOrigin)
}

func (s *Store) previewHumanCorrection(ctx context.Context, d CreationCorrectionDraft, actor, origin string) (CreationOwnerReview, error) {
	if !protocol.ValidID(d.WorkflowID) {
		return CreationOwnerReview{}, correctionSelectionError()
	}
	tx, _, err := beginBrowse(ctx, s)
	if err != nil {
		return CreationOwnerReview{}, err
	}
	defer tx.Rollback(ctx)
	plans, history, err := s.readCreationPlansFrom(ctx, tx, d.WorkflowID)
	if err != nil {
		return CreationOwnerReview{}, err
	}
	v, err := s.creationPlanView(plans, history)
	if err != nil {
		return CreationOwnerReview{}, err
	}
	if v.Plan.Actor != actor || v.Plan.Origin != origin {
		return CreationOwnerReview{}, accessDenied()
	}
	p, err := compileCreationCorrection(v, d)
	if err != nil {
		return CreationOwnerReview{}, err
	}
	return s.previewHumanCreationFrom(ctx, tx, p, actor, origin, 0, nil, plans, history)
}

func (s *Store) registerCreationCorrection(m *http.ServeMux, timeout time.Duration, owner func(uint32) bool) {
	m.HandleFunc("POST /v1/creation-plans/correction-preview", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), timeout)
		defer cancel()
		actor, err := localCreationActor(ctx, owner)
		if err != nil {
			s.sendError(w, r, err)
			return
		}
		var d CreationCorrectionDraft
		if err = localapi.Decode(r, &d); err != nil {
			s.invalid(w, r, "creation.correction.decode", err, "invalid corrected creation selection")
			return
		}
		v, err := s.previewCreationCorrection(ctx, d, actor)
		if errors.Is(err, pgx.ErrNoRows) {
			s.failure(w, r, http.StatusNotFound, err, errors.New("unknown creation plan"))
			return
		}
		if err != nil {
			s.sendError(w, r, err, identityAttrs("", "", d.WorkflowID)...)
			return
		}
		localapi.JSON(w, http.StatusOK, v)
	})
}
