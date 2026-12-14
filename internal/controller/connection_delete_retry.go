package controller

import (
	"context"
	"errors"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

// A retry is a new, explicit review of only blocked members. It never
// replaces the initial commitment, settles a waiting peer by inference,
// or loses the exact references of an earlier attempt.
type ConnectionDeleteRetry struct {
	Review   ConnectionDeleteReview `json:"review"`
	Previous []ConnectionDeleteStep `json:"previous"`
}

// Effective selection for a member. Its original stage and resource
// identity are immutable; a fresh retry can bind its current specification.
func (d ConnectionDeleteRecord) targetFor(i int, step ConnectionDeleteStep) (ConnectionDeleteReview, ConnectionDeleteTarget, bool) {
	t := d.Review.Targets[i]
	if step.Retry == 0 {
		return d.Review, t, true
	}
	if step.Retry < 0 || step.Retry > len(d.Retries) {
		return ConnectionDeleteReview{}, t, false
	}
	r := d.Retries[step.Retry-1].Review
	for _, candidate := range r.Targets {
		if candidate.Origin == t.Origin {
			return r, candidate, sameDeleteOrigin(t, candidate)
		}
	}
	return r, t, false
}

func sameDeleteOrigin(a, b ConnectionDeleteTarget) bool {
	return a.Origin == b.Origin && a.Node == b.Node && a.Resource == b.Resource &&
		a.Fence == b.Fence && a.StageRevision == b.StageRevision
}

func (d ConnectionDeleteRecord) targetIndex(t ConnectionDeleteTarget) int {
	for i, original := range d.Review.Targets {
		if sameDeleteOrigin(original, t) {
			return i
		}
	}
	return -1
}

func (d ConnectionDeleteRecord) replayedReview(fp string) bool {
	_, original, _ := deleteEncoded(d.Review)
	if original == fp {
		return true
	}
	for _, attempt := range d.Retries {
		_, prior, _ := deleteEncoded(attempt.Review)
		if prior == fp {
			return true
		}
	}
	return false
}

// A carried uncertain Remove still belongs to the earlier review. A new
// recovery Job may observe it, never replace/reexecute that mutation.
func (d ConnectionDeleteRecord) deleteRefValid(i int, step ConnectionDeleteStep, phase string, ref CreationOperationRef) bool {
	if !protocol.ValidDigest(ref.Fingerprint) {
		return false
	}
	for {
		r, t, ok := d.targetFor(i, step)
		if !ok {
			return false
		}
		if !(phase == "remove" && step.Retry != 0 && t.Reason == "reconciling_removal") &&
			ref.ID == deletionJobID(r, t, phase) {
			return true
		}
		if phase != "remove" || step.Retry == 0 || t.Reason != "reconciling_removal" {
			return false
		}
		// Only the Remove may be carried forward, and only from this
		// attempt's exact archived previous step.
		a := d.Retries[step.Retry-1]
		found := false
		for k, target := range a.Review.Targets {
			if sameDeleteOrigin(target, t) && k < len(a.Previous) {
				old := a.Previous[k]
				if old.Retry >= step.Retry || old.Removal == nil || *old.Removal != ref {
					return false
				}
				step, found = old, true
				break
			}
		}
		if !found {
			return false
		}
	}
}

func validDeleteTarget(t ConnectionDeleteTarget, through int64) bool {
	if !protocol.ValidID(t.Origin.ID) || !protocol.ValidDigest(t.Origin.Fingerprint) ||
		!protocol.ValidID(t.Node) || t.Resource == "" || t.Fence < 0 ||
		t.StageRevision <= 0 || t.StageRevision > through {
		return false
	}
	if t.Disposition != deleteWaiting && t.Disposition != deletePreserved &&
		t.Disposition != deleteAbsent && t.Disposition != deleteBlocked {
		return false
	}
	return (t.Disposition != deleteWaiting || protocol.ValidDigest(t.Specification)) &&
		(t.NativeIdentity == "" || protocol.ValidDigest(t.NativeIdentity))
}

func (d ConnectionDeleteRecord) validDeleteStep(i int, step ConnectionDeleteStep) bool {
	_, t, ok := d.targetFor(i, step)
	if !ok || step.State != deleteWaiting && step.State != deleteBlocked && !deleteSettled(step.State) {
		return false
	}
	if step.Retry != 0 && t.Reason == "reconciling_removal" &&
		(step.Removal == nil || step.Reconcile != nil || step.Inspection != nil) {
		return false
	}
	if deleteSettled(t.Disposition) && (step.State != t.Disposition || step.Evidence != t.Evidence ||
		step.Reconcile != nil || step.Inspection != nil || step.Removal != nil || step.Recovery != nil) {
		return false
	}
	if (step.State == deleteAbsent || step.State == deleteNoEffect) && !protocol.ValidID(step.Evidence) {
		return false
	}
	for phase, ref := range map[string]*CreationOperationRef{"reconcile": step.Reconcile, "inspect": step.Inspection, "remove": step.Removal, "recover": step.Recovery} {
		if ref != nil && !d.deleteRefValid(i, step, phase, *ref) {
			return false
		}
	}
	return true
}

func (d ConnectionDeleteRecord) validDeleteRetries() bool {
	latest := make([]int, len(d.Steps))
	seen := map[string]bool{}
	for i, attempt := range d.Retries {
		r := attempt.Review
		_, fp, err := deleteEncoded(r)
		if err != nil || seen[fp] || r.Selection != d.Review.Selection || r.Actor == "" ||
			!protocol.ValidDigest(r.RetryOf) || len(r.Targets) == 0 || len(r.Targets) != len(attempt.Previous) {
			return false
		}
		seen[fp] = true
		members := map[int]bool{}
		for k, t := range r.Targets {
			j := d.targetIndex(t)
			if j < 0 || members[j] || !validDeleteTarget(t, r.Selection.StageRevision) || t.Disposition == deleteBlocked {
				return false
			}
			members[j] = true
			old := attempt.Previous[k]
			if old.State != deleteBlocked || old.Retry != latest[j] || !d.validDeleteStep(j, old) {
				return false
			}
			latest[j] = i + 1
		}
	}
	for i, step := range d.Steps {
		if step.Retry != latest[i] || !d.validDeleteStep(i, step) {
			return false
		}
	}
	return true
}

// Read the earlier ordinary Jobs before reselecting a blocked member.
// A fresh review cannot overtake admitted or still-unknown native work.
// Only the exact uncertain original Ensure or retained Remove can be
// reconciled again; their original operation IDs remain authoritative.
func (s *Store) prepareDeleteRetry(ctx context.Context, tx pgx.Tx, sel ConnectionRetirementSelection, actor string, plans []retainedCreationPlan, history CreationWorkflowView) (ConnectionDeleteReview, []ConnectionDeleteStep, error) {
	out := ConnectionDeleteReview{Selection: sel, Actor: actor, Targets: []ConnectionDeleteTarget{}}
	if history.Deletion == nil || history.Retirement != nil || len(plans) == 0 ||
		plans[len(plans)-1].Epoch != s.epoch || plans[len(plans)-1].WriterGeneration != s.writerGeneration ||
		sel != history.Deletion.Review.Selection || actor == "" {
		return out, nil, creationConflict("delete_selection")
	}
	d := *history.Deletion
	_, out.RetryOf, _ = deleteEncoded(d)
	next := []ConnectionDeleteStep{}
	for i, step := range d.Steps {
		if step.State != deleteBlocked {
			continue
		}
		_, t, ok := d.targetFor(i, step)
		if !ok {
			return out, nil, creationPlanIntegrity()
		}
		original, err := readDeleteJob(ctx, tx, t.Origin, t, s.epoch, s.writerGeneration, "", "ensure")
		if errors.Is(err, pgx.ErrNoRows) {
			continue
		}
		if err != nil {
			return out, nil, err
		}
		if err = deleteAuthorityCurrent(ctx, tx, original.Command); errors.Is(err, ErrConflict) {
			continue
		} else if err != nil {
			return out, nil, err
		}
		var removal *Job
		ready := true
		for action, ref := range map[string]*CreationOperationRef{"reconcile": step.Reconcile, "inspect": step.Inspection, "remove": step.Removal, "recover": step.Recovery} {
			if ref == nil {
				continue
			}
			want := action
			if action == "recover" {
				want = "reconcile"
			}
			j, e := readDeleteJob(ctx, tx, *ref, t, s.epoch, s.writerGeneration, "", want)
			if errors.Is(e, pgx.ErrNoRows) {
				ready = false
				break
			}
			if e != nil {
				return out, nil, e
			}
			if j.State == "queued" || j.State == "dispatched" || j.State == "uncertain" && action != "remove" {
				ready = false
				break
			}
			if action == "remove" {
				removal = &j
			}
		}
		if !ready {
			continue
		}
		n := ConnectionDeleteStep{State: deleteWaiting, Retry: len(d.Retries) + 1}
		t.OriginalState, t.Disposition, t.Reason, t.Evidence = original.State, deleteWaiting, "inspecting", ""
		// If the old Remove's outcome is unknown, the only retry is
		// exact reconciliation of that same Remove. Do not select a
		// different specification or clear the in-flight use guard.
		if removal != nil && removal.State == "uncertain" {
			pending, e := s.deletePending(ctx, tx, t, removal.Command.ID)
			if e != nil {
				return out, nil, e
			}
			if pending {
				continue
			}
			t.Reason, n.Removal = "reconciling_removal", step.Removal
		} else if removal != nil && removal.State == "verified" {
			if removal.Receipt == nil || removal.Receipt.Observed != "absent" {
				return out, nil, creationPlanIntegrity()
			}
			t.Disposition, t.Reason, t.Evidence = deleteAbsent, "", removal.Command.ID
		} else {
			f, e := s.retirementFinding(ctx, tx, original)
			if e != nil {
				return out, nil, e
			}
			if f.State == "verified_absent" {
				t.Disposition, t.Reason, t.Evidence = deleteAbsent, "", f.RemovalOperationID
			} else {
				if original.State == "queued" || original.State == "dispatched" ||
					original.State == "uncertain" && original.Command.QuickPairing != nil {
					continue
				}
				except := ""
				if original.State == "uncertain" {
					except, t.Reason = original.Command.ID, "reconciling_creation"
				}
				pending, e := s.deletePending(ctx, tx, t, except)
				if e != nil {
					return out, nil, e
				}
				if pending {
					continue
				}
				resource, current, native, selected, e := deleteCurrentResource(ctx, tx, original)
				if e != nil {
					return out, nil, e
				}
				if !selected || t.NativeIdentity != "" && native != "" && t.NativeIdentity != native {
					continue
				}
				prior, e := deletePriorUse(ctx, tx, sel.WorkflowID, original)
				if e != nil {
					return out, nil, e
				}
				shared, e := connectionRemovalUsed(ctx, tx, sel.WorkflowID, t.Node, resource, false)
				if e != nil {
					return out, nil, e
				}
				if prior || shared {
					// Never hide unresolved original effects behind
					// logical preservation.
					if original.State == "uncertain" {
						continue
					}
					t.Disposition, t.Reason = deletePreserved, "shared_or_reused"
				}
				t.CurrentOperation = current
				if native != "" {
					t.NativeIdentity = native
				}
				_, t.Specification, e = deleteEncoded(resource)
				if e != nil {
					return out, nil, e
				}
			}
		}
		n.State, n.Reason, n.Evidence = t.Disposition, t.Reason, t.Evidence
		out.Targets, next = append(out.Targets, t), append(next, n)
	}
	if len(out.Targets) == 0 {
		return out, nil, diagnostic.Known("creation.delete_retry", "conflict", errors.New("no blocked member has a current retryable selection; refresh progress or resolve its exact retained native evidence"))
	}
	return out, next, nil
}

func (s *Store) confirmDeleteRetry(ctx context.Context, tx pgx.Tx, review ConnectionDeleteReview, actor string, version int, plans []retainedCreationPlan, history CreationWorkflowView) (ConnectionDeleteRecord, error) {
	var zero ConnectionDeleteRecord
	current, next, err := s.prepareDeleteRetry(ctx, tx, review.Selection, actor, plans, history)
	if err != nil {
		return zero, err
	}
	_, want, _ := deleteEncoded(review)
	_, actual, _ := deleteEncoded(current)
	if want != actual {
		return zero, creationConflict("delete_review_changed")
	}
	if err = s.checkHumanRequest(ctx, tx); err != nil {
		return zero, err
	}
	// Only the first retained retry needs the extended reader. Preserve
	// existing 25/26 data and the bound-writer parity.
	if version < 27 {
		if _, err = tx.Exec(ctx, `ALTER TABLE public.controller_identity DROP CONSTRAINT IF EXISTS controller_identity_schema_version_check;
ALTER TABLE public.controller_identity ADD CONSTRAINT controller_identity_schema_version_check CHECK(schema_version BETWEEN 1 AND 28)`); err != nil {
			return zero, err
		}
		target := 27
		if controllerSchemaBound(version) {
			target = 28
		}
		if _, err = tx.Exec(ctx, "UPDATE public.controller_identity SET schema_version=$1 WHERE singleton", target); err != nil {
			return zero, err
		}
	}
	d := *history.Deletion
	attempt := ConnectionDeleteRetry{Review: current, Previous: []ConnectionDeleteStep{}}
	for k, t := range current.Targets {
		i := d.targetIndex(t)
		if i < 0 || d.Steps[i].State != deleteBlocked {
			return zero, creationPlanIntegrity()
		}
		attempt.Previous = append(attempt.Previous, d.Steps[i])
		d.Steps[i] = next[k]
	}
	d.Retries = append(d.Retries, attempt)
	if !d.validDeleteRetries() {
		return zero, creationPlanIntegrity()
	}
	if err = s.saveConnectionDelete(ctx, tx, d); err != nil {
		return zero, err
	}
	return d, tx.Commit(ctx)
}
