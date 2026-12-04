package controller

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

// This internal, explicitly invoked execution consumer owns a single
// logical policy scope. It reuses native preparation, jobs, journal and
// verification. It is not a configured worker or activation surface.
// An owner-authorized configuration generation will call it in future.
type RecoveryRouteRequest struct {
	Policy RecoveryPolicy
	Plan   RoutePlan
}
type recoveryEvidenceReference struct {
	ID, ScopeSHA256 string
	Health          []RecoveryHealthEvidence
	RunIDs          []string
}
type recoveryDecisionReference struct {
	PolicySHA256, DecisionSHA256, Reason string
	SnapshotAt                           time.Time
	Active, Selected                     recoveryEvidenceReference
}
type recoveryRouteAnchor struct {
	ScopeID, PolicyRevision, Epoch, WriterGeneration, PlanID, PlanSHA256 string
	Service                                                              protocol.ProbeObjectRef
	Policy                                                               RecoveryPolicy // exact configuration used to finish admitted effects after reconfiguration
	Decision                                                             recoveryDecisionReference
}
type recoveryRouteSubmission struct {
	PreparationSHA256 string
	Decision          recoveryDecisionReference
	// Nil only for submissions from before causal history baselines.
	EffectHistory []recoveryEffectHistory `json:",omitempty"`
}
type recoveryRouteCompletion struct {
	SelectedID      string
	RunIDs          []string
	EvidenceSHA256  string
	VerifiedAt      time.Time
	SelectionProofs []recoverySelectionProof `json:",omitempty"`
}
type RecoveryRouteAttempt struct {
	Anchor     recoveryRouteAnchor
	Submission *recoveryRouteSubmission `json:",omitempty"`
	Completion *recoveryRouteCompletion `json:",omitempty"`
	Route      RoutePlanView
	State      string
}

func recoveryDigest(v any) string { raw, _ := json.Marshal(v); return protocol.Digest(raw) }
func recoveryCandidate(p RecoveryPolicy, id string) *RecoveryPolicyCandidate {
	for i := range p.Candidates {
		if p.Candidates[i].Path.ID == id {
			return &p.Candidates[i]
		}
	}
	return nil
}
func recoveryDecisionCandidate(d RecoveryDecision, id string) *RecoveryCandidateDecision {
	for i := range d.Candidates {
		if d.Candidates[i].ID == id {
			return &d.Candidates[i]
		}
	}
	return nil
}
func decisionReference(d RecoveryDecision) recoveryDecisionReference {
	ref := func(id string) recoveryEvidenceReference {
		out := recoveryEvidenceReference{ID: id}
		c := recoveryDecisionCandidate(d, id)
		if c == nil {
			return out
		}
		out.ScopeSHA256 = c.Payload.ScopeSHA256
		out.Health = c.Health
		if c.Payload.Evidence != nil {
			for _, s := range c.Payload.Evidence.Samples {
				out.RunIDs = append(out.RunIDs, s.RunID)
			}
		}
		return out
	}
	return recoveryDecisionReference{PolicySHA256: d.PolicySHA256, DecisionSHA256: recoveryDigest(d), Reason: d.Reason, SnapshotAt: d.AsOf, Active: ref(d.ActiveID), Selected: ref(d.SelectedID)}
}
func recoveryRouteDependency(node, epoch string, r protocol.Resource, fence int64) protocol.ProbeDependency {
	return protocol.ProbeDependency{Node: node, Epoch: epoch, Resource: r.Key(), Fence: fence, SpecSHA256: recoveryDigest(r)}
}
func recoveryRouteEndpoint(d protocol.PathDirection, n, peer string, r protocol.Resource) bool {
	return d.Service == nil && d.Sender.Node == n && d.Receiver.Node == peer && d.Sender.Address == r.Route.Source && d.Receiver.Address == r.Route.Destination && d.Sender.Interface != ""
}

// A plan must cover exactly the directions whose selected native binding
// changes. The native adapter owns its supported one/reciprocal directions;
// unchanged directions may remain part of a reciprocal candidate.
func bindRecoveryPlan(p RecoveryPolicy, d RecoveryDecision, plan RoutePlan) error {
	active, selected := recoveryCandidate(p, d.ActiveID), recoveryCandidate(p, d.SelectedID)
	if d.State != "candidate_selected_for_review" || active == nil || selected == nil || active.Path.ID == selected.Path.ID {
		return routePlanConflict("recovery.decision.unqualified")
	}
	a, b := active.Path.Expected, selected.Path.Expected
	if len(a.Directions) != len(b.Directions) {
		return routePlanConflict("recovery.direction.membership")
	}
	used := map[string]bool{}
	for _, next := range b.Directions {
		prev := recoveryDirection(a, next.Direction)
		if prev == nil {
			return routePlanConflict("recovery.direction.missing")
		}
		var direction *RoutePlanDirection
		for i := range plan.Directions {
			v := &plan.Directions[i]
			if recoveryRouteEndpoint(next, v.Node, v.PeerNode, v.Primary) {
				direction = v
				break
			}
		}
		if direction == nil {
			if recoveryDigest(*prev) != recoveryDigest(next) {
				return routePlanConflict("recovery.direction.not_covered")
			}
			continue
		}
		v := direction
		if used[v.Node] || !recoveryRouteEndpoint(*prev, v.Node, v.PeerNode, v.Primary) || prev.Sender.Interface == next.Sender.Interface {
			return routePlanConflict("recovery.direction.binding")
		}
		used[v.Node] = true
		target := recoveryRouteDependency(v.Node, d.Epoch, v.Primary, v.Fence)
		guard := recoveryRouteDependency(v.Node, d.Epoch, v.Standby, v.StandbyFence)
		switch v.Mode {
		case "withdraw":
			if !slices.Contains(prev.Sender.Dependencies, target) || !slices.Contains(next.Sender.Dependencies, guard) {
				return routePlanConflict("recovery.direction.route_dependency")
			}
		case "restore":
			// A withdrawn slot cannot qualify as a current present dependency.
			// Independent positively measured target-link evidence may qualify
			// the selected path before restoration; never invent it from FIB.
			link := false
			for _, dep := range next.Sender.Dependencies {
				if dep.Node == v.Node && dep.Epoch == d.Epoch && dep.Resource == v.Primary.Route.Attachment().Key() {
					link = true
				}
			}
			if !slices.Contains(prev.Sender.Dependencies, guard) || !link {
				return routePlanConflict("recovery.direction.restore_dependency")
			}
		default:
			return routePlanConflict("recovery.direction.mode")
		}
	}
	if len(used) != len(plan.Directions) {
		return routePlanConflict("recovery.direction.unrelated")
	}
	return nil
}

// Check actual attachment identity against the independently correlated
// sender's before/after observations, not just a claimed interface name.
func recoveryRunAttachment(run PathRunView, dir string, expected *protocol.PathInterfaceObservation) bool {
	if expected == nil {
		return false
	}
	for _, c := range run.Children {
		t := c.Command.Path
		if t == nil || t.Role != "sender" || t.Direction.Direction != dir {
			continue
		}
		if c.Receipt == nil || c.Receipt.PathResult == nil {
			return false
		}
		native := c.Receipt.PathResult.Native
		return native != nil && native.InterfaceState(t.Endpoint()) == "observed_at_boundaries" && protocol.SameRouteAttachment(native.Before, expected) && protocol.SameRouteAttachment(native.After, expected)
	}
	return false
}
func recoveryPreparedAttachment(plan RoutePlanView, node string) *protocol.PathInterfaceObservation {
	for _, j := range plan.Preparation {
		if j.Command.Node == node && j.Receipt != nil && j.Receipt.RouteTransition != nil {
			if j.Command.RouteTransition.Mode == "restore" {
				return j.Receipt.RouteTransition.TargetAttachment
			}
			return j.Receipt.RouteTransition.GuardAttachment
		}
	}
	return nil
}
func (s *Store) verifyRecoveryPreparedPayload(ctx context.Context, tx pgx.Tx, p RecoveryPolicy, d RecoveryDecision, v RoutePlanView) error {
	if err := bindRecoveryPlan(p, d, v.Plan); err != nil {
		return err
	}
	active, selected := recoveryCandidate(p, d.ActiveID), recoveryCandidate(p, d.SelectedID)
	evidence := recoveryDecisionCandidate(d, d.SelectedID)
	if evidence == nil || evidence.Payload.State != "payload_qualified" || evidence.Payload.Evidence == nil {
		return routePlanConflict("recovery.payload.unqualified")
	}
	for _, j := range v.Preparation {
		if j.State != "verified" || j.Receipt == nil || j.Receipt.RouteTransition == nil {
			return routePlanConflict("recovery.preparation.unqualified")
		}
		r, t := j.Receipt.RouteTransition, j.Command.RouteTransition
		attachment := recoveryPreparedAttachment(v, j.Command.Node)
		if attachment == nil {
			return routePlanConflict("recovery.attachment.missing")
		}
		var direction *protocol.PathDirection
		for i := range selected.Path.Expected.Directions {
			candidate := &selected.Path.Expected.Directions[i]
			if recoveryRouteEndpoint(*candidate, j.Command.Node, t.PeerNode, j.Command.Resource) {
				direction = candidate
				break
			}
		}
		if direction == nil || direction.Sender.Interface != attachment.Name {
			return routePlanConflict("recovery.attachment.selected_mismatch")
		}
		prev := recoveryDirection(active.Path.Expected, direction.Direction)
		previous := r.TargetAttachment
		if t.Mode == "restore" {
			previous = r.GuardAttachment
		}
		if previous != nil && prev.Sender.Interface != previous.Name {
			return routePlanConflict("recovery.attachment.active_mismatch")
		}
		for _, sample := range evidence.Payload.Evidence.Samples {
			run, err := s.readPathRun(ctx, tx, sample.RunID)
			if err != nil {
				return err
			}
			if !recoveryRunAttachment(run, direction.Direction, attachment) {
				return routePlanConflict("recovery.attachment.payload_mismatch")
			}
		}
	}
	return nil
}
func (s *Store) recoveryRouteTx(ctx context.Context, scope string) (pgx.Tx, time.Time, error) {
	return s.recoveryRouteTxWithIsolation(ctx, scope, pgx.Serializable)
}

func (s *Store) recoveryRouteTxWithIsolation(ctx context.Context, scope string, isolation pgx.TxIsoLevel) (pgx.Tx, time.Time, error) {
	tx, err := s.db.BeginTx(ctx, pgx.TxOptions{IsoLevel: isolation})
	if err != nil {
		return nil, time.Time{}, err
	}
	fail := func(e error) (pgx.Tx, time.Time, error) { _ = tx.Rollback(ctx); return nil, time.Time{}, e }
	if _, err = tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1,0))", "nodrix:recovery-scope:"+scope); err != nil {
		return fail(err)
	}
	if err = requireDurableCommit(ctx, tx); err != nil {
		return fail(err)
	}
	var at time.Time
	var writer string
	if err = tx.QueryRow(ctx, "SELECT clock_timestamp(),writer_generation FROM controller_identity WHERE singleton FOR SHARE").Scan(&at, &writer); err != nil {
		return fail(err)
	}
	if writer != s.writerGeneration {
		return fail(routePlanConflict("recovery.writer"))
	}
	return tx, at, nil
}
func (s *Store) readRecoveryRouteAttempt(ctx context.Context, tx pgx.Tx, scope string) (RecoveryRouteAttempt, error) {
	var v RecoveryRouteAttempt
	var a, b, c []byte
	var id string
	err := tx.QueryRow(ctx, `SELECT id,recovery_attempt,recovery_submission,recovery_completion FROM jobs WHERE recovery_attempt IS NOT NULL AND recovery_attempt->>'ScopeID'=$1 ORDER BY seq DESC LIMIT 1`, scope).Scan(&id, &a, &b, &c)
	if err != nil {
		return v, err
	}
	if json.Unmarshal(a, &v.Anchor) != nil || v.Anchor.ScopeID != scope || !protocol.ValidID(v.Anchor.PlanID) || v.Anchor.Policy.validate() != nil || v.Anchor.Policy.ID != scope || v.Anchor.Policy.Revision != v.Anchor.PolicyRevision || v.Anchor.Policy.Service != v.Anchor.Service || recoveryDigest(v.Anchor.Policy) != v.Anchor.Decision.PolicySHA256 || v.Anchor.Policy.ActiveID != v.Anchor.Decision.Active.ID {
		return v, errors.New("invalid retained recovery decision anchor")
	}
	v.Route, err = s.readRoutePlan(ctx, tx, v.Anchor.PlanID)
	if err != nil {
		return v, err
	}
	plain := v.Route.Plan
	plain.RecoverySHA256 = ""
	if len(v.Route.Preparation) == 0 || v.Route.Preparation[0].Command.ID != id || v.Route.Plan.RecoverySHA256 != recoveryDigest(v.Anchor) || plain.digest() != v.Anchor.PlanSHA256 || v.Route.Preparation[0].Command.Actor != "recovery:"+scope || v.Route.Preparation[0].Command.Epoch != v.Anchor.Epoch || v.Route.Preparation[0].Command.WriterGeneration != v.Anchor.WriterGeneration {
		return v, errors.New("retained recovery plan identity mismatch")
	}
	if len(b) > 0 {
		v.Submission = &recoveryRouteSubmission{}
		if json.Unmarshal(b, v.Submission) != nil || v.Submission.PreparationSHA256 != v.Route.PreparationSHA256 || v.Submission.Decision.PolicySHA256 != v.Anchor.Decision.PolicySHA256 || v.Submission.Decision.Selected.ID != v.Anchor.Decision.Selected.ID || v.Submission.Decision.Active.ID != v.Anchor.Decision.Active.ID {
			return v, errors.New("invalid retained recovery submission")
		}
	}
	if (v.Submission != nil) != (len(v.Route.Effects) > 0) {
		return v, errors.New("recovery submission and admitted effects disagree")
	}
	if v.Submission != nil && !validRecoveryEffectHistory(v.Submission.EffectHistory, v.Route.Effects) {
		return v, errors.New("invalid retained recovery effect history baseline")
	}
	if len(c) > 0 {
		v.Completion = &recoveryRouteCompletion{}
		if json.Unmarshal(c, v.Completion) != nil || v.Submission == nil || v.Completion.SelectedID != v.Anchor.Decision.Selected.ID || !protocol.ValidDigest(v.Completion.EvidenceSHA256) || len(v.Completion.RunIDs) == 0 || v.Completion.VerifiedAt.IsZero() {
			return v, errors.New("invalid retained recovery completion")
		}
	}
	switch {
	case v.Route.WriterState != "current":
		v.State = "historical_writer"
	case v.Completion != nil:
		v.State = "payload_verified"
	case v.Submission != nil:
		v.State = "awaiting_effect_resolution_and_payload"
	case v.Route.CancellationRequested:
		v.State = "retired_without_effect"
	default:
		v.State = v.Route.State
	}
	return v, nil
}
func (s *Store) ReadRecoveryRouteAttempt(ctx context.Context, scope string) (RecoveryRouteAttempt, error) {
	if !protocol.ValidID(scope) {
		return RecoveryRouteAttempt{}, routePlanConflict("recovery.scope")
	}
	tx, _, err := beginBrowse(ctx, s)
	if err != nil {
		return RecoveryRouteAttempt{}, err
	}
	defer tx.Rollback(ctx)
	return s.readRecoveryRouteAttempt(ctx, tx, scope)
}

// Admission of the read-only native preparation and the selected decision
// is atomic. A lost response is recovered by reading the same scope/plan.
// New attempts cannot discard an unfinished admitted effect.
// Only automatic recovery consumers contend for decision ownership beyond
// local effect resolution. Explicit manual operations remain available for
// operator reconciliation. The native destination, not a policy label,
// defines the overlap. An unrelated path or a retired unsubmitted plan
// cannot block another scope. Serializable admission and existing sorted
// node writer locks prevent concurrent conflicting automatic preparations.
func (s *Store) checkRecoveryScopeOverlap(ctx context.Context, tx pgx.Tx, scope string, plan RoutePlan) error {
	for _, d := range plan.Directions {
		var other string
		err := tx.QueryRow(ctx, `SELECT a.recovery_attempt->>'ScopeID' FROM jobs j JOIN jobs a ON a.recovery_attempt->>'PlanID'=j.command->'route_transition'->>'plan_id'
 WHERE j.node=$1 AND j.command->>'action' IN ('route_prepare','route_switch') AND j.command->>'action'='route_prepare' AND j.command->'resource'->'route'->>'destination'=$2 AND coalesce(j.command->>'writer_generation','')=$3
 AND a.recovery_attempt IS NOT NULL AND a.recovery_completion IS NULL AND a.recovery_attempt->>'ScopeID'<>$4
 AND (NOT a.cancel_requested OR a.recovery_submission IS NOT NULL) LIMIT 1`, d.Node, d.Primary.Route.Destination, s.writerGeneration, scope).Scan(&other)
		if errors.Is(err, pgx.ErrNoRows) {
			continue
		}
		if err != nil {
			return err
		}
		return routePlanConflict("recovery.scope.overlapping_attempt")
	}
	return nil
}

func (s *Store) PrepareRecoveryRoute(ctx context.Context, in RecoveryRouteRequest) (RecoveryRouteAttempt, error) {
	p := in.Policy
	if err := p.validate(); err != nil {
		return RecoveryRouteAttempt{}, err
	}
	plan, err := in.Plan.normalized()
	if err != nil || plan.RecoverySHA256 != "" {
		return RecoveryRouteAttempt{}, routePlanConflict("recovery.plan.invalid")
	}
	tx, at, err := s.recoveryRouteTx(ctx, p.ID)
	if err != nil {
		return RecoveryRouteAttempt{}, err
	}
	defer tx.Rollback(ctx)
	previous, err := s.readRecoveryRouteAttempt(ctx, tx, p.ID)
	if err == nil {
		if previous.Anchor.PlanID == plan.ID {
			if previous.Anchor.Decision.PolicySHA256 != recoveryDigest(p) || previous.Anchor.PlanSHA256 != plan.digest() {
				return previous, routePlanConflict("recovery.plan.replay_changed")
			}
			return previous, tx.Commit(ctx)
		}
		if previous.State == "historical_writer" || previous.State != "payload_verified" && previous.State != "retired_without_effect" {
			return previous, routePlanConflict("recovery.previous_attempt_unresolved")
		}
		activeID := previous.Anchor.Decision.Active.ID
		if previous.Completion != nil {
			activeID = previous.Completion.SelectedID
		}
		if previous.Anchor.Service.ID != p.Service.ID || activeID != p.ActiveID {
			return previous, routePlanConflict("recovery.active_binding_changed")
		}
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return previous, err
	}
	if err = s.checkRecoveryScopeOverlap(ctx, tx, p.ID, plan); err != nil {
		return previous, err
	}
	decision, err := s.evaluateRecoveryPolicyTx(ctx, tx, at, p)
	if err != nil {
		return previous, err
	}
	if err = bindRecoveryPlan(p, decision, plan); err != nil {
		return previous, err
	}
	anchor := recoveryRouteAnchor{ScopeID: p.ID, PolicyRevision: p.Revision, Epoch: s.epoch, WriterGeneration: s.writerGeneration, PlanID: plan.ID, PlanSHA256: plan.digest(), Service: p.Service, Policy: p, Decision: decisionReference(decision)}
	plan.RecoverySHA256 = recoveryDigest(anchor)
	if err = s.prepareRoutePlanTx(ctx, tx, plan, "recovery:"+p.ID); err != nil {
		return previous, err
	}
	raw, _ := json.Marshal(anchor)
	tag, err := tx.Exec(ctx, "UPDATE jobs SET recovery_attempt=$2 WHERE id=$1 AND recovery_attempt IS NULL", routePlanOperationID(plan.ID, plan.Directions[0].Node, protocol.RoutePrepareAction), raw)
	if err != nil {
		return previous, err
	}
	if tag.RowsAffected() != 1 {
		return previous, routePlanConflict("recovery.anchor.admission")
	}
	v, err := s.readRecoveryRouteAttempt(ctx, tx, p.ID)
	if err != nil {
		return v, err
	}
	return v, tx.Commit(ctx)
}

// Re-evaluate current evidence and exact selected attachment under the
// existing plan transaction before admitting effects. Replays never
// manufacture a second effect, even after policy pause or lost ACK.
func (s *Store) SubmitRecoveryRoute(ctx context.Context, p RecoveryPolicy, planID string) (RecoveryRouteAttempt, error) {
	if err := p.validate(); err != nil {
		return RecoveryRouteAttempt{}, err
	}
	tx, at, err := s.recoveryRouteTx(ctx, p.ID)
	if err != nil {
		return RecoveryRouteAttempt{}, err
	}
	defer tx.Rollback(ctx)
	v, err := s.readRecoveryRouteAttempt(ctx, tx, p.ID)
	if err != nil {
		return v, err
	}
	if v.Anchor.PlanID != planID || v.Anchor.Decision.PolicySHA256 != recoveryDigest(p) || v.Route.WriterState != "current" {
		return v, routePlanConflict("recovery.submission.identity")
	}
	if v.Submission != nil {
		return v, tx.Commit(ctx)
	}
	if v.Route.State != "prepared" || v.Route.CancellationRequested {
		return v, routePlanConflict("recovery.preparation.not_ready")
	}
	decision, err := s.evaluateRecoveryPolicyTx(ctx, tx, at, p)
	if err != nil {
		return v, err
	}
	if decision.SelectedID != v.Anchor.Decision.Selected.ID || decision.ActiveID != v.Anchor.Decision.Active.ID {
		return v, routePlanConflict("recovery.decision.changed")
	}
	if err = s.verifyRecoveryPreparedPayload(ctx, tx, p, decision, v.Route); err != nil {
		return v, err
	}
	if err = s.checkRecoveryScopeOverlap(ctx, tx, p.ID, v.Route.Plan); err != nil {
		return v, err
	}
	if err = s.submitRoutePlanTx(ctx, tx, RoutePlanSubmission{ID: planID, PreparationSHA256: v.Route.PreparationSHA256}, "recovery:"+p.ID, v.Route.Plan.RecoverySHA256); err != nil {
		return v, err
	}
	// The existing submission transaction holds the sorted node
	// writer locks and includes the exact newly admitted effects.
	// Take the history baseline before releasing those locks. Even
	// an earlier snapshot conservatively treats later-known changes
	// as superseding evidence; no wall-clock ordering is assumed.
	admitted, err := s.readRoutePlan(ctx, tx, planID)
	if err != nil {
		return v, err
	}
	sub := recoveryRouteSubmission{PreparationSHA256: v.Route.PreparationSHA256, Decision: decisionReference(decision)}
	for _, effect := range admitted.Effects {
		history, _, e := readRecoveryEffectHistory(ctx, tx, effect)
		if e != nil {
			return v, e
		}
		sub.EffectHistory = append(sub.EffectHistory, history)
	}
	if len(sub.EffectHistory) == 0 {
		return v, routePlanConflict("recovery.submission.effect_history")
	}
	raw, _ := json.Marshal(sub)
	tag, err := tx.Exec(ctx, "UPDATE jobs SET recovery_submission=$2 WHERE id=$1 AND recovery_submission IS NULL", v.Route.Preparation[0].Command.ID, raw)
	if err != nil {
		return v, err
	}
	if tag.RowsAffected() != 1 {
		return v, routePlanConflict("recovery.submission.admission")
	}
	v, err = s.readRecoveryRouteAttempt(ctx, tx, p.ID)
	if err != nil {
		return v, err
	}
	return v, tx.Commit(ctx)
}

// Only independently correlated, fresh post-effect payload can advance
// the durable active binding. Verified local effects without that evidence
// remain unresolved at the service-selection level.
func (s *Store) CompleteRecoveryRoute(ctx context.Context, scope, planID string, runIDs []string) (RecoveryRouteAttempt, error) {
	if !protocol.ValidID(scope) {
		return RecoveryRouteAttempt{}, routePlanConflict("recovery.scope")
	}
	// Lock the existing node writers before taking the current effect
	// snapshot. A serializable snapshot taken before a contended row
	// lock can miss an admission which committed while we waited.
	tx, at, err := s.recoveryRouteTxWithIsolation(ctx, scope, pgx.ReadCommitted)
	if err != nil {
		return RecoveryRouteAttempt{}, err
	}
	defer tx.Rollback(ctx)
	v, err := s.readRecoveryRouteAttempt(ctx, tx, scope)
	if err != nil {
		return v, err
	}
	if v.Anchor.PlanID != planID || v.Route.WriterState != "current" || v.Submission == nil {
		return v, routePlanConflict("recovery.completion.identity")
	}
	if v.Completion != nil {
		if !slices.Equal(v.Completion.RunIDs, runIDs) {
			return v, routePlanConflict("recovery.completion.replay_changed")
		}
		return v, tx.Commit(ctx)
	}
	// Finish already admitted effects against the retained configuration,
	// never grant a new effect from an archived configuration.
	p := v.Anchor.Policy
	selected := recoveryCandidate(p, v.Anchor.Decision.Selected.ID)
	if selected == nil {
		return v, routePlanConflict("recovery.completion.candidate")
	}
	// The selected workload endpoints own all of their dependencies.
	// Serialize only this short verification/commit with existing managed
	// node admission/receipt transactions, not the manual effects themselves.
	locked := map[string]bool{}
	for _, d := range selected.Path.Expected.Directions {
		locked[d.Sender.Node], locked[d.Receiver.Node] = true, true
	}
	var nodes []string
	for node := range locked {
		nodes = append(nodes, node)
	}
	slices.Sort(nodes)
	for _, node := range nodes {
		if err = s.lockActiveNode(ctx, tx, node); err != nil {
			return v, err
		}
	}
	v, err = s.readRecoveryRouteAttempt(ctx, tx, scope)
	if err != nil {
		return v, err
	}
	if v.Route.State != "local_selection_verified" || v.Route.EffectResolution != "resolved" {
		return v, routePlanConflict("recovery.completion.payload")
	}
	if err = tx.QueryRow(ctx, "SELECT clock_timestamp()").Scan(&at); err != nil {
		return v, err
	}
	selection, err := s.recoverySelectionBoundary(ctx, tx, at, v)
	if err != nil {
		return v, err
	}
	if selection.checkpointChanged {
		// A known superseding effect is not resolved merely by another
		// bound payload. Commit only the no-effect evidence checkpoint.
		// Fresh native observation and a new selected run may now qualify.
		if err = tx.Commit(ctx); err != nil {
			return v, err
		}
		return v, routePlanConflict("recovery.completion.selection_recheck_required")
	}
	expected := selected.Path.Expected
	expected.Directions = slices.Clone(expected.Directions)
	for _, j := range v.Route.Effects {
		c, t := j.Command, j.Command.RouteTransition
		resource, fence := c.Resource, c.Fence
		if c.RemovesResource() {
			resource, fence = t.Guard, t.GuardFence
		}
		for i := range expected.Directions {
			d := &expected.Directions[i]
			if recoveryRouteEndpoint(*d, c.Node, t.PeerNode, resource) {
				dep := recoveryRouteDependency(c.Node, s.epoch, resource, fence)
				if !slices.Contains(d.Sender.Dependencies, dep) {
					d.Sender.Dependencies = append(slices.Clone(d.Sender.Dependencies), dep)
				}
			}
		}
	}
	q := RecoveryPathEvidenceQuery{Candidates: []RecoveryPathSelection{{ID: selected.Path.ID, Expected: expected, RunIDs: runIDs}}, MaxAge: p.MaxAge, MinimumSamples: p.MinimumSamples, Constraints: p.Constraints}
	if err = q.validate(); err != nil {
		return v, err
	}
	reads := map[string]pathRankingRead{}
	for _, id := range runIDs {
		verified, e := s.readRoutePlanVerification(ctx, tx, planID, id)
		if e != nil {
			return v, e
		}
		if verified.PayloadState != "selected_direction_payload_observed" || verified.Verification == nil {
			return v, routePlanConflict("recovery.completion.payload")
		}
		run := *verified.Verification
		if err = selection.checkRun(ctx, tx, run); err != nil {
			return v, err
		}
		for _, j := range v.Route.Effects {
			c, t := j.Command, j.Command.RouteTransition
			for _, d := range expected.Directions {
				if recoveryRouteEndpoint(d, c.Node, t.PeerNode, c.Resource) && !recoveryRunAttachment(run, d.Direction, recoveryPreparedAttachment(v.Route, c.Node)) {
					return v, routePlanConflict("recovery.completion.attachment")
				}
			}
		}
		scope, e := s.pathRankingRetainedScope(ctx, tx, run, map[string]bool{}, map[protocol.ProbeDependency]bool{})
		if e != nil {
			return v, e
		}
		reads[id] = pathRankingRead{View: run, Scope: scope}
	}
	result := assessRecoveryPaths(q, reads, at, s.epoch, s.writerGeneration)
	if result.Candidates[0].State != "payload_qualified" {
		return v, routePlanConflict("recovery.completion.quality")
	}
	complete := recoveryRouteCompletion{SelectedID: selected.Path.ID, RunIDs: slices.Clone(runIDs), EvidenceSHA256: recoveryDigest(result), VerifiedAt: at, SelectionProofs: selection.proofs}
	if len(selection.proofs) != 0 {
		complete.EvidenceSHA256 = recoveryDigest(struct {
			PayloadSHA256 string
			Selection     []recoverySelectionProof
		}{complete.EvidenceSHA256, selection.proofs})
	}
	raw, _ := json.Marshal(complete)
	tag, err := tx.Exec(ctx, "UPDATE jobs SET recovery_completion=$2 WHERE id=$1 AND recovery_completion IS NULL", v.Route.Preparation[0].Command.ID, raw)
	if err != nil {
		return v, err
	}
	if tag.RowsAffected() != 1 {
		return v, routePlanConflict("recovery.completion.commit")
	}
	v, err = s.readRecoveryRouteAttempt(ctx, tx, scope)
	if err != nil {
		return v, err
	}
	return v, tx.Commit(ctx)
}
