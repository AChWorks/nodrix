package controller

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

// The first native transition consumer represents one logical direction
// or a reciprocal two-node pair. It is not a topology/standby count limit.
// Additional candidate slots may remain staged; never replace/flush them.
type RoutePlanDirection struct {
	Node         string            `json:"node"`
	PeerNode     string            `json:"peer_node"`
	Fence        int64             `json:"fence"`
	Primary      protocol.Resource `json:"primary"`
	Standby      protocol.Resource `json:"standby"`
	StandbyFence int64             `json:"standby_fence"`
	Mode         string            `json:"mode"`
}
type RoutePlan struct {
	ID             string               `json:"id"`
	RecoverySHA256 string               `json:"recovery_sha256,omitempty"`
	Directions     []RoutePlanDirection `json:"directions"`
}

func (p RoutePlan) normalized() (RoutePlan, error) {
	if !protocol.ValidID(p.ID) || (p.RecoverySHA256 != "" && !protocol.ValidDigest(p.RecoverySHA256)) || len(p.Directions) == 0 || len(p.Directions) > 2 {
		return p, errors.New("select one direction or a reciprocal native pair")
	}
	p.Directions = slices.Clone(p.Directions)
	slices.SortFunc(p.Directions, func(a, b RoutePlanDirection) int { return strings.Compare(a.Node, b.Node) })
	for _, d := range p.Directions {
		t := protocol.RouteTransition{Mode: d.Mode, Guard: d.Standby, GuardFence: d.StandbyFence}
		if !protocol.ValidID(d.Node) || !protocol.ValidID(d.PeerNode) || d.Node == d.PeerNode || d.Fence < 0 || t.Validate(d.Primary, protocol.RoutePrepareAction) != nil {
			return p, errors.New("invalid exact route direction")
		}
	}
	if len(p.Directions) == 2 {
		a, b := p.Directions[0], p.Directions[1]
		if a.Node != b.PeerNode || b.Node != a.PeerNode || a.Primary.Route.Source != b.Primary.Route.Destination || b.Primary.Route.Source != a.Primary.Route.Destination {
			return p, errors.New("selected pair must identify reciprocal logical endpoints")
		}
	}
	return p, nil
}
func (p RoutePlan) digest() string { raw, _ := json.Marshal(p); return protocol.Digest(raw) }
func routePlanOperationID(id, node, action string) string {
	return "route-" + protocol.Digest([]byte(id+":"+node+":"+action))
}
func (s *Store) routePlanCommands(p RoutePlan, actor string) []protocol.Command {
	var out []protocol.Command
	for _, d := range p.Directions {
		t := protocol.RouteTransition{Mode: d.Mode, Guard: d.Standby, GuardFence: d.StandbyFence, PlanID: p.ID, PlanSHA256: p.digest(), RecoverySHA256: p.RecoverySHA256, PeerNode: d.PeerNode}
		out = append(out, protocol.Command{Version: protocol.Version, ID: routePlanOperationID(p.ID, d.Node, protocol.RoutePrepareAction), Node: d.Node, Epoch: s.epoch, WriterGeneration: s.writerGeneration, Actor: actor, Fence: d.Fence, Resource: d.Primary, Action: protocol.RoutePrepareAction, RouteTransition: &t})
	}
	return out
}

type RoutePlanChild struct {
	Job
	FinishedAt *time.Time `json:"finished_at,omitempty"`
}
type RoutePlanView struct {
	IntentState           string           `json:"current_retained_intent"`
	Limitations           []string         `json:"limitations"`
	Plan                  RoutePlan        `json:"plan"`
	Preparation           []RoutePlanChild `json:"preparation"`
	Effects               []RoutePlanChild `json:"effects"`
	PreparationSHA256     string           `json:"preparation_sha256,omitempty"`
	State                 string           `json:"state"`
	WriterState           string           `json:"writer_state"`
	PayloadState          string           `json:"payload_state"`
	Verification          *PathRunView     `json:"verification,omitempty"`
	CancellationRequested bool             `json:"cancellation_requested"`
	EffectResolution      string           `json:"effect_resolution"`
}
type RoutePlanSubmission struct {
	ID                string `json:"id"`
	PreparationSHA256 string `json:"preparation_sha256"`
}

func routePlanConflict(stage string) error { return diagnostic.Known(stage, "conflict", ErrConflict) }
func (s *Store) PrepareRoutePlan(ctx context.Context, p RoutePlan, actor string) error {
	if p.RecoverySHA256 != "" {
		return routePlanConflict("route.plan.recovery_requires_policy")
	}
	p, err := p.normalized()
	if err != nil {
		return diagnostic.Known("route.plan.validate", "validation", err)
	}
	tx, err := s.beginEffect(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if err = s.prepareRoutePlanTx(ctx, tx, p, actor); err != nil {
		return err
	}
	if err = s.checkHumanRequest(ctx, tx); err != nil {
		return err
	}
	return tx.Commit(ctx)
}
func (s *Store) prepareRoutePlanTx(ctx context.Context, tx pgx.Tx, p RoutePlan, actor string) error {
	if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1,0))", "nodrix:route-plan:"+p.ID); err != nil {
		return err
	}
	old, err := s.readRoutePlan(ctx, tx, p.ID)
	if err == nil {
		if old.Plan.digest() != p.digest() || old.WriterState != "current" || old.Preparation[0].Command.Actor != actor {
			return routePlanConflict("route.plan.replay")
		}
		return nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	for _, c := range s.routePlanCommands(p, actor) {
		if c.Validate() != nil {
			return routePlanConflict("route.plan.command")
		}
		if err = s.lockActiveNode(ctx, tx, c.Node); err != nil {
			return err
		}
		raw, _ := json.Marshal(c)
		if err = s.enqueueCommandTx(ctx, tx, c, raw); err != nil {
			return err
		}
	}
	return nil
}

// Read both phases from one snapshot. Group identity and membership are
// derived from immutable child commands, never inferred from job counts.
func (s *Store) readRoutePlan(ctx context.Context, tx pgx.Tx, id string) (RoutePlanView, error) {
	out := RoutePlanView{Plan: RoutePlan{ID: id}, State: "preparing", WriterState: "current", PayloadState: "unmeasured", EffectResolution: "not_admitted", IntentState: "not_checked", Limitations: []string{"native FIB evidence is scoped to the observed local source/UID, not current liveness or arbitrary flows", "payload verification is a selected historical workload, not uninterrupted traversal, independent failure domains or session survival", "admission is atomic in Controller; effects across nodes are not atomic; explicitly reconcile partial or unknown outcomes"}, Preparation: []RoutePlanChild{}, Effects: []RoutePlanChild{}}
	if !protocol.ValidID(id) {
		return out, diagnostic.Known("route.plan.read", "validation", errors.New("valid route plan ID required"))
	}
	rows, err := tx.Query(ctx, `SELECT command,state,receipt,cancel_requested,finished_at FROM jobs WHERE command->>'action' IN ('route_prepare','route_switch') AND command->'route_transition'->>'plan_id'=$1 ORDER BY node,seq`, id)
	if err != nil {
		return out, err
	}
	defer rows.Close()
	for rows.Next() {
		var j RoutePlanChild
		var raw []byte
		if err = rows.Scan(&j.Command, &j.State, &raw, &j.CancelRequested, &j.FinishedAt); err != nil {
			return out, err
		}
		c := j.Command
		if c.Validate() != nil || !c.IsRouteTransition() || c.RouteTransition.PlanID != id || c.ID != routePlanOperationID(id, c.Node, c.Action) {
			return out, errors.New("retained route plan child identity invalid")
		}
		if len(raw) > 0 {
			j.Receipt = &protocol.Receipt{}
			if json.Unmarshal(raw, j.Receipt) != nil || j.Receipt.State != j.State || j.Receipt.ValidateFor(c, "remote") != nil {
				return out, errors.New("retained route plan receipt invalid")
			}
		} else if j.State != "queued" && j.State != "dispatched" {
			return out, errors.New("retained terminal route plan receipt missing")
		}
		if c.Epoch != s.epoch || c.WriterGeneration != s.writerGeneration {
			out.WriterState = "historical"
		}
		if c.Action == protocol.RoutePrepareAction {
			t := c.RouteTransition
			if len(out.Preparation) == 0 {
				out.Plan.RecoverySHA256 = t.RecoverySHA256
			} else if out.Plan.RecoverySHA256 != t.RecoverySHA256 {
				return out, errors.New("retained recovery decision identity differs across peers")
			}
			out.Plan.Directions = append(out.Plan.Directions, RoutePlanDirection{Node: c.Node, PeerNode: t.PeerNode, Fence: c.Fence, Primary: c.Resource, Standby: t.Guard, StandbyFence: t.GuardFence, Mode: t.Mode})
			out.Preparation = append(out.Preparation, j)
		} else {
			out.Effects = append(out.Effects, j)
		}
	}
	if err = rows.Err(); err != nil {
		return out, err
	}
	rows.Close()
	if len(out.Preparation) == 0 {
		if len(out.Effects) != 0 {
			return out, errors.New("route plan missing preparation")
		}
		return out, pgx.ErrNoRows
	}
	p, err := out.Plan.normalized()
	if err != nil {
		return out, err
	}
	out.Plan = p
	fp := p.digest()
	var actor, epoch, writer string
	prepared := true
	prepFailed := false
	for i, j := range out.Preparation {
		c := j.Command
		out.CancellationRequested = out.CancellationRequested || j.CancelRequested
		if i == 0 {
			actor, epoch, writer = c.Actor, c.Epoch, c.WriterGeneration
		}
		if c.Actor != actor || c.Epoch != epoch || c.WriterGeneration != writer || c.RouteTransition.PlanSHA256 != fp {
			return out, errors.New("retained route plan membership changed")
		}
		prepared = prepared && j.State == "verified"
		prepFailed = prepFailed || j.State == "rejected" || j.State == "uncertain"
	}
	if prepFailed {
		out.State = "preparation_failed"
	}
	if prepared {
		immutable := slices.Clone(out.Preparation)
		for i := range immutable {
			immutable[i].CancelRequested = false
		}
		raw, _ := json.Marshal(immutable)
		out.PreparationSHA256 = protocol.Digest(raw)
		out.State = "prepared"
	}
	if len(out.Effects) == 0 {
		return out, nil
	}
	if !prepared || len(out.Effects) != len(out.Preparation) {
		return out, errors.New("incomplete coordinated effect admission")
	}
	all, local, failed, pending, uncertain := true, true, false, false, false
	for i, j := range out.Effects {
		p := out.Preparation[i]
		if !protocol.MatchRoutePreparation(j.Command, p.Command, *p.Receipt, "remote") {
			return out, errors.New("retained effect does not match exact preparation")
		}
		all = all && j.State == "verified"
		local = local && j.State == "verified" && j.Receipt != nil && j.Receipt.RouteTransition != nil && j.Receipt.RouteTransition.Selected != "unverified"
		failed = failed || j.State == "rejected" || j.State == "uncertain"
		pending = pending || j.State == "queued" || j.State == "dispatched"
		uncertain = uncertain || j.State == "uncertain"
	}
	out.State = "switching"
	switch {
	case pending && uncertain:
		out.EffectResolution = "pending_and_uncertain"
	case pending:
		out.EffectResolution = "pending"
	case uncertain:
		out.EffectResolution = "uncertain"
	default:
		out.EffectResolution = "resolved"
	}
	if failed {
		out.State = "partial_or_failed"
	}
	if all {
		out.State = "effects_verified_selection_unqualified"
	}
	if local {
		out.State = "local_selection_verified"
	}
	return out, nil
}

func (s *Store) SubmitRoutePlan(ctx context.Context, in RoutePlanSubmission, actor string) error {
	if !protocol.ValidID(in.ID) || !protocol.ValidDigest(in.PreparationSHA256) {
		return diagnostic.Known("route.plan.submit", "validation", errors.New("exact reviewed preparation digest required"))
	}
	tx, err := s.beginEffect(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if err = s.submitRoutePlanTx(ctx, tx, in, actor, ""); err != nil {
		return err
	}
	if err = s.checkHumanRequest(ctx, tx); err != nil {
		return err
	}
	return tx.Commit(ctx)
}
func (s *Store) submitRoutePlanTx(ctx context.Context, tx pgx.Tx, in RoutePlanSubmission, actor, recoverySHA string) error {
	if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1,0))", "nodrix:route-plan:"+in.ID); err != nil {
		return err
	}
	v, err := s.readRoutePlan(ctx, tx, in.ID)
	if err != nil {
		return err
	}
	if v.Plan.RecoverySHA256 != recoverySHA || v.WriterState != "current" || v.Preparation[0].Command.Actor != actor || v.PreparationSHA256 != in.PreparationSHA256 {
		return routePlanConflict("route.plan.review_changed")
	}
	if len(v.Effects) > 0 {
		return nil
	}
	if v.CancellationRequested {
		return routePlanConflict("route.plan.canceled")
	}
	for _, p := range v.Preparation {
		if err = s.lockActiveNode(ctx, tx, p.Command.Node); err != nil {
			return err
		}
	}
	for _, p := range v.Preparation {
		c := p.Command
		t := *c.RouteTransition
		c.Action = protocol.RouteSwitchAction
		c.ID = routePlanOperationID(in.ID, c.Node, c.Action)
		t.PreparationID = p.Command.ID
		t.TargetRevision = p.Receipt.RouteTransition.TargetRevision
		t.GuardRevision = p.Receipt.RouteTransition.GuardRevision
		c.RouteTransition = &t
		if c.Validate() != nil {
			return routePlanConflict("route.plan.effect")
		}
		raw, _ := json.Marshal(c)
		if err = s.enqueueCommandTx(ctx, tx, c, raw); err != nil {
			return err
		}
	}
	return nil
}

// CancelRoutePlan records intent, never a fabricated receipt. A prior
// admitted effect can still complete; its exact receipt and any uncertain
// native outcome remain authoritative. Cancellation retires preparation
// even if it already finished, so it cannot authorize a later submission.
func (s *Store) CancelRoutePlan(ctx context.Context, id, actor string) (RoutePlanView, error) {
	if !protocol.ValidID(id) {
		return RoutePlanView{}, diagnostic.Known("route.plan.cancel", "validation", errors.New("valid route plan ID required"))
	}
	tx, err := s.beginEffect(ctx)
	if err != nil {
		return RoutePlanView{}, err
	}
	defer tx.Rollback(ctx)
	if _, err = tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1,0))", "nodrix:route-plan:"+id); err != nil {
		return RoutePlanView{}, err
	}
	v, err := s.readRoutePlan(ctx, tx, id)
	if err != nil {
		return v, err
	}
	if v.WriterState != "current" || v.Preparation[0].Command.Actor != actor {
		return v, routePlanConflict("route.plan.cancel.identity")
	}
	if len(v.Effects) > 0 && v.EffectResolution == "resolved" {
		if err = s.checkHumanRequest(ctx, tx); err != nil {
			return v, err
		}
		return v, tx.Commit(ctx)
	}
	// Lock existing active writer identity, not the remote node: an unavailable
	// peer does not prevent recording cancellation. Poll may already have
	// delivered a command, so no state is advanced here.
	var current bool
	if err = tx.QueryRow(ctx, "SELECT writer_generation=$1 FROM controller_identity WHERE singleton FOR SHARE", s.writerGeneration).Scan(&current); err != nil {
		return v, err
	}
	if !current {
		return v, routePlanConflict("route.plan.cancel.writer")
	}
	_, err = tx.Exec(ctx, `UPDATE jobs SET cancel_requested=true WHERE command->'route_transition'->>'plan_id'=$1 AND coalesce(command->>'writer_generation','')=$2 AND (command->>'action'='route_prepare' OR (command->>'action'='route_switch' AND state IN ('queued','dispatched')))`, id, s.writerGeneration)
	if err != nil {
		return v, err
	}
	if err = s.checkHumanRequest(ctx, tx); err != nil {
		return v, err
	}
	if err = tx.Commit(ctx); err != nil {
		return v, err
	}
	return s.ReadRoutePlan(ctx, id, "")
}

func (s *Store) ReadRoutePlan(ctx context.Context, id, runID string) (RoutePlanView, error) {
	tx, _, err := beginBrowse(ctx, s)
	if err != nil {
		return RoutePlanView{}, err
	}
	defer tx.Rollback(ctx)
	return s.readRoutePlanVerification(ctx, tx, id, runID)
}
func (s *Store) readRoutePlanVerification(ctx context.Context, tx pgx.Tx, id, runID string) (RoutePlanView, error) {
	v, err := s.readRoutePlan(ctx, tx, id)
	if err != nil {
		return v, err
	}
	if v.WriterState != "current" {
		v.IntentState = "historical"
	} else if len(v.Effects) > 0 {
		v.IntentState = "current_effects_match"
		for _, j := range v.Effects {
			c := j.Command
			t := c.RouteTransition
			if j.State != "verified" {
				v.IntentState = "partial_or_pending"
				break
			}
			var exact bool
			err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM desired d JOIN resource_authority a ON a.node=d.node AND a.resource=d.resource JOIN nodes n ON n.id=d.node WHERE d.node=$1 AND d.resource=$2 AND d.operation_id=$3 AND d.present=$4 AND d.verified_fence=a.fence AND a.fence=$5 AND NOT a.local_authority AND n.enrolled AND NOT n.revoked AND n.writer_generation=$6 AND EXISTS(SELECT 1 FROM controller_identity WHERE singleton AND writer_generation=$6))`, c.Node, c.Resource.Key(), c.ID, !c.RemovesResource(), c.Fence, s.writerGeneration).Scan(&exact)
			if err != nil {
				return v, err
			}
			if !exact {
				v.IntentState = "changed_or_unverified"
				break
			}
			err = checkCurrentResourceIntent(ctx, tx, c.Node, t.Guard, t.GuardFence, true)
			if errors.Is(err, ErrConflict) {
				v.IntentState = "changed_or_unverified"
				break
			}
			if err != nil {
				return v, err
			}
		}
	}
	if runID == "" {
		return v, nil
	}
	run, err := s.readPathRun(ctx, tx, runID)
	if errors.Is(err, pgx.ErrNoRows) {
		v.PayloadState = "not_retained"
		return v, nil
	}
	if err != nil {
		return v, err
	}
	v.Verification = &run
	v.PayloadState = "unqualified"
	if v.WriterState != "current" || v.State != "local_selection_verified" || v.IntentState != "current_effects_match" {
		return v, nil
	}
	scope, err := s.pathRankingRetainedScope(ctx, tx, run, map[string]bool{}, map[protocol.ProbeDependency]bool{})
	if err != nil {
		return v, err
	}
	if scope != "current_retained_dependencies_match" {
		return v, nil
	}
	if routePlanPayloadMatches(v, run) {
		v.PayloadState = "selected_direction_payload_observed"
	}
	return v, nil
}

// Apply only after the retained run and current effect identities have
// been independently validated in the same snapshot.
func routePlanPayloadMatches(v RoutePlanView, run PathRunView) bool {
	if len(v.Effects) == 0 {
		return false
	}
	for _, j := range v.Effects {
		c := j.Command
		t := c.RouteTransition
		if j.FinishedAt == nil || j.Receipt == nil || j.Receipt.RouteTransition == nil || t == nil || run.CreatedAt.Before(*j.FinishedAt) {
			return false
		}
		selected := c.Resource
		fence := c.Fence
		if c.RemovesResource() {
			selected = t.Guard
			fence = t.GuardFence
		}
		raw, _ := json.Marshal(selected)
		dep := protocol.ProbeDependency{Node: c.Node, Epoch: c.Epoch, Resource: selected.Key(), Fence: fence, SpecSHA256: protocol.Digest(raw)}
		matched := false
		for _, d := range run.Intent.Directions {
			if d.Service != nil || d.Sender.Node != c.Node || d.Receiver.Node != t.PeerNode || d.Sender.Address != selected.Route.Source || d.Receiver.Address != selected.Route.Destination || d.Sender.Interface != j.Receipt.RouteTransition.SelectedDevice || !slices.Contains(d.Sender.Dependencies, dep) {
				continue
			}
			attached := false
			for _, child := range run.Children {
				if child.Command.Path != nil && child.Command.Path.Role == "sender" && child.Command.Path.Direction.Direction == d.Direction && child.Receipt != nil && child.Receipt.PathResult != nil && child.Receipt.PathResult.Native.InterfaceState(d.Sender) == "observed_at_boundaries" {
					attached = true
					break
				}
			}
			if !attached {
				continue
			}
			for _, result := range run.Directions {
				if result.Direction == d.Direction && result.State == "observed" && result.Receiver != nil && result.Receiver.Bytes > 0 {
					matched = true
				}
			}
		}
		if !matched {
			return false
		}
	}
	return true
}
