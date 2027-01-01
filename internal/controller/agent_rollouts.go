package controller

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"reflect"
	"slices"
	"time"

	"github.com/AChWorks/nodrix/internal/artifact"
	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

// RolloutReview is a frozen set of identities, never a query re-expanded
// by a background worker. No web session or acquisition path is retained.
type RolloutReview struct {
	ID, Source, Release, Channel, Generation, Writer string
	Targets                                          []RolloutTarget
}
type RolloutTarget struct {
	Node, Version, OS, Arch string
	Previous, Target        artifact.Identity
}
type RolloutProgress struct {
	Operation, State, Phase, Reason string
	PreviousAttempts                []string
	Retry                           bool
}
type AgentRollout struct {
	Review        RolloutReview
	Batch         int
	Revision      int64
	State, Reason string
	Progress      []RolloutProgress
	Started       time.Time
}

func (r RolloutReview) request(t RolloutTarget, epoch, actor, id string) protocol.AgentUpdateRequest {
	return protocol.AgentUpdateRequest{Version: protocol.Version, Epoch: epoch, WriterGeneration: r.Writer, Actor: actor,
		AgentUpdateSelection: protocol.AgentUpdateSelection{ID: id, Node: t.Node, Release: r.Release, Source: r.Source, OS: t.OS, Arch: t.Arch, Artifact: t.Target},
		Guided:               &protocol.GuidedAgentUpdate{Previous: t.Previous, Channel: r.Channel, Generation: r.Generation}}
}
func (r RolloutReview) validate() error {
	if !protocol.ValidID(r.ID) || len(r.Targets) == 0 || r.Generation == "" || !(r.Channel == "preview" || r.Channel == "stable") {
		return ErrBrowseQuery
	}
	seen := map[string]bool{}
	for _, t := range r.Targets {
		if seen[t.Node] || t.Target == t.Previous || t.Previous.Bytes <= 0 || !protocol.ValidDigest(t.Previous.SHA256) || r.request(t, "review", "review", "review").Validate() != nil {
			return ErrBrowseQuery
		}
		seen[t.Node] = true
	}
	return nil
}

func (s *Store) SetUpdateOwner(name string) { s.updateOwner = name }
func (s *Store) rolloutActor() string {
	if s.updateOwner == "" {
		return ""
	}
	return "panel-owner:" + s.updateOwner
}
func (s *Store) rolloutTarget(ctx context.Context, tx pgx.Tx, r RolloutReview, t RolloutTarget) (string, error) {
	if err := s.lockActiveNode(ctx, tx, t.Node); err != nil {
		if errors.Is(err, ErrDenied) {
			return "restricted", nil
		}
		return "", err
	}
	current, err := s.maintenanceRuntime(ctx, tx, t.Node)
	if err != nil {
		return "", err
	}
	if current == nil || time.Since(current.ReceivedAt) > s.DiscoveryPolicy().ContactMaxAge {
		return "offline", nil
	}
	if current.Identity.Artifact != t.Previous || current.Identity.OS != t.OS || current.Identity.Arch != t.Arch || current.ReleaseVersion != t.Version || current.ReleaseGeneration != r.Generation {
		return "version_conflict", nil
	}
	if !slices.Contains(current.UpdateSources, r.Source) {
		return "source_profile", nil
	}
	var busy bool
	// A reviewed member still waiting behind its pilot has no queue row
	// yet. Check the other plans after locking the node, so two separately
	// reviewed tabs cannot dispatch overlapping members out of order.
	err = tx.QueryRow(ctx, `SELECT EXISTS (
  SELECT 1 FROM agent_updates WHERE node=$1 AND writer_generation=$2 AND finished_at IS NULL
  UNION ALL
  SELECT 1 FROM agent_rollouts a
  CROSS JOIN LATERAL jsonb_array_elements(a.plan->'Review'->'Targets') WITH ORDINALITY AS member(target,idx)
  WHERE a.writer_generation=$2 AND a.actor=$3 AND a.id<>$4
  AND (a.running OR a.plan->>'State'='paused')
  AND member.target->>'Node'=$1
  AND a.plan->'Progress'->((member.idx-1)::int)->>'State' IN ('queued','active','awaiting')
 )`, t.Node, s.writerGeneration, s.rolloutActor(), r.ID).Scan(&busy)
	if busy {
		return "busy", nil
	}
	return "", err
}

func (s *Store) SubmitRollout(ctx context.Context, r RolloutReview, batch int, owner string) (AgentRollout, error) {
	var a AgentRollout
	if owner == "" || owner != s.updateOwner || r.Writer != s.writerGeneration {
		return a, ErrDenied
	}
	if batch <= 0 || r.validate() != nil {
		return a, ErrBrowseQuery
	}
	tx, err := s.beginEffect(ctx)
	if err != nil {
		return a, err
	}
	defer tx.Rollback(ctx)
	if err = requireReplicatedCommit(ctx, tx); err != nil {
		return a, err
	}
	a = AgentRollout{Review: r, Batch: batch, Revision: 1, State: "active", Started: time.Now().UTC(), Progress: make([]RolloutProgress, len(r.Targets))}
	for i := range a.Progress {
		a.Progress[i].State = "queued"
	}
	raw, _ := json.Marshal(struct {
		Review RolloutReview
		Batch  int
	}{r, batch})
	fingerprint := protocol.Digest(raw)
	tag, err := tx.Exec(ctx, "INSERT INTO agent_rollouts(id,writer_generation,actor,review_digest,revision,plan,running) VALUES($1,$2,$3,$4,1,$5,true) ON CONFLICT(id) DO NOTHING", r.ID, r.Writer, s.rolloutActor(), fingerprint, a)
	if err != nil {
		return a, err
	}
	if tag.RowsAffected() == 0 {
		err = tx.QueryRow(ctx, "SELECT plan FROM agent_rollouts WHERE id=$1 AND writer_generation=$2 AND actor=$3 AND review_digest=$4", r.ID, r.Writer, s.rolloutActor(), fingerprint).Scan(&a)
		if errors.Is(err, pgx.ErrNoRows) {
			return a, ErrConflict
		}
		return a, err
	}
	// Check the complete reviewed selection under ordered node locks before
	// admitting the pilot. Recheck each later batch under the same locks.
	targets := slices.Clone(r.Targets)
	slices.SortFunc(targets, compareRolloutTarget)
	for _, t := range targets {
		reason, e := s.rolloutTarget(ctx, tx, r, t)
		if e != nil {
			return a, e
		}
		if reason != "" {
			return a, ErrConflict
		}
	}
	if err = s.dispatchRollout(ctx, tx, &a); err != nil {
		return a, err
	}
	if err = saveRollout(ctx, tx, a); err != nil {
		return a, err
	}
	return a, tx.Commit(ctx)
}
func compareRolloutTarget(a, b RolloutTarget) int {
	if a.Node < b.Node {
		return -1
	}
	if a.Node > b.Node {
		return 1
	}
	return 0
}

func (a AgentRollout) pendingBatch() []int {
	size := 1
	retrying := false
	for _, p := range a.Progress {
		if p.State == "active" || p.State == "awaiting" {
			return nil
		}
		retrying = retrying || p.State == "queued" && p.Retry
		if p.State == "verified" {
			size = a.Batch
		}
	}
	var indices []int
	for i, p := range a.Progress {
		if p.State == "queued" && p.Retry == retrying {
			indices = append(indices, i)
			if len(indices) == size {
				break
			}
		}
	}
	return indices
}

func (s *Store) dispatchRollout(ctx context.Context, tx pgx.Tx, a *AgentRollout) error {
	if a.State != "active" {
		return nil
	}
	indices := a.pendingBatch()
	if len(indices) == 0 {
		return nil
	}
	slices.SortFunc(indices, func(i, j int) int { return compareRolloutTarget(a.Review.Targets[i], a.Review.Targets[j]) })
	// Check the whole batch before publishing any member. A rejected
	// selection can be retried deliberately once its cause has cleared.
	for _, i := range indices {
		reason, err := s.rolloutTarget(ctx, tx, a.Review, a.Review.Targets[i])
		if err != nil {
			return err
		}
		if reason != "" {
			a.Progress[i].State = "rejected"
			a.Progress[i].Reason = reason
			a.State = "paused"
			a.Reason = reason
			return nil
		}
	}
	for _, i := range indices {
		t := a.Review.Targets[i]
		p := &a.Progress[i]
		p.Operation = "update-" + diagnostic.NewRequestID()
		p.State = "active"
		p.Phase = "verify"
		p.Reason = ""
		req := a.Review.request(t, s.epoch, s.rolloutActor(), p.Operation)
		if err := req.Validate(); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "INSERT INTO agent_updates(id,node,writer_generation,request,fingerprint) VALUES($1,$2,$3,$4,$5)", req.ID, t.Node, s.writerGeneration, req, req.Fingerprint()); err != nil {
			return err
		}
	}
	return nil
}

func (a AgentRollout) running() bool {
	if a.State == "active" {
		return true
	}
	for _, p := range a.Progress {
		if p.State == "active" || p.State == "awaiting" {
			return true
		}
	}
	return false
}
func saveRollout(ctx context.Context, tx pgx.Tx, a AgentRollout) error {
	tag, err := tx.Exec(ctx, "UPDATE agent_rollouts SET plan=$2,revision=$3,running=$4 WHERE id=$1 AND writer_generation=$5", a.Review.ID, a, a.Revision, a.running(), a.Review.Writer)
	if err == nil && tag.RowsAffected() != 1 {
		return ErrConflict
	}
	return err
}

func (a *AgentRollout) control(action string) error {
	queued, retryable, unconfirmed := false, false, false
	for _, p := range a.Progress {
		switch p.State {
		case "queued":
			queued = true
		case "rolled_back", "rejected":
			retryable = true
		case "awaiting", "active", "recovery":
			unconfirmed = true
		}
	}
	switch action {
	case "pause":
		if a.State != "active" || !queued {
			return ErrConflict
		}
		a.State = "paused"
		a.Reason = "manual"
	case "stop":
		if !queued {
			return ErrConflict
		}
		for i, p := range a.Progress {
			if p.State == "queued" {
				a.Progress[i].State = "stopped"
			}
		}
		a.State = "stopped"
	case "retry", "resume":
		if a.State != "paused" || unconfirmed || action == "retry" && !retryable || action == "resume" && !queued {
			return ErrConflict
		}
		for i, p := range a.Progress {
			if p.State == "rolled_back" || p.State == "rejected" {
				if action == "resume" {
					continue
				}
				if p.Operation != "" {
					p.PreviousAttempts = append(p.PreviousAttempts, p.Operation)
				}
				a.Progress[i] = RolloutProgress{State: "queued", Retry: true, PreviousAttempts: p.PreviousAttempts}
			}
		}
		a.State = "active"
		a.Reason = ""
	case "reconcile", "tick":
	default:
		return ErrBrowseQuery
	}
	return nil
}

// Map authenticated receipts only. A lost reply is never evidence of
// rejection; the original queue entry remains the reconciliation key.
func (a *AgentRollout) observe(i int, op AgentUpdateStatus, late bool) {
	p := &a.Progress[i]
	switch op.State {
	case "verified":
		p.State = "verified"
		p.Phase = "health"
		p.Reason = ""
	case "rejected", "rolled_back":
		p.State = op.State
		p.Reason = op.State
		if op.Report != nil && op.Report.Failure != "" {
			p.Reason = op.Report.Failure
		}
		if op.State == "rolled_back" {
			p.Phase = "health"
		}
		if a.State != "stopped" {
			a.State = "paused"
			a.Reason = p.Reason
		}
	case "retired_writer", "resolved_locally_unverified":
		p.State = "recovery"
		p.Reason = "recovery_required"
		a.State = "paused"
		a.Reason = p.Reason
	default:
		switch op.State {
		case "preparing":
			p.Phase = "backup"
		case "prepared":
			p.Phase = "activate"
		case "restart_requested", "activated_waiting_reconnect", "rollback_waiting_reconnect":
			p.Phase = "reconnect"
		}
		if late || op.Report != nil && op.Report.Failure != "" {
			p.State = "awaiting"
			p.Reason = "reconnect_pending"
			if op.Report != nil && op.Report.Failure != "" {
				p.Reason = op.Report.Failure
			}
			if a.State != "stopped" {
				a.State = "paused"
				a.Reason = "reconnect_pending"
			}
		}
	}
}
func (a *AgentRollout) settle() {
	all, queued, inflight := true, false, false
	for _, p := range a.Progress {
		all = all && p.State == "verified"
		queued = queued || p.State == "queued"
		inflight = inflight || p.State == "active" || p.State == "awaiting"
	}
	if all {
		a.State = "verified"
		a.Reason = ""
		return
	}
	if a.State == "active" && !queued && !inflight {
		a.State = "paused"
		a.Reason = "partial"
	}
}

func (s *Store) changeRollout(ctx context.Context, id, owner, action string, revision int64) (a AgentRollout, err error) {
	if owner == "" || owner != s.updateOwner {
		return a, ErrDenied
	}
	tx, err := s.beginEffect(ctx)
	if err != nil {
		return a, err
	}
	defer tx.Rollback(ctx)
	if err = requireReplicatedCommit(ctx, tx); err != nil {
		return a, err
	}
	var original []byte
	err = tx.QueryRow(ctx, "SELECT plan FROM agent_rollouts WHERE id=$1 AND writer_generation=$2 AND actor=$3 FOR UPDATE", id, s.writerGeneration, s.rolloutActor()).Scan(&original)
	if err != nil {
		return a, err
	}
	if err = json.Unmarshal(original, &a); err != nil {
		return a, err
	}
	if a.Review.ID != id || a.Review.Writer != s.writerGeneration || a.Review.validate() != nil || len(a.Progress) != len(a.Review.Targets) || a.Batch < 1 {
		return a, ErrConflict
	}
	if action != "tick" && a.Revision != revision {
		return a, ErrConflict
	}
	prior := slices.Clone(a.Progress)
	oldState, oldReason := a.State, a.Reason
	if err = a.control(action); err != nil {
		return a, err
	}
	for i, p := range a.Progress {
		if p.State != "active" && p.State != "awaiting" {
			continue
		}
		op, e := scanAgentUpdate(tx.QueryRow(ctx, "SELECT "+agentUpdateColumns+" FROM agent_updates WHERE id=$1", p.Operation))
		if e != nil {
			return a, e
		}
		want := a.Review.request(a.Review.Targets[i], s.epoch, s.rolloutActor(), p.Operation)
		if op.Request.Fingerprint() != want.Fingerprint() {
			return a, ErrConflict
		}
		late := time.Since(op.CreatedAt) > s.DiscoveryPolicy().ContactMaxAge
		// Only the row still owned by the scheduler can be retired.
		// A concurrent first poll wins atomically and must be reconciled.
		if late && op.DispatchedAt == nil && op.FinishedAt == nil {
			report := protocol.AgentUpdateReport{Operation: want.ID, Fingerprint: want.Fingerprint(), Phase: protocol.UpdateRejected, Failure: "offline"}
			tag, e := tx.Exec(ctx, "UPDATE agent_updates SET report=$2, finished_at=now() WHERE id=$1 AND dispatched_at IS NULL AND finished_at IS NULL", want.ID, report)
			if e != nil {
				return a, e
			}
			if tag.RowsAffected() == 1 {
				op.Report = &report
				op.State = "rejected"
			}
		}
		a.observe(i, op, late)
	}
	a.settle()
	if err = s.dispatchRollout(ctx, tx, &a); err != nil {
		return a, err
	}
	if a.State != oldState || a.Reason != oldReason || !reflect.DeepEqual(prior, a.Progress) {
		a.Revision++
		if err = saveRollout(ctx, tx, a); err != nil {
			return a, err
		}
	}
	return a, tx.Commit(ctx)
}

func (s *Store) ControlRollout(ctx context.Context, id, owner, action string, revision int64) (AgentRollout, error) {
	if action == "tick" || revision < 1 {
		return AgentRollout{}, ErrDenied
	}
	return s.changeRollout(ctx, id, owner, action, revision)
}

func (s *Store) AgentRollouts(ctx context.Context, owner string) ([]AgentRollout, error) {
	if owner == "" || owner != s.updateOwner {
		return nil, ErrDenied
	}
	rows, err := s.db.Query(ctx, "SELECT plan FROM agent_rollouts WHERE actor=$1 AND writer_generation=$2 ORDER BY created_at DESC,id", s.rolloutActor(), s.writerGeneration)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[AgentRollout])
}

func (s *Store) RunAgentRollouts(ctx context.Context, timeout time.Duration) {
	if s.updateOwner == "" {
		return
	}
	last := ""
	for ctx.Err() == nil {
		err := s.advanceRollouts(ctx, timeout)
		if err != nil && ctx.Err() == nil {
			d := diagnostic.Describe(err)
			if d.String() != last {
				slog.WarnContext(ctx, "Agent update progress unavailable", d.Attrs()...)
				last = d.String()
			}
		} else {
			last = ""
		}
		if !backupScheduleWait(ctx, time.Second) {
			return
		}
	}
}
func (s *Store) advanceRollouts(ctx context.Context, timeout time.Duration) error {
	read, cancel := context.WithTimeout(ctx, timeout)
	rows, err := s.db.Query(read, "SELECT id FROM agent_rollouts WHERE running AND writer_generation=$1 AND actor=$2 ORDER BY id", s.writerGeneration, s.rolloutActor())
	if err != nil {
		cancel()
		return err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	cancel()
	if err != nil {
		return err
	}
	var failure error
	for _, id := range ids {
		op, cancel := context.WithTimeout(ctx, timeout)
		_, err = s.changeRollout(op, id, s.updateOwner, "tick", 0)
		cancel()
		if err != nil {
			failure = err
		}
	}
	return failure
}
