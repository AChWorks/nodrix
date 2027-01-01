package controller

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"sort"
	"time"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

func (s *Store) pathCommands(run protocol.PathRun, actor string) []protocol.Command {
	out := make([]protocol.Command, 0, len(run.Directions)*2)
	for _, d := range run.Directions {
		for _, role := range []string{"receiver", "sender"} {
			t := protocol.PathTask{RunID: run.ID, RunSHA256: run.Fingerprint(), PlanID: run.PlanID, Revision: run.Revision, WindowSeconds: run.WindowSeconds, Direction: d, Role: role}
			out = append(out, protocol.Command{Version: protocol.Version, ID: t.OperationID(), Node: t.Endpoint().Node, Epoch: s.epoch, WriterGeneration: s.writerGeneration, Actor: actor, Action: t.Action(), Path: &t})
		}
	}
	return out
}

// Atomic admission of all node-scoped children. A run ID is immutable
// across retries and recovery; no partial pair can be admitted by replay.
func (s *Store) EnqueuePathRun(ctx context.Context, run protocol.PathRun, actor string) error {
	tx, err := s.beginPathWrite(ctx, false)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if err = s.enqueuePathRunTx(ctx, tx, run, actor); err != nil {
		return err
	}
	if err = s.checkHumanRequest(ctx, tx); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// Handovers may contribute different receipts to the same queued run.
// Serialize them before taking node locks. Normal submissions share the
// gate and still serialize only by run ID. One gate per database keeps
// recovery lock usage independent of the length of the saved history.
// A waiter must observe the last commit after acquiring the lock,
// even if the server default would pin a snapshot before the wait.
func (s *Store) beginPathWrite(ctx context.Context, handover bool) (pgx.Tx, error) {
	tx, err := s.db.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return nil, err
	}
	query := "SELECT pg_advisory_xact_lock_shared(hashtextextended($1,0))"
	if handover {
		query = "SELECT pg_advisory_xact_lock(hashtextextended($1,0))"
	}
	if _, err = tx.Exec(ctx, query, "nodrix:path-history"); err != nil {
		tx.Rollback(ctx)
		return nil, err
	}
	return tx, nil
}

func lockPathRun(ctx context.Context, tx pgx.Tx, id string) error {
	_, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1,0))", "nodrix:path-run:"+id)
	return err
}

// Schedule admission and explicit submission share the same durable
// membership transaction. Callers own commit/rollback.
func (s *Store) enqueuePathRunTx(ctx context.Context, tx pgx.Tx, run protocol.PathRun, actor string) error {
	if err := run.Validate(); err != nil {
		return diagnostic.Known("path.run.validate", "validation", err)
	}
	if err := requireDurableCommit(ctx, tx); err != nil {
		return diagnostic.Wrap("path.run.durability", err)
	}
	commands := s.pathCommands(run, actor)
	nodes := map[string]bool{}
	for _, c := range commands {
		if err := c.Validate(); err != nil {
			return diagnostic.Known("path.run.command", "validation", err)
		}
		nodes[c.Node] = true
	}
	if err := lockPathRun(ctx, tx, run.ID); err != nil {
		return err
	}
	rows, err := tx.Query(ctx, "SELECT id,fingerprint FROM jobs WHERE command->>'action' IN ('path_measure','path_service_measure') AND command->'path_workload'->>'run_id'=$1", run.ID)
	if err != nil {
		return err
	}
	existing := map[string]string{}
	for rows.Next() {
		var id, fp string
		if err = rows.Scan(&id, &fp); err != nil {
			rows.Close()
			return err
		}
		existing[id] = fp
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	if len(existing) != 0 {
		if len(existing) != len(commands) {
			return diagnostic.Known("path.run.replay", "conflict", ErrConflict)
		}
		for _, c := range commands {
			if existing[c.ID] != c.Fingerprint() {
				return diagnostic.Known("path.run.replay", "conflict", ErrConflict)
			}
		}
		return nil
	}
	ordered := make([]string, 0, len(nodes))
	for n := range nodes {
		ordered = append(ordered, n)
	}
	sort.Strings(ordered)
	for _, n := range ordered {
		if err = s.lockActiveNode(ctx, tx, n); err != nil {
			return err
		}
	}
	for _, d := range run.Directions {
		for _, p := range directionAccessPairs(d) {
			if err = checkCreationCleanupInFlight(ctx, tx, p.Node, p.Resource); err != nil {
				return err
			}
		}
	}
	for _, c := range commands {
		if err = checkMissingCreationJob(ctx, tx, c.ID); err != nil {
			return err
		}
		raw, err := json.Marshal(c)
		if err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, "INSERT INTO jobs(id,node,resource,command,fingerprint,state) VALUES($1,$2,$3,$4,$5,'queued') ON CONFLICT(id) DO NOTHING", c.ID, c.Node, c.Scope(), raw, c.Fingerprint())
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return diagnostic.Known("path.run.identity", "conflict", ErrConflict)
		}
	}
	return nil
}

const pathWindowSQL = "(created_at + ((command->'path_workload'->>'window_seconds')::double precision * interval '1 second'))"

// Readiness is advisory and refreshed by the existing authenticated poll.
// Retain the first process token to reject replacement of a previously
// prepared operation. Invalid/stale optional progress cannot admit an effect
// or block the ordinary management cycle.
func (s *Store) updatePathReadiness(ctx context.Context, tx pgx.Tx, node string, ready []protocol.PathReady, service bool) error {
	if _, err := tx.Exec(ctx, `UPDATE jobs SET path_ready_until=NULL
 WHERE node=$1 AND command->>'action' IN ('path_measure','path_service_measure') AND coalesce(command->>'writer_generation','')=$2
 AND state IN ('queued','dispatched') AND path_ready_until IS NOT NULL`, node, s.writerGeneration); err != nil {
		return err
	}
	seen := map[string]bool{}
	for _, r := range ready {
		if !r.Validate() || seen[r.OperationID] {
			continue
		}
		seen[r.OperationID] = true
		if _, err := tx.Exec(ctx, `UPDATE jobs SET path_ready_process=$4,
 path_ready_until=LEAST(`+pathWindowSQL+`,clock_timestamp()+($5::double precision * interval '1 millisecond'))
 WHERE id=$1 AND node=$2 AND fingerprint=$3 AND command->>'action' IN ('path_measure','path_service_measure')
 AND command->'path_workload'->>'role'<>COALESCE(command->'path_workload'->'direction'->'service'->>'connector_role','sender') AND coalesce(command->>'writer_generation','')=$6
 AND state='dispatched' AND NOT cancel_requested
 AND (path_ready_process='' OR path_ready_process=$4)
 AND ($7 OR command->>'action'='path_measure')
 AND $5<=((command->'path_workload'->>'window_seconds')::bigint*1000)`, r.OperationID, node, r.Fingerprint, r.Process, r.RemainingMS, s.writerGeneration, service); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) pollPathJobs(ctx context.Context, tx pgx.Tx, node string, report protocol.PollRequest, result *protocol.PollResult) error {
	ready := report.PathReady
	if !report.PathWorkload {
		ready = nil
	}
	if err := s.updatePathReadiness(ctx, tx, node, ready, report.PathService); err != nil {
		return err
	}
	if !report.PathWorkload {
		return nil
	}
	// Expiry is cancellation intent, not proof of cleanup or failure.
	if _, err := tx.Exec(ctx, `UPDATE jobs SET cancel_requested=true
 WHERE node=$1 AND command->>'action' IN ('path_measure','path_service_measure') AND state IN ('queued','dispatched')
 AND coalesce(command->>'writer_generation','')=$2 AND NOT cancel_requested AND `+pathWindowSQL+`<=clock_timestamp()`, node, s.writerGeneration); err != nil {
		return err
	}
	rows, err := tx.Query(ctx, `SELECT j.command,j.cancel_requested,j.state,
 GREATEST(0,FLOOR(EXTRACT(EPOCH FROM(j.created_at+((j.command->'path_workload'->>'window_seconds')::double precision*interval '1 second')-clock_timestamp()))*1000))::bigint,
 COALESCE(r.path_ready_process,''),COALESCE(r.state,''),COALESCE(r.cancel_requested,false),
 COALESCE(GREATEST(0,FLOOR(EXTRACT(EPOCH FROM(r.path_ready_until-clock_timestamp()))*1000))::bigint,0)
 FROM jobs j LEFT JOIN jobs r ON
 j.command->'path_workload'->>'role'=COALESCE(j.command->'path_workload'->'direction'->'service'->>'connector_role','sender') AND r.command->>'action' IN ('path_measure','path_service_measure')
 AND r.command->'path_workload'->>'run_id'=j.command->'path_workload'->>'run_id'
 AND r.command->'path_workload'->>'run_sha256'=j.command->'path_workload'->>'run_sha256'
 AND r.command->'path_workload'->'direction'->>'direction'=j.command->'path_workload'->'direction'->>'direction'
 AND r.command->'path_workload'->>'role'<>j.command->'path_workload'->>'role'
 AND coalesce(r.command->>'writer_generation','')=$2
 WHERE j.node=$1 AND j.command->>'action' IN ('path_measure','path_service_measure') AND j.state IN ('queued','dispatched')
 AND coalesce(j.command->>'writer_generation','')=$2 ORDER BY j.seq`, node, s.writerGeneration)
	if err != nil {
		return err
	}
	defer rows.Close()
	// Opposite runs on one pair can otherwise occupy the last slot at
	// both Agents with different listeners. Offer the earlier connector
	// first in seq order. The same run shares one Agent slot.
	waiting := make(map[string]string)
	for rows.Next() {
		var c protocol.Command
		var canceled, peerCanceled bool
		var remaining, peerRemaining int64
		var process, peerState, state string
		if err = rows.Scan(&c, &canceled, &state, &remaining, &process, &peerState, &peerCanceled, &peerRemaining); err != nil {
			return err
		}
		if c.Validate() != nil || c.Path == nil {
			return errors.New("retained coordinated workload identity invalid")
		}
		if c.Dispatch(report, canceled) != protocol.DispatchReady {
			continue
		}
		dispatch := protocol.PathDispatch{RemainingMS: remaining, StartAllowed: !canceled && remaining > 0}
		peer := c.Path.Direction.Sender.Node
		if peer == node {
			peer = c.Path.Direction.Receiver.Node
		}
		if c.Path.IsConnector() {
			terminalPeer := peerState == "verified" || peerState == "rejected" || peerState == "uncertain"
			if !canceled && remaining > 0 && !terminalPeer && !peerCanceled && (peerState != "dispatched" || peerRemaining <= 0 || !protocol.ValidDigest(process)) {
				if waiting[peer] == "" {
					waiting[peer] = c.Path.RunID
				}
				continue // leave pending until an actual listener preparation
			}
			dispatch.StartAllowed = dispatch.StartAllowed && peerState == "dispatched" && !peerCanceled && peerRemaining > 0 && protocol.ValidDigest(process)
			if dispatch.StartAllowed {
				dispatch.RemainingMS = min(remaining, peerRemaining)
				dispatch.ReceiverProcess = process
			}
		} else if dispatch.StartAllowed && state == "queued" && waiting[peer] != "" && waiting[peer] != c.Path.RunID {
			// Keep the original deadline. Never hold cancellation, replay
			// of dispatched work, or an unrelated node pair.
			continue
		}
		if result.PathDispatch == nil {
			result.PathDispatch = map[string]protocol.PathDispatch{}
		}
		result.PathDispatch[c.ID] = dispatch
		result.Commands = append(result.Commands, c)
		if canceled || remaining <= 0 {
			result.CancelMeasurements = append(result.CancelMeasurements, c.ID)
		}
	}
	return rows.Err()
}

type PathRunChild struct {
	Job
	FinishedAt *time.Time `json:"finished_at,omitempty"`
}
type PathDirectionResult struct {
	// Supplemental sender observation for the panel only. Never promote
	// sender statistics to receiver evidence, path ranking or health.
	SenderMeanRTTUS uint64                        `json:"-"`
	RTTGroup        string                        `json:"-"`
	Direction       string                        `json:"direction"`
	State           string                        `json:"state"`
	Reason          string                        `json:"reason,omitempty"`
	Receiver        *evidence.ReceiverMeasurement `json:"receiver,omitempty"`
}
type PathRunView struct {
	Intent     protocol.PathRun      `json:"intent"`
	CreatedAt  time.Time             `json:"created_at"`
	AsOf       time.Time             `json:"as_of"`
	State      string                `json:"state"`
	CanCancel  bool                  `json:"can_cancel"`
	Children   []PathRunChild        `json:"children"`
	Directions []PathDirectionResult `json:"directions"`
}

const pathRunSQL = `SELECT command,state,receipt,cancel_requested,created_at,finished_at,clock_timestamp(),id,node,resource,fingerprint,path_ready_process
 FROM public.jobs WHERE command->>'action' IN ('path_measure','path_service_measure') AND command->'path_workload'->>'run_id'=$1 ORDER BY seq`

type pathRunReader interface {
	Query(context.Context, string, ...any) (pgx.Rows, error)
}

func (s *Store) PathRun(ctx context.Context, id string) (PathRunView, error) {
	return s.readPathRun(ctx, s.db, id)
}

// Reuse the exact retained membership and correlation projection inside
// a read-only snapshot when comparing multiple explicitly selected runs.
func (s *Store) readPathRun(ctx context.Context, reader pathRunReader, id string) (PathRunView, error) {
	out := PathRunView{}
	if !protocol.ValidID(id) {
		return out, diagnostic.Known("path.run.read", "validation", errors.New("valid run ID required"))
	}
	rows, err := reader.Query(ctx, pathRunSQL, id)
	if err != nil {
		return out, err
	}
	return s.scanPathRun(rows, id)
}

func (s *Store) scanPathMembers(rows pgx.Rows, id string) (PathRunView, bool, error) {
	var out PathRunView
	var err error
	defer rows.Close()
	processes := map[string]string{}
	for rows.Next() {
		var c PathRunChild
		var raw []byte
		var created, now time.Time
		var jobID, node, resource, fp, ready string
		if err = rows.Scan(&c.Command, &c.State, &raw, &c.CancelRequested, &created, &c.FinishedAt, &now, &jobID, &node, &resource, &fp, &ready); err != nil {
			return out, false, err
		}
		if c.Command.Validate() != nil || c.Command.Path == nil || c.Command.Path.RunID != id ||
			c.Command.ID != jobID || c.Command.Node != node || c.Command.Scope() != resource || len(raw) == 0 && c.Command.Fingerprint() != fp {
			return out, false, errors.New("invalid retained path command")
		}
		if len(raw) != 0 {
			c.Receipt = &protocol.Receipt{}
			if err = json.Unmarshal(raw, c.Receipt); err != nil {
				return out, false, err
			}
			if c.Receipt.Fingerprint != fp || c.Receipt.ValidateFor(c.Command, "remote") != nil || c.Receipt.State != c.State {
				return out, false, errors.New("invalid retained path receipt")
			}
		}
		if len(raw) == 0 && c.State != "queued" && c.State != "dispatched" {
			return out, false, errors.New("missing terminal path receipt")
		}
		if len(out.Children) == 0 {
			out.CreatedAt, out.AsOf = created, now
		}
		processes[jobID] = ready
		out.Children = append(out.Children, c)
	}
	if err = rows.Err(); err != nil {
		return out, false, err
	}
	if len(out.Children) == 0 {
		return out, false, pgx.ErrNoRows
	}
	retired := out.Children[0].Command.WriterGeneration != s.writerGeneration
	var complete bool
	out.Intent, complete, err = retainedPathIntent(out.Children, processes, retired)
	return out, complete, err
}

func (s *Store) scanPathRun(rows pgx.Rows, id string) (PathRunView, error) {
	out, complete, err := s.scanPathMembers(rows, id)
	if err != nil {
		return out, err
	}
	if !complete {
		out.State = "partial"
		for _, d := range out.Intent.Directions {
			out.Directions = append(out.Directions, PathDirectionResult{Direction: d.Direction, State: "partial", Reason: "incomplete_retained_run"})
		}
		return out, nil
	}
	out.State = "complete"
	current := true
	children := map[string]PathRunChild{}
	for _, c := range out.Children {
		children[c.Command.ID] = c
		if c.Command.Epoch != s.epoch || c.Command.WriterGeneration != s.writerGeneration {
			current = false
		}
		if c.Receipt == nil && !c.CancelRequested {
			out.CanCancel = true
		}
	}
	out.CanCancel = out.CanCancel && current
	for _, d := range out.Intent.Directions {
		sender := children[protocol.PathOperationID(id, d.Direction, "sender")]
		receiver := children[protocol.PathOperationID(id, d.Direction, "receiver")]
		dr := PathDirectionResult{Direction: d.Direction, State: "pending"}
		if sender.Receipt != nil && receiver.Receipt != nil {
			dr.State, dr.Reason = "partial", "receiver_sender_evidence_unqualified"
			if sender.Receipt.PathResult != nil && receiver.Receipt.PathResult != nil {
				m, err := evidence.CorrelatePathReports(sender.Command, receiver.Command, *sender.Receipt.PathResult, *receiver.Receipt.PathResult)
				if err == nil {
					dr.State, dr.Reason, dr.Receiver = "observed", "correlated_native_receiver", &m
					dr.SenderMeanRTTUS, dr.RTTGroup = pathSenderRTT(d, sender.Command.Epoch, sender.Receipt.PathResult.Report)
					if d.Service != nil {
						dr.Reason = "correlated_service_receiver"
					}
				}
			}
		} else if !current {
			dr.State, dr.Reason = "partial", "incomplete_retained_run"
		} else if sender.CancelRequested || receiver.CancelRequested {
			dr.State = "cancel_requested"
		} else if sender.State == "dispatched" || receiver.State == "dispatched" {
			dr.State = "running"
		}
		out.Directions = append(out.Directions, dr)
		if dr.State != "observed" {
			if dr.State == "partial" && out.State == "complete" {
				out.State = "partial"
			}
			if dr.State != "partial" {
				out.State = "pending"
			}
		}
	}
	return out, nil
}

// Each Agent can retain only its own children after the Controller
// snapshot. Recovery may import them in either order. Check all available
// evidence but never qualify an incomplete retired run as an observation.
func retainedPathIntent(children []PathRunChild, processes map[string]string, retired bool) (protocol.PathRun, bool, error) {
	first := children[0].Command
	t := first.Path
	run := protocol.PathRun{ID: t.RunID, PlanID: t.PlanID, Revision: t.Revision, WindowSeconds: t.WindowSeconds}
	directions := map[string]protocol.PathDirection{}
	for _, child := range children {
		c := child.Command
		p := c.Path
		if c.WriterGeneration != first.WriterGeneration || c.Epoch != first.Epoch || c.Actor != first.Actor ||
			p.RunSHA256 != t.RunSHA256 || p.PlanID != t.PlanID || p.Revision != t.Revision || p.WindowSeconds != t.WindowSeconds {
			return run, false, errors.New("inconsistent retained path identity")
		}
		d := p.Direction
		if other, ok := directions[d.Direction]; !ok {
			directions[d.Direction] = d
			run.Directions = append(run.Directions, d)
		} else if !reflect.DeepEqual(d, other) {
			return run, false, errors.New("inconsistent retained path endpoints")
		}
		if child.Receipt != nil && child.Receipt.PathResult != nil && child.Receipt.PathResult.Outcome == "completed" {
			a := *child.Receipt.PathResult
			listener, process := c.ID, a.Process
			if p.IsConnector() {
				listener, process = p.PeerOperationID(), a.ReceiverProcess
			}
			if known := processes[listener]; known != "" && known != process {
				return run, false, errors.New("inconsistent retained path process")
			}
			processes[listener] = process
		}
	}
	if err := run.Validate(); err != nil {
		return run, false, err
	}
	fp := run.Fingerprint()
	if retired && len(run.Directions) == 2 && fp != t.RunSHA256 {
		run.Directions[0], run.Directions[1] = run.Directions[1], run.Directions[0]
		fp = run.Fingerprint()
	}
	if fp != t.RunSHA256 {
		// The other direction may never have reached either Agent.
		if retired && len(run.Directions) == 1 {
			return run, false, nil
		}
		return run, false, errors.New("retained run fingerprint mismatch")
	}
	if len(children) != 2*len(run.Directions) {
		if retired {
			return run, false, nil
		}
		return run, false, errors.New("incomplete retained run membership")
	}
	return run, true, nil
}

// Read the single stream TCP mean only after the two reports correlate.
// iperf3 expresses it in microseconds. A missing or zero sample, parallel
// streams and translated workloads have no unambiguous single TCP mean.
func pathSenderRTT(d protocol.PathDirection, epoch string, report []byte) (uint64, string) {
	if d.Protocol != "tcp" || d.Service != nil || d.Streams != 1 {
		return 0, ""
	}
	mean, workload := evidence.SingleStreamSenderRTT(report)
	if mean == 0 || !workload.ComparableSingleTCP() {
		return mean, ""
	}
	// Same selected endpoints, interfaces, dependencies and workload.
	// This history does not assert equivalent external conditions.
	key, err := json.Marshal([]any{epoch, d, workload})
	if err != nil {
		return mean, ""
	}
	return mean, protocol.Digest(key)
}

// Cancel an entire run through its existing child job intent, preserving
// completed observations and waiting for actual terminal receipts.
func (s *Store) CancelPathRun(ctx context.Context, id string) (PathRunView, error) {
	out, err := s.PathRun(ctx, id)
	if err != nil {
		return out, err
	}
	for _, c := range out.Children {
		if c.Command.Epoch != s.epoch || c.Command.WriterGeneration != s.writerGeneration {
			return out, diagnostic.Known("path.run.cancel", "conflict", ErrConflict)
		}
	}
	_, err = s.execHumanMutation(ctx, `UPDATE jobs SET cancel_requested=true WHERE command->>'action' IN ('path_measure','path_service_measure') AND command->'path_workload'->>'run_id'=$1
 AND state IN ('queued','dispatched') AND coalesce(command->>'writer_generation','')=$2
 AND EXISTS(SELECT 1 FROM controller_identity WHERE singleton AND writer_generation=$2)`, id, s.writerGeneration)
	if err != nil {
		return out, err
	}
	return s.PathRun(ctx, id)
}
