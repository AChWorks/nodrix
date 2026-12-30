package controller

import (
	"context"
	"errors"
	"log/slog"
	"math/big"
	"slices"
	"time"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

// A configured schedule is an explicit opt-in to recurring traffic. Run is
// a template (no run ID); all admitted identities, including failures,
// are retained by the existing jobs lifecycle. Budgets are nominal
// application payload reservations, not actual wire-byte counters or caps
// on independent manual workloads.
type PathSchedule struct {
	ID                    string
	Interval              time.Duration
	Paused                bool
	Run                   protocol.PathRun
	MaxOfferedBytesPerRun *uint64
	TotalOfferedBytes     *uint64
}

func (p PathSchedule) actor() string { return "path-schedule:" + p.ID }

func (p PathSchedule) Validate() error {
	if !protocol.ValidID(p.ID) || p.Interval <= 0 || p.Run.ID != "" {
		return errors.New("path schedule needs an ID, positive interval and a run template without an attempt ID")
	}
	r := p.Run
	r.ID = "schedule-template"
	if err := r.Validate(); err != nil {
		return err
	}
	if (p.MaxOfferedBytesPerRun != nil || p.TotalOfferedBytes != nil) && r.OfferedBytes() == nil {
		return errors.New("a selected offered-byte budget requires an explicit positive rate for each direction")
	}
	return nil
}

type PathScheduleStatus struct {
	ID                    string     `json:"id"`
	State                 string     `json:"state"`
	LastRunID             string     `json:"last_run_id,omitempty"`
	AdmittedRunID         string     `json:"admitted_run_id,omitempty"`
	NextDue               *time.Time `json:"next_due,omitempty"`
	EstimatedOfferedBytes string     `json:"estimated_offered_bytes,omitempty"`
	ReservedOfferedBytes  string     `json:"reserved_offered_bytes,omitempty"`
	nextCheckAfter        time.Duration
	awaitingPeer          bool
}

func pathBudgetAllows(limit *uint64, used, next *big.Int) bool {
	if limit == nil {
		return true
	}
	if used == nil || next == nil {
		return false
	}
	return new(big.Int).Add(used, next).Cmp(new(big.Int).SetUint64(*limit)) <= 0
}

// A recovered Agent may be the only witness to a two-way attempt.
// The ordinary aggregate has already counted each visible direction.
// Account for a missing direction only when the immutable run hash
// proves its exact template. Never create jobs to fill history gaps.
func (s *Store) completePathReservation(ctx context.Context, tx pgx.Tx, p PathSchedule, used *big.Int) (bool, error) {
	if s.writerGeneration == "" {
		return true, nil
	}
	rows, err := tx.Query(ctx, `SELECT (array_agg(command->'path_workload'))[1] FROM jobs
 WHERE command->>'action' IN ('path_measure','path_service_measure') AND command->>'actor'=$1
 AND coalesce(command->>'writer_generation','')<>$2
 GROUP BY command->'path_workload'->>'run_id'
 HAVING count(DISTINCT command->'path_workload'->'direction'->>'direction')=1`, p.actor(), s.writerGeneration)
	if err != nil {
		return false, err
	}
	defer rows.Close()
	for rows.Next() {
		var task protocol.PathTask
		if err := rows.Scan(&task); err != nil {
			return false, err
		}
		single := protocol.PathRun{ID: task.RunID, PlanID: task.PlanID, Revision: task.Revision, WindowSeconds: task.WindowSeconds, Directions: []protocol.PathDirection{task.Direction}}
		if single.Fingerprint() == task.RunSHA256 {
			continue
		}
		template := p.Run
		template.ID = task.RunID
		if len(template.Directions) != 2 || template.Fingerprint() != task.RunSHA256 {
			return false, nil
		}
		// Compare with the same wire representation as the saved run.
		// For example, absent and empty dependencies have one encoding.
		template.Directions = slices.Clone(template.Directions)
		index := slices.IndexFunc(template.Directions, func(d protocol.PathDirection) bool { return d.Direction == task.Direction.Direction })
		if index < 0 {
			return false, nil
		}
		template.Directions[index] = task.Direction
		if template.Fingerprint() != task.RunSHA256 {
			return false, nil
		}
		used.Add(used, template.Directions[1-index].OfferedBytes())
	}
	return true, rows.Err()
}

// Reconstruct cadence and reservations from the canonical run membership,
// without a second scheduler store or mutable counter. A stable configured
// schedule ID retains its history across edits and writer recovery. Count
// each direction once, at admission (even failed/uncertain attempts).
func (s *Store) TickPathSchedule(ctx context.Context, p PathSchedule) (PathScheduleStatus, error) {
	return s.pathScheduleStatus(ctx, p, true)
}

// Read-only status uses the same evidence and budget calculations as
// admission. It cannot enqueue work.
func (s *Store) ReadPathScheduleStatus(ctx context.Context, p PathSchedule) (PathScheduleStatus, error) {
	return s.pathScheduleStatus(ctx, p, false)
}
func (s *Store) pathScheduleStatus(ctx context.Context, p PathSchedule, admit bool) (out PathScheduleStatus, err error) {
	out.ID = p.ID
	if err = p.Validate(); err != nil {
		return out, err
	}
	if p.Paused && admit {
		out.State = "paused"
		return out, nil
	}
	var tx pgx.Tx
	if admit {
		// Membership must be stable from the budget read through enqueue.
		tx, err = s.beginPathWrite(ctx, false)
	} else {
		tx, err = s.db.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	}
	if err != nil {
		return out, err
	}
	defer tx.Rollback(ctx)
	if admit {
		if _, err = tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1,0))", "nodrix:path-schedule:"+p.ID); err != nil {
			return out, err
		}
	}
	var now time.Time
	var active bool
	if err = tx.QueryRow(ctx, "SELECT clock_timestamp(),EXISTS(SELECT 1 FROM controller_identity WHERE singleton AND writer_generation=$1)", s.writerGeneration).Scan(&now, &active); err != nil {
		return out, err
	}
	if !active {
		return out, ErrDenied
	}
	// Read only the latest anchor; terminal time is the latest child
	// completion, not sender success. A different writer's jobs are
	// history, not current admission; the new writer must opt in anew.
	var lastCreated, lastFinished *time.Time
	var pending bool
	if err = tx.QueryRow(ctx, `WITH latest AS (
 SELECT command->'path_workload'->>'run_id' AS id FROM jobs
 WHERE command->>'action' IN ('path_measure','path_service_measure') AND command->>'actor'=$1 ORDER BY seq DESC LIMIT 1
 ) SELECT coalesce((SELECT id FROM latest),''),min(j.created_at),max(j.finished_at),
 coalesce(bool_or(j.state IN ('queued','dispatched') AND coalesce(j.command->>'writer_generation','')=$2),false)
 FROM jobs j JOIN latest l ON j.command->>'action' IN ('path_measure','path_service_measure') AND j.command->'path_workload'->>'run_id'=l.id`, p.actor(), s.writerGeneration).Scan(&out.LastRunID, &lastCreated, &lastFinished, &pending); err != nil {
		return out, err
	}
	next := p.Run.OfferedBytes()
	if next != nil {
		out.EstimatedOfferedBytes = next.String()
	}
	// Evaluate the owner's nominal reservation without claiming actual
	// traffic bytes. Status includes reservations even while waiting.
	zero := new(big.Int)
	budgetState := ""
	if !pathBudgetAllows(p.MaxOfferedBytesPerRun, zero, next) {
		budgetState = "run_budget_unavailable"
	}
	var reservedAfter *big.Int
	if p.TotalOfferedBytes != nil && (!admit || !pending) {
		var reserved string
		var unknown bool
		if err = tx.QueryRow(ctx, `WITH directions AS (
 SELECT DISTINCT command->'path_workload'->>'run_id', command->'path_workload'->'direction'->>'direction',
 (command->'path_workload'->'direction'->>'bitrate')::numeric AS rate,
 (command->'path_workload'->'direction'->>'duration_seconds')::numeric AS duration,
 (command->'path_workload'->'direction'->>'streams')::numeric AS streams
 FROM jobs WHERE command->>'action' IN ('path_measure','path_service_measure') AND command->>'actor'=$1
 ) SELECT coalesce(sum(ceil(rate*duration*streams/8)),0)::text,
 coalesce(bool_or(coalesce(rate,0)<=0),false) FROM directions`, p.actor()).Scan(&reserved, &unknown); err != nil {
			return out, err
		}
		used, ok := new(big.Int).SetString(reserved, 10)
		if !ok || used.Sign() < 0 {
			return out, errors.New("invalid retained offered-byte reservation")
		}
		if !unknown {
			known, e := s.completePathReservation(ctx, tx, p, used)
			if e != nil {
				return out, e
			}
			unknown = !known
			out.awaitingPeer = unknown
		}
		if unknown {
			budgetState = "historical_budget_unknown"
		} else {
			out.ReservedOfferedBytes = used.String()
			if !pathBudgetAllows(p.TotalOfferedBytes, used, next) {
				budgetState = "total_budget_exhausted"
			} else {
				reservedAfter = new(big.Int).Add(used, next)
			}
		}
	}
	if p.Paused {
		out.State = "paused"
		return out, nil
	}
	if pending {
		out.State = "awaiting_terminal"
		return out, nil
	}
	if lastCreated != nil {
		at := *lastCreated
		if lastFinished != nil && lastFinished.After(at) {
			at = *lastFinished
		}
		due := at.Add(p.Interval)
		out.NextDue = &due
		if now.Before(at) {
			out.State = "clock_regressed"
			return out, nil
		}
		if now.Before(due) {
			out.State = "waiting"
			out.nextCheckAfter = due.Sub(now)
			return out, nil
		}
	}
	if budgetState != "" {
		out.State = budgetState
		return out, nil
	}
	if !admit {
		out.State = "due"
		return out, nil
	}
	if reservedAfter != nil {
		out.ReservedOfferedBytes = reservedAfter.String()
	}
	r := p.Run
	r.ID = "scheduled-" + diagnostic.NewRequestID()
	if err = s.enqueuePathRunTx(ctx, tx, r, p.actor()); err != nil {
		return out, err
	}
	if err = tx.Commit(ctx); err != nil {
		// Never assume a failed acknowledgement means no admission.
		// The next tick reconstructs from the durable jobs under the lock.
		return out, err
	}
	out.AdmittedRunID = r.ID
	out.State = "admitted"
	out.NextDue = nil
	return out, nil
}

// Uses the existing Controller generation worker lifecycle and shared
// cancellation-aware wait primitive. A pause/reconfiguration stops new
// admission; already admitted children remain governed by their window
// and explicit run cancellation. No missed-run catch-up burst.
func (s *Store) RunPathScheduleUntil(ctx, stop context.Context, p PathSchedule, requestTimeout time.Duration) {
	if p.Paused {
		return
	}
	if err := p.Validate(); err != nil || requestTimeout <= 0 {
		slog.WarnContext(ctx, "invalid path schedule worker configuration", "schedule", p.ID)
		return
	}
	var previous PathScheduleStatus
	for ctx.Err() == nil && stop.Err() == nil {
		tick, cancel := context.WithTimeout(stop, requestTimeout)
		status, err := s.TickPathSchedule(tick, p)
		cancel()
		delay := p.Interval
		if err != nil {
			if stop.Err() != nil {
				return
			}
			slog.WarnContext(ctx, "path schedule admission unavailable", append([]any{"schedule", p.ID}, diagnostic.Describe(err).Attrs()...)...)
		} else {
			if status.State != previous.State || status.LastRunID != previous.LastRunID || status.AdmittedRunID != "" {
				slog.InfoContext(ctx, "path schedule state", "schedule", p.ID, "state", status.State, "last_run", status.LastRunID, "admitted_run", status.AdmittedRunID, "estimated_offered_bytes", status.EstimatedOfferedBytes, "reserved_offered_bytes", status.ReservedOfferedBytes)
			}
			previous = status
			switch status.State {
			case "admitted", "awaiting_terminal":
				// A bounded cadence check, not a traffic or admission cap.
				delay = min(max(delay, 100*time.Millisecond), 5*time.Second)
			case "waiting":
				if status.nextCheckAfter > 0 {
					delay = status.nextCheckAfter
				}
			case "historical_budget_unknown":
				// A later peer may prove a missing direction.
				if !status.awaitingPeer {
					return
				}

			case "run_budget_unavailable", "total_budget_exhausted":
				// Immutable reservations do not become available without an
				// operator configuration change. The generation manager
				// starts a fresh worker for that change.
				return
			}
		}
		if !backupScheduleWait(stop, delay) {
			return
		}
	}
}
