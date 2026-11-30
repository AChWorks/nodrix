package controller

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// RetentionPolicy is explicitly enabled by the operator. There is no
// default deleting policy. Age is measured on the Controller receipt
// clock, not the observation's potentially regressed Node wall clock.
type RetentionPolicy struct {
	MaxAge, SweepInterval, BatchTimeout time.Duration
	BatchRows                           int64
}

func (p RetentionPolicy) Validate() error {
	if p.MaxAge <= 0 || p.SweepInterval <= 0 || p.BatchTimeout <= 0 || p.BatchRows <= 0 {
		return errors.New("positive max_age, sweep_interval, batch_rows and request timeout required")
	}
	return nil
}

// PruneTelemetryBatch removes at most batchRows expired rows from one
// stream. Lock only that stream, using the same serialization boundary as
// acceptance, including exact retained retries. Never acquire a node
// management lock, wait for a busy stream, or delete a stream frontier.
// The count and deletion commit together. Zero means no progress now,
// not proof that no expired rows exist (busy streams are skipped).
func (s *Store) PruneTelemetryBatch(ctx context.Context, cutoff time.Time, batchRows int64) (int64, error) {
	if cutoff.IsZero() || batchRows <= 0 {
		return 0, errors.New("retention cutoff and positive batch rows required")
	}
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback(ctx)
	var node, stream string
	err = tx.QueryRow(ctx, `SELECT st.node,st.stream
FROM telemetry_observations o
JOIN telemetry_streams st USING(node,epoch,stream)
WHERE o.epoch=$1 AND o.received_at<$2
ORDER BY o.received_at,o.node,o.stream,o.sequence
LIMIT 1 FOR UPDATE OF st SKIP LOCKED`, s.epoch, cutoff).Scan(&node, &stream)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	if err = requireDurableCommit(ctx, tx); err != nil {
		return 0, err
	}
	tag, err := tx.Exec(ctx, `DELETE FROM telemetry_observations
WHERE node=$1 AND epoch=$2 AND stream=$3 AND sequence IN (
 SELECT sequence FROM telemetry_observations
 WHERE node=$1 AND epoch=$2 AND stream=$3 AND received_at<$4
 ORDER BY received_at,sequence LIMIT $5
)`, node, s.epoch, stream, cutoff, batchRows)
	if err != nil {
		return 0, err
	}
	count := tag.RowsAffected()
	if count > 0 {
		if _, err = tx.Exec(ctx, `UPDATE telemetry_streams
SET pruned_count=pruned_count+$4,last_pruned_at=clock_timestamp()
WHERE node=$1 AND epoch=$2 AND stream=$3`, node, s.epoch, stream, count); err != nil {
			return 0, err
		}
	}
	if err = tx.Commit(ctx); err != nil {
		return 0, err
	}
	return count, nil
}

// One database-clock cutoff per sweep. Each batch releases its connection
// before the next; the existing request budget bounds optional work.
// Shared pool/CPU/disk contention is still a deployment capacity concern.
func (s *Store) sweepTelemetry(ctx context.Context, p RetentionPolicy) (time.Time, int64, error) {
	budget, cancel := context.WithTimeout(ctx, p.BatchTimeout)
	var now time.Time
	err := s.db.QueryRow(budget, "SELECT clock_timestamp()").Scan(&now)
	cancel()
	if err != nil {
		return time.Time{}, 0, err
	}
	cutoff := now.Add(-p.MaxAge)
	var total int64
	for ctx.Err() == nil {
		budget, cancel = context.WithTimeout(ctx, p.BatchTimeout)
		count, err := s.PruneTelemetryBatch(budget, cutoff, p.BatchRows)
		cancel()
		if err != nil {
			return cutoff, total, err
		}
		total += count
		if count == 0 {
			return cutoff, total, nil
		}
	}
	return cutoff, total, ctx.Err()
}

// RunTelemetryRetention is optional and never a readiness prerequisite.
// Retry on the configured sweep interval, including after storage errors.
func (s *Store) RunTelemetryRetention(ctx context.Context, p RetentionPolicy) {
	if err := p.Validate(); err != nil {
		slog.Warn("telemetry retention disabled", "error", err.Error())
		return
	}
	for ctx.Err() == nil {
		cutoff, count, err := s.sweepTelemetry(ctx, p)
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			var pgErr *pgconn.PgError
			class := "storage_or_timeout"
			if errors.As(err, &pgErr) {
				class = pgErr.Code
			}
			slog.Warn("telemetry retention interrupted", "epoch", s.epoch, "cutoff", cutoff, "committed_rows", count, "class", class)
		} else if count > 0 {
			slog.Info("telemetry retention sweep", "epoch", s.epoch, "cutoff", cutoff, "pruned_rows", count)
		}
		timer := time.NewTimer(p.SweepInterval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}
