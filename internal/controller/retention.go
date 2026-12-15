package controller

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/jackc/pgx/v5"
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

// selectRetentionStream locks one eligible stream, or returns pgx.ErrNoRows.
// Keep the normal path on the existing global receipt index. Under contention
// walk ordered, bounded working sets, not the whole history or one lock per
// observation. A cursor is local to this batch; later sweeps start fresh.
func selectRetentionStream(ctx context.Context, tx pgx.Tx, epoch string, cutoff time.Time) (string, string, error) {
	var node, stream string
	var received time.Time
	var sequence int64
	var locked bool
	err := tx.QueryRow(ctx, `SELECT o.node,o.stream,o.received_at,o.sequence,COALESCE(available.locked,false)
FROM (
 SELECT node,stream,received_at,sequence FROM telemetry_observations
 WHERE epoch=$1 AND received_at<$2
 ORDER BY received_at,node,stream,sequence LIMIT 1
) o
LEFT JOIN LATERAL (
 SELECT true AS locked FROM telemetry_streams st
 WHERE st.node=o.node AND st.epoch=$1 AND st.stream=o.stream
 FOR UPDATE OF st SKIP LOCKED
) available ON true`, epoch, cutoff).Scan(&node, &stream, &received, &sequence, &locked)
	if err != nil {
		return "", "", diagnostic.Wrap("retention.select_stream", err)
	}
	if locked {
		return node, stream, nil
	}
	// Skip the first busy stream for this batch. Seek past each page's
	// complete last receipt key using the existing ordered index. Small
	// initial pages avoid scanning a long history for sparse contention;
	// grow the working batch to amortize round trips in dense contention.
	// These sizes bound only transient query work, never eligible history
	// or stream count. The caller's existing context governs the search.
	skipNode, skipStream := node, stream
	cursorNode, cursorStream := node, stream
	for pageRows := int64(128); ; {
		err = tx.QueryRow(ctx, `WITH page AS MATERIALIZED (
 SELECT node,stream,received_at,sequence FROM telemetry_observations
 WHERE epoch=$1 AND received_at<$2
 AND (received_at,node,stream,sequence)>($3,$4,$5,$6)
 AND (node,stream)<>($7,$8)
 ORDER BY received_at,node,stream,sequence LIMIT $9
), chosen AS MATERIALIZED (
 SELECT st.node,st.stream
 FROM (SELECT node,stream,min(received_at) AS oldest FROM page GROUP BY node,stream) o
 JOIN telemetry_streams st ON st.node=o.node AND st.epoch=$1 AND st.stream=o.stream
 ORDER BY o.oldest,st.node,st.stream
 LIMIT 1 FOR UPDATE OF st SKIP LOCKED
), tail AS (
 SELECT received_at,node,stream,sequence FROM page
 ORDER BY received_at DESC,node DESC,stream DESC,sequence DESC LIMIT 1
)
SELECT tail.received_at,tail.node,tail.stream,tail.sequence,
 chosen.node IS NOT NULL,COALESCE(chosen.node,''),COALESCE(chosen.stream,'')
FROM tail LEFT JOIN chosen ON true`, epoch, cutoff, received, cursorNode, cursorStream, sequence, skipNode, skipStream, pageRows).
			Scan(&received, &cursorNode, &cursorStream, &sequence, &locked, &node, &stream)
		if err != nil {
			return "", "", diagnostic.Wrap("retention.select_available_stream", err)
		}
		if locked {
			return node, stream, nil
		}
		if pageRows < 4096 {
			pageRows *= 2
		}
	}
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
		return 0, diagnostic.Wrap("retention.begin", err)
	}
	defer tx.Rollback(ctx)
	node, stream, err := selectRetentionStream(ctx, tx, s.epoch, cutoff)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	if err = requireDurableCommit(ctx, tx); err != nil {
		return 0, diagnostic.Wrap("retention.durable_commit_policy", err)
	}
	var count int64
	var removedHead bool
	err = tx.QueryRow(ctx, `WITH removed AS (
 DELETE FROM telemetry_observations
 WHERE node=$1 AND epoch=$2 AND stream=$3 AND sequence IN (
  SELECT sequence FROM telemetry_observations
  WHERE node=$1 AND epoch=$2 AND stream=$3 AND received_at<$4
  ORDER BY received_at,sequence LIMIT $5
 ) RETURNING sequence
)
SELECT count(*),COALESCE(bool_or(sequence=(
 SELECT accepted_sequence FROM telemetry_streams WHERE node=$1 AND epoch=$2 AND stream=$3
)),false) FROM removed`, node, s.epoch, stream, cutoff, batchRows).Scan(&count, &removedHead)
	if err != nil {
		return 0, diagnostic.Wrap("retention.delete_observations", err)
	}
	if count > 0 {
		if _, err = tx.Exec(ctx, `UPDATE telemetry_streams
SET pruned_count=pruned_count+$4,last_pruned_at=clock_timestamp(),
 retained_head_sha256=CASE WHEN $5 THEN NULL ELSE retained_head_sha256 END,
 retained_head_sequence=CASE WHEN $5 THEN NULL ELSE retained_head_sequence END
WHERE node=$1 AND epoch=$2 AND stream=$3`, node, s.epoch, stream, count, removedHead); err != nil {
			return 0, diagnostic.Wrap("retention.update_frontier", err)
		}
	}
	if err = tx.Commit(ctx); err != nil {
		return 0, diagnostic.Wrap("retention.commit", err)
	}
	return count, nil
}

// One database-clock cutoff per sweep. Each batch releases its connection
// before the next; the existing request budget bounds optional work.
// Shared pool/CPU/disk contention is still a deployment capacity concern.
func (s *Store) sweepTelemetry(ctx, stop context.Context, p RetentionPolicy) (time.Time, int64, error) {
	if err := stop.Err(); err != nil {
		return time.Time{}, 0, err
	}
	budget, cancel := context.WithTimeout(ctx, p.BatchTimeout)
	var now time.Time
	err := s.db.QueryRow(budget, "SELECT clock_timestamp()").Scan(&now)
	cancel()
	if err != nil {
		return time.Time{}, 0, diagnostic.Wrap("retention.read_clock", err)
	}
	cutoff := now.Add(-p.MaxAge)
	var total int64
	for ctx.Err() == nil && stop.Err() == nil {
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
	return cutoff, total, errors.Join(ctx.Err(), stop.Err())
}

// RunTelemetryRetention is optional and never a readiness prerequisite.
// Retry on the configured sweep interval, including after storage errors.
func (s *Store) RunTelemetryRetention(ctx context.Context, p RetentionPolicy) {
	s.RunTelemetryRetentionUntil(ctx, ctx, p)
}

// Stop admits no further batches after the current bounded batch completes.
// The Controller lifetime context still cancels admitted database work.
func (s *Store) RunTelemetryRetentionUntil(ctx, stop context.Context, p RetentionPolicy) {
	if err := p.Validate(); err != nil {
		slog.Warn("telemetry retention disabled", "error", err.Error())
		return
	}
	for ctx.Err() == nil && stop.Err() == nil {
		cutoff, count, err := s.sweepTelemetry(ctx, stop, p)
		if ctx.Err() != nil || stop.Err() != nil {
			if count > 0 {
				slog.Info("telemetry retention stopped", "epoch", s.epoch, "cutoff", cutoff, "committed_rows", count)
			}
			return
		}
		if err != nil {
			attrs := []any{"epoch", s.epoch, "cutoff", cutoff, "committed_rows", count}
			slog.WarnContext(ctx, "telemetry retention interrupted", append(attrs, diagnostic.Describe(err).Attrs()...)...)
		} else if count > 0 {
			slog.Info("telemetry retention sweep", "epoch", s.epoch, "cutoff", cutoff, "pruned_rows", count)
		}
		timer := time.NewTimer(p.SweepInterval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-stop.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}
