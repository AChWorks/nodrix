package agent

import (
	"context"
	"database/sql"
	"errors"
	"log/slog"
	"time"
)

// The existing managed-link observer remains the only native counter
// producer. Sequential keyset traversal avoids a fleet-sized snapshot
// or concurrent native inspections, and yields between acquisitions.
type TelemetryCollector struct {
	j       *Journal
	spool   *TelemetrySpool
	delay   time.Duration
	timeout time.Duration
}

func NewTelemetryCollector(j *Journal, spool *TelemetrySpool, delay, timeout time.Duration) (*TelemetryCollector, error) {
	if j == nil || spool == nil || spool.node != j.node || spool.epoch != j.epoch || delay <= 0 || timeout <= 0 {
		return nil, errors.New("matching telemetry spool and positive sample delay and timeout required")
	}
	return &TelemetryCollector{j, spool, delay, timeout}, nil
}

func (j *Journal) nextManagedLink(ctx context.Context, after string) (string, error) {
	var key string
	err := j.db.QueryRowContext(ctx, "SELECT key FROM resources WHERE managed=1 AND key> ? AND key >= 'stl:' AND key < 'stl;' ORDER BY key LIMIT 1", after).Scan(&key)
	if errors.Is(err, sql.ErrNoRows) && after != "" {
		return j.nextManagedLink(ctx, "")
	}
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return key, err
}

// step advances on an acquired key even when its observation or spool
// fails, so a single unhealthy resource cannot starve its siblings.
// Storage is independent of the acquisition deadline: persist the
// producer's explicit unknown/gap evidence if still running. The local
// spool uses the worker context and its own SQLite coordination.
func (c *TelemetryCollector) step(ctx context.Context, after string) (next string, stats TelemetryStats, lost bool, err error) {
	readCtx, cancel := context.WithTimeout(ctx, c.timeout)
	key, err := c.j.nextManagedLink(readCtx, after)
	if err != nil || key == "" {
		cancel()
		return after, stats, false, err
	}
	observation, observeErr := c.j.ObserveManagedLink(readCtx, key)
	cancel()
	if observeErr != nil && ctx.Err() == nil {
		slog.Warn("telemetry observation incomplete", "node", c.j.node, "resource", key, "reason", observation.Reason, "error", observeErr.Error())
	}
	if ctx.Err() != nil {
		return key, stats, false, ctx.Err()
	}
	stats, lost, err = c.spool.Append(ctx, observation)
	return key, stats, lost, err
}

func (c *TelemetryCollector) Run(ctx context.Context) {
	var after string
	var reportedLoss bool
	for ctx.Err() == nil {
		next, stats, lost, err := c.step(ctx, after)
		after = next
		if err != nil && ctx.Err() == nil {
			slog.Warn("telemetry collection or buffering unavailable", "node", c.j.node, "resource", next, "error", err.Error())
		}
		if lost && !reportedLoss {
			slog.Warn("telemetry buffer budget exceeded; observations dropped", "node", c.j.node, "stream", stats.Stream, "last_sequence", stats.LastSequence, "dropped", stats.Dropped, "queued_bytes", stats.QueuedBytes)
		}
		if err == nil {
			reportedLoss = lost
		}
		timer := time.NewTimer(c.delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}
