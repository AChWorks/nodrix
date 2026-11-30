package agent

import (
	"context"
	"errors"
	"fmt"
	"log/slog"

	"github.com/AChWorks/nodrix/internal/protocol"
)

// publishTelemetry is deliberately separate from cycle and flush. The
// management client and trusted session transport are reused, not the
// critical outbox or its SQL transactions. Every request carries at most
// one FIFO observation and the spool's exact progress snapshot.
func (s *Syncer) publishTelemetry(ctx context.Context, spool *TelemetrySpool, previous protocol.TelemetryPosition) (protocol.TelemetryPosition, error) {
	p, err := spool.publication(ctx)
	if err != nil {
		return previous, err
	}
	if p.Node != s.j.node || p.Epoch != s.j.epoch {
		return previous, errors.New("foreign telemetry spool")
	}
	// A status-only snapshot is necessary on startup and loss/sequence
	// changes, not on every poll of an unchanged empty spool.
	if p.Sequence == 0 && p.Stream == previous.Stream && p.LastSequence == previous.LastSequence && p.Dropped == previous.Dropped {
		return previous, nil
	}
	var ack protocol.TelemetryPosition
	if err = s.request(ctx, "POST", "/v1/telemetry", p, &ack); err != nil {
		if errors.Is(err, httpStatus(409)) {
			return previous, fmt.Errorf("telemetry stream %s sequence %d: conflicting or retired identity; preserve spool for reconciliation: %w", p.Stream, p.Sequence, err)
		}
		return previous, fmt.Errorf("telemetry stream %s sequence %d: %w", p.Stream, p.Sequence, err)
	}
	if ack != p.TelemetryPosition {
		return previous, errors.New("controller telemetry acknowledgment identity mismatch")
	}
	if p.Sequence > 0 {
		if err = spool.Ack(ctx, p.Stream, p.Sequence); err != nil {
			return previous, err
		}
	}
	return ack, nil
}

// RunTelemetry drains one record at a time during the successful
// management cycle's idle window, without a fixed records-per-cycle cap.
// At the next management cycle it yields before another publication.
// A request already in flight may finish independently (bounded by the
// existing request timeout), so slow telemetry never gates a receipt.
// A failure retries on the next successful cycle, not in a tight loop.
func (s *Syncer) RunTelemetry(ctx context.Context, spool *TelemetrySpool) {
	var previous protocol.TelemetryPosition
	var lastError string
	for {
		select {
		case <-ctx.Done():
			return
		case <-s.telemetryReady:
			for ctx.Err() == nil && s.telemetryAllowed.Load() {
				next, err := s.publishTelemetry(ctx, spool, previous)
				if err != nil {
					if ctx.Err() == nil && err.Error() != lastError {
						slog.Warn("telemetry delivery unavailable; management independent", "node", s.j.node, "error", err.Error())
					}
					lastError = err.Error()
					break
				}
				if lastError != "" {
					slog.Info("telemetry delivery recovered", "node", s.j.node)
					lastError = ""
				}
				// No changed snapshot or just a status-only report: wait
				// for another management opportunity instead of spinning.
				idle := next == previous || next.Sequence == 0
				previous = next
				if idle {
					break
				}
			}
		}
	}
}
