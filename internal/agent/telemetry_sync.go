package agent

import (
	"context"
	"errors"
	"fmt"
	"log/slog"

	"github.com/AChWorks/nodrix/internal/protocol"
)

var errTelemetryPaused = errors.New("telemetry idle window closed")

// Snapshot preparation and durable pending state precede network
// admission. A detected identity conflict is a durable reconciliation
// boundary, not a transient delivery failure.
func (s *Syncer) publishTelemetry(ctx context.Context, spool *TelemetrySpool, previous protocol.TelemetryPosition) (protocol.TelemetryPosition, error) {
	if spool.node != s.j.node || spool.epoch != s.j.epoch {
		return previous, errors.New("foreign telemetry spool")
	}
	p, fresh, send, err := spool.prepareDelivery(ctx, previous)
	if err != nil || !send {
		return previous, err
	}
	var ack protocol.TelemetryPosition
	err = s.requestAdmitted(ctx, "POST", "/v1/telemetry", p, &ack, s.telemetryAllowed.Load)
	if errors.Is(err, httpStatus(409)) {
		// The pre-network snapshot is already durable. Persist the
		// conflict even if shutdown raced the response. If storage is
		// unavailable, keep the snapshot and in-process latch; a restart
		// can only retry this exact uncertain attempt, not advance FIFO.
		persist, cancel := context.WithTimeout(context.WithoutCancel(ctx), s.c.RequestTimeout)
		defer cancel()
		if saveErr := spool.markConflict(persist); saveErr != nil {
			return previous, errors.Join(conflictError(p), err, saveErr)
		}
		return previous, errors.Join(conflictError(p), err)
	}
	if err == nil && ack != p.TelemetryPosition {
		err = errors.New("controller telemetry acknowledgment identity mismatch")
	}
	if err != nil {
		// A fresh non-conflict failure does not pin a record through
		// a long partition. An uncertain recovered attempt must be
		// replayed exactly; a failed cleanup leaves it durable as well.
		if fresh && ctx.Err() == nil {
			if releaseErr := spool.releaseDelivery(ctx); releaseErr != nil {
				// A closed window is normally quiet, but a failure to
				// release its prepared snapshot is diagnostic evidence.
				if errors.Is(err, errTelemetryPaused) {
					return previous, fmt.Errorf("telemetry snapshot release: %w", releaseErr)
				}
				err = errors.Join(err, releaseErr)
			}
		}
		return previous, fmt.Errorf("telemetry stream %s sequence %d: %w", p.Stream, p.Sequence, err)
	}
	if err = spool.completeDelivery(ctx, ack); err != nil {
		return previous, err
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
					if errors.Is(err, errTelemetryPaused) {
						break
					}
					key := syncFailureKey(err)
					if ctx.Err() == nil && key != lastError {
						attrs := []any{"node", s.j.node, "epoch", s.j.epoch, "error", err.Error()}
						slog.WarnContext(ctx, "telemetry delivery unavailable; management independent", append(attrs, syncFailureAttrs(err)...)...)
					}
					lastError = key
					if errors.Is(err, ErrTelemetryReconciliation) && !spool.conflictPending {
						// No further network attempts until explicit operator
						// recovery. Collection and management continue.
						return
					}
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
