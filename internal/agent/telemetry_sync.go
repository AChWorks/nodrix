package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"

	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
)

var errTelemetryPaused = errors.New("telemetry idle window closed")

// Preserve the identity of a fully prepared publication when reporting
// delivery failures. An unsuccessful read may have only partial identity;
// do not invent a stream or status-only sequence from that partial scan.
type telemetryPublicationError struct {
	stream   string
	sequence int64
	cause    error
}

func (e *telemetryPublicationError) Error() string {
	return fmt.Sprintf("telemetry stream %s sequence %d: %v", e.stream, e.sequence, e.cause)
}
func (e *telemetryPublicationError) Unwrap() error { return e.cause }
func publicationFailure(p protocol.TelemetryPosition, cause error) error {
	return &telemetryPublicationError{stream: p.Stream, sequence: p.Sequence, cause: cause}
}

// Publish both advertisements in one immutable authenticated-poll snapshot.
// The HTTP response is still authoritative, including when a peer changes
// between its poll and the actual publication.
type telemetryPeerCapabilities struct {
	kinds, features []string
}

// Diagnose an actual rejection rather than blocking admission based on a
// missing hint. For a valid extended probe rejected by a peer that did not
// advertise its shape, retain the already-prepared exact delivery snapshot.
// This is not a conflict latch: normal retries can recover after reupgrade.
func diagnoseTelemetryRejection(p protocol.TelemetryPublication, peer *telemetryPeerCapabilities, err error) (error, bool) {
	if !errors.Is(err, httpStatus(422)) || p.Sequence == 0 || peer == nil {
		return err, false
	}
	var id evidence.TelemetryIdentity
	if json.Unmarshal(p.Observation, &id) != nil {
		return err, false
	}
	kind := protocol.TelemetryKind(id.Resource)
	if kind == protocol.TelemetryProbe && !slices.Contains(peer.features, protocol.TelemetryFeatureProbeDependencies) {
		if sample, e := evidence.DecodeProbeEvidence(p.Observation); e == nil && sample.Spec.UsesExtendedDependencies() {
			return fmt.Errorf("Controller rejected extended probe telemetry (last authenticated poll advertised probe=%t, did not advertise %s); exact FIFO snapshot retained (sha256=%s); subsequent telemetry waits for compatible Controller, configured buffer eviction may still occur; preserve spool and database, restore compatible Controller to drain: %w", slices.Contains(peer.kinds, kind), protocol.TelemetryFeatureProbeDependencies, p.PayloadSHA256, err), true
		}
	}
	if kind != "" && kind != protocol.TelemetrySTL && !slices.Contains(peer.kinds, kind) {
		return fmt.Errorf("Controller did not advertise %s telemetry; inspect peer compatibility and rejection: %w", kind, err), false
	}
	return err, false
}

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
	peer := s.telemetryCapabilities.Load()
	// Older Controllers may accept the unknown route field while
	// decoding an empty historical LinkID. Do not silently downgrade
	// a typed route observation or acknowledge it as legacy evidence.
	// Preserve the prepared FIFO snapshot until a compatible peer polls.
	if p.TypedRouteAttachment && (peer == nil || !slices.Contains(peer.features, protocol.TelemetryFeatureTypedRouteAttachment)) {
		return previous, publicationFailure(p.TelemetryPosition, fmt.Errorf("typed route telemetry retained; Controller did not advertise %s (sha256=%s); restore compatible Controller to drain exact FIFO snapshot", protocol.TelemetryFeatureTypedRouteAttachment, p.PayloadSHA256))
	}
	if p.ResourceFeature != "" && (peer == nil || !slices.Contains(peer.features, p.ResourceFeature)) {
		return previous, publicationFailure(p.TelemetryPosition, fmt.Errorf("resource telemetry retained; Controller did not advertise %s (sha256=%s); restore compatible Controller to drain exact FIFO snapshot", p.ResourceFeature, p.PayloadSHA256))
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
	// Incompatible-shape rejection keeps the existing durable attempt
	// even if later collection evicts its ordinary queue record.
	err, retain := diagnoseTelemetryRejection(p, peer, err)
	if p.RequiresExtendedStorage() && (errors.Is(err, httpStatus(400)) || errors.Is(err, httpStatus(422))) {
		// A peer can change after polling. A strict legacy decoder
		// rejects the feature marker rather than ACKing a lossy projection.
		retain = true
		err = fmt.Errorf("extended resource telemetry rejected; exact snapshot retained (sha256=%s): %w", p.PayloadSHA256, err)
	}
	if err == nil && ack != p.TelemetryPosition {
		err = errors.New("controller telemetry acknowledgment identity mismatch")
	}
	if err != nil {
		// A fresh non-conflict failure does not pin a record through
		// a long partition. An uncertain recovered attempt must be
		// replayed exactly; compatibility rejection and failed cleanup
		// also leave the original durable snapshot.
		if fresh && !retain && ctx.Err() == nil {
			if releaseErr := spool.releaseDelivery(ctx); releaseErr != nil {
				// A closed window is normally quiet, but a failure to
				// release its prepared snapshot is diagnostic evidence.
				if errors.Is(err, errTelemetryPaused) {
					return previous, fmt.Errorf("telemetry snapshot release: %w", releaseErr)
				}
				err = errors.Join(err, releaseErr)
			}
		}
		return previous, publicationFailure(p.TelemetryPosition, err)
	}
	if err = spool.completeDelivery(ctx, ack); err != nil {
		return previous, publicationFailure(ack, err)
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
	defer func() {
		if ctx.Err() != nil {
			s.c.Telemetry.Delivery("stopped")
		}
	}()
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
						var failed *telemetryPublicationError
						if errors.As(err, &failed) {
							attrs = append(attrs, "stream", failed.stream, "sequence", failed.sequence)
						}
						slog.WarnContext(ctx, "telemetry delivery unavailable; management independent", append(attrs, syncFailureAttrs(err)...)...)
					}
					lastError = key
					if ctx.Err() == nil {
						if errors.Is(err, ErrTelemetryReconciliation) {
							s.c.Telemetry.Delivery("reconciliation_required")
						} else {
							s.c.Telemetry.Delivery("retrying")
						}
					}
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
				if next != previous && next.Stream != "" {
					s.c.Telemetry.Delivery("acknowledged")
				}
				idle := next == previous || next.Sequence == 0
				previous = next
				if idle {
					break
				}
			}
		}
	}
}
