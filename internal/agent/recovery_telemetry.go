package agent

import (
	"context"
	"database/sql"
	"errors"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/AChWorks/nodrix/internal/recovery"
)

// Additional evidence from the same verified immutable staged spool.
// An unavailable projection must not prevent ordinary valid staging
// or erase the independently observed management journal.
func observeOfflineTelemetry(ctx context.Context, path, node, epoch string, version int) *recovery.AgentTelemetryObservation {
	v, err := readOfflineTelemetry(ctx, path, node, epoch, version)
	if err != nil {
		d := diagnostic.Describe(err)
		return &recovery.AgentTelemetryObservation{State: "spool_evidence_unavailable", FailureStage: d.Stage, FailureClass: d.Class}
	}
	return &recovery.AgentTelemetryObservation{State: "spool_observed", Evidence: &v}
}

func readOfflineTelemetry(ctx context.Context, path, node, epoch string, version int) (out recovery.AgentTelemetryEvidence, err error) {
	db, err := sql.Open("sqlite", sqliteRecoveryURI(path, "ro", true))
	if err != nil {
		return out, sqliteFailure("agent.recovery.telemetry.open_projection", err)
	}
	defer func() { err = errors.Join(err, sqliteFailure("agent.recovery.telemetry.close_projection", db.Close())) }()
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return out, sqliteFailure("agent.recovery.telemetry.begin_projection", err)
	}
	defer tx.Rollback()
	out.SchemaVersion = version
	stats, err := readTelemetryStats(ctx, tx)
	if err != nil {
		return out, sqliteFailure("agent.recovery.telemetry.stats", err)
	}
	out.QueuedBytes = stats.QueuedBytes
	if err := tx.QueryRowContext(ctx, "SELECT count(*),coalesce(max(seq),0) FROM telemetry_outbox").Scan(&out.QueuedCount, &out.HighestQueued); err != nil {
		return out, sqliteFailure("agent.recovery.telemetry.queue", err)
	}
	// Reuse the exact runtime FIFO/status projection; no startup,
	// delivery creation, queue budget application or ACK.
	projection := TelemetrySpool{node: node, epoch: epoch}
	next, err := projection.publicationFrom(ctx, tx)
	if err != nil {
		return out, err
	}
	if next.Validate() != nil {
		return out, diagnostic.Known("agent.recovery.telemetry.queue_head", "validation", errors.New("saved FIFO publication is invalid"))
	}
	out.Next = next.TelemetryPosition
	// V1 did not have durable pending delivery evidence.
	if telemetrySchemaHasDelivery(version) {
		pending, conflicted, exists, err := readDelivery(ctx, tx)
		if err != nil {
			return out, err
		}
		if exists {
			attempt := recovery.SavedTelemetryAttempt{Position: pending.TelemetryPosition, Conflicted: conflicted, QueueState: "status_only"}
			if pending.Sequence > 0 {
				var payload []byte
				err = tx.QueryRowContext(ctx, "SELECT payload FROM telemetry_outbox WHERE seq=?", pending.Sequence).Scan(&payload)
				switch {
				case errors.Is(err, sql.ErrNoRows):
					attempt.QueueState = "not_retained"
				case err != nil:
					return out, sqliteFailure("agent.recovery.telemetry.pending_queue", err)
				case protocol.Digest(payload) == pending.PayloadSHA256:
					attempt.QueueState = "matching_retained_digest"
				default:
					attempt.QueueState = "different_retained_payload"
				}
			}
			out.Pending = &attempt
		}
	}
	return out, sqliteFailure("agent.recovery.telemetry.commit_projection", tx.Commit())
}
