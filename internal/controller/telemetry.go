package controller

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

var ErrTelemetryConflict = errors.New("telemetry publication or stream conflict; retain spool for reconciliation")

// Upgrade an explicitly asynchronous session, preserving any stronger
// replication policy. Intake and history maintenance share this contract.
func requireDurableCommit(ctx context.Context, tx pgx.Tx) error {
	_, err := tx.Exec(ctx, "SELECT set_config('synchronous_commit','on',true) WHERE current_setting('synchronous_commit')='off'")
	return err
}

// AcceptTelemetry is advisory evidence only. Authenticate at the existing
// remote boundary and recheck the active node within the transaction,
// serializing revocation with admission. No authority or job state changes.
func (s *Store) AcceptTelemetry(ctx context.Context, node string, p protocol.TelemetryPublication) (protocol.TelemetryPosition, error) {
	var empty protocol.TelemetryPosition
	if node != p.Node || s.epoch != p.Epoch {
		return empty, diagnostic.Known("telemetry.validate_scope", "denied", ErrDenied)
	}
	if err := p.Validate(); err != nil {
		return empty, diagnostic.Known("telemetry.validate_publication", "validation", err)
	}
	var observation evidence.TelemetryIdentity
	var probeDependencyKey string
	var probeScopeKeys []string
	if p.Sequence != 0 {
		if err := json.Unmarshal(p.Observation, &observation); err != nil {
			return empty, diagnostic.WithDetail("telemetry.decode_observation", "validation", "invalid typed telemetry observation", err)
		}
		if observation.Node != node || observation.Epoch != s.epoch {
			return empty, diagnostic.Known("telemetry.validate_observation_scope", "denied", ErrDenied)
		}
		var shapeErr error
		if protocol.TelemetryKind(observation.Resource) == protocol.TelemetryProbe {
			var sample evidence.ProbeEvidence
			sample, shapeErr = evidence.DecodeProbeEvidence(p.Observation)
			if shapeErr == nil {
				probeScopeKeys = sample.Spec.RetainedScopeKeys()
				if sample.Spec.Dependency != nil {
					probeDependencyKey = sample.Spec.Dependency.Key()
				}
			}
		} else {
			shapeErr = observation.ValidatePayload(p.Observation)
		}
		if err := shapeErr; err != nil {
			return empty, diagnostic.WithDetail("telemetry.validate_observation", "validation", "invalid typed telemetry observation; inspect resource kind and acquisition fields", err)
		}
		// Do not use the stricter rate-qualification predicate here.
		// Unknown/gap/retired samples and regressed wall time are evidence.
	}
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return empty, diagnostic.Wrap("telemetry.begin", err)
	}
	defer tx.Rollback(ctx)
	// KEY SHARE protects identity from revocation/deletion, not the
	// management writer lock. The independent stream row serializes
	// intake; ordinary management need not wait for telemetry storage.
	if err = s.lockActiveNodeFor(ctx, tx, node, "FOR KEY SHARE NOWAIT"); err != nil {
		return empty, diagnostic.Wrap("telemetry.lock_node", err)
	}
	// ACK requires at least a local durable commit. Upgrade an explicitly
	// asynchronous session without weakening a stricter replication policy.
	// No global configuration change.
	if err = requireDurableCommit(ctx, tx); err != nil {
		return empty, diagnostic.Wrap("telemetry.durable_commit_policy", err)
	}
	if _, err = tx.Exec(ctx, `INSERT INTO telemetry_streams(node,epoch,stream)
VALUES($1,$2,$3) ON CONFLICT DO NOTHING`, node, p.Epoch, p.Stream); err != nil {
		return empty, diagnostic.Wrap("telemetry.initialize_stream", err)
	}
	var last, dropped, accepted int64
	var headDigest *string
	var headSequence *int64
	if err = tx.QueryRow(ctx, `SELECT last_sequence,dropped,accepted_sequence,retained_head_sha256,retained_head_sequence FROM telemetry_streams
WHERE node=$1 AND epoch=$2 AND stream=$3 FOR UPDATE NOWAIT`, node, p.Epoch, p.Stream).Scan(&last, &dropped, &accepted, &headDigest, &headSequence); err != nil {
		return empty, diagnostic.Wrap("telemetry.lock_stream", err)
	}
	regressed := p.LastSequence < last || p.Dropped < dropped
	if p.Sequence > 0 && p.Sequence <= accepted {
		var retained []byte
		err = tx.QueryRow(ctx, `SELECT payload FROM telemetry_observations
WHERE node=$1 AND epoch=$2 AND stream=$3 AND sequence=$4`, node, p.Epoch, p.Stream, p.Sequence).Scan(&retained)
		if errors.Is(err, pgx.ErrNoRows) {
			// A compact recovery bundle deliberately omits raw history.
			// The separately retained frontier digest proves only this
			// exact accepted head, never an arbitrary earlier sequence.
			// Validate already checked SHA256 against the submitted bytes.
			// Ordinary history pruning clears proof when it prunes the head.
			if p.Sequence != accepted || headSequence == nil || *headSequence != p.Sequence || headDigest == nil || *headDigest != p.PayloadSHA256 {
				return empty, fmt.Errorf("%w: sequence absent below accepted frontier", ErrTelemetryConflict)
			}
		} else if err != nil {
			return empty, diagnostic.Wrap("telemetry.read_retained", err)
		} else if !bytes.Equal(retained, p.Observation) {
			return empty, fmt.Errorf("%w: retained payload differs", ErrTelemetryConflict)
		}
		// An exact retained or independently proven head retry is accepted
		// even if its snapshot is stale. Do not regress stream progress.
	} else {
		if regressed {
			return empty, fmt.Errorf("%w: allocation or loss snapshot regressed", ErrTelemetryConflict)
		}
		if p.Sequence != 0 {
			// Stamp only first admission. A replay must never refresh
			// the source-age bound, even after an uncertain ACK.
			receiptClock := s.sourceClock.stamp(receiptClockScope(node, p.Epoch, observation.Resource, p.Stream, p.Sequence, p.PayloadSHA256)...)
			if _, err = tx.Exec(ctx, `INSERT INTO telemetry_observations(node,epoch,stream,sequence,resource,started_at,observed_at,payload,payload_sha256,receipt_clock,probe_dependency_key,probe_scope_keys)
VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,NULLIF($10,''),NULLIF($11,''),$12)`, node, p.Epoch, p.Stream, p.Sequence, observation.Resource,
				observation.StartedAt, observation.ObservedAt, []byte(p.Observation), p.PayloadSHA256, receiptClock, probeDependencyKey, probeScopeKeys); err != nil {
				return empty, diagnostic.Wrap("telemetry.insert_observation", err)
			}
			accepted = p.Sequence
			headDigest = &p.PayloadSHA256
			headSequence = &p.Sequence
		}
	}
	if !regressed {
		if _, err = tx.Exec(ctx, `UPDATE telemetry_streams SET last_sequence=$4,dropped=$5,accepted_sequence=$6,retained_head_sha256=$7,retained_head_sequence=$8,reported_at=clock_timestamp()
WHERE node=$1 AND epoch=$2 AND stream=$3`, node, p.Epoch, p.Stream, p.LastSequence, p.Dropped, accepted, headDigest, headSequence); err != nil {
			return empty, diagnostic.Wrap("telemetry.update_stream", err)
		}
	}
	if err = tx.Commit(ctx); err != nil {
		return empty, diagnostic.Wrap("telemetry.commit", err)
	}
	return p.TelemetryPosition, nil
}
