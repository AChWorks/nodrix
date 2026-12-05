package agent

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
)

var ErrTelemetryReconciliation = errors.New("telemetry stream requires explicit reconciliation")

// readDelivery returns the one bounded durable network snapshot. It is
// independent of the lossy queue, including when the head was evicted.
func readDelivery(ctx context.Context, q telemetryQuery) (p protocol.TelemetryPublication, conflicted, exists bool, err error) {
	var raw []byte
	err = q.QueryRowContext(ctx, "SELECT publication,conflicted_at IS NOT NULL FROM telemetry_delivery WHERE singleton=1").Scan(&raw, &conflicted)
	if errors.Is(err, sql.ErrNoRows) {
		return p, false, false, nil
	}
	if err != nil {
		return p, false, false, sqliteFailure("telemetry.read_delivery", err)
	}
	err = json.Unmarshal(raw, &p)
	return p, conflicted, true, diagnostic.Wrap("telemetry.decode_delivery", err)
}

// DeliveryConflict exposes the durable reconciliation boundary to the
// runtime without contacting the Controller or changing queue state.
func (s *TelemetrySpool) DeliveryConflict(ctx context.Context) error {
	p, conflicted, _, err := readDelivery(ctx, s.db)
	if err != nil {
		return err
	}
	if conflicted {
		return conflictError(p)
	}
	return nil
}

func conflictError(p protocol.TelemetryPublication) error {
	return fmt.Errorf("%w: stream %s sequence %d digest %s; archive owned spool before deliberate new incarnation", ErrTelemetryReconciliation, p.Stream, p.Sequence, p.PayloadSHA256)
}

// prepareDelivery persists the exact attempt before network admission.
// No request can start if this fails. A fresh ordinary failure may release
// the snapshot; a recovered/uncertain attempt or an actual extended-shape
// rejection with missing peer capability is retried exactly. A
// conflicting attempt is never released by the normal delivery loop.
func (s *TelemetrySpool) prepareDelivery(ctx context.Context, previous protocol.TelemetryPosition) (p protocol.TelemetryPublication, fresh, send bool, err error) {
	if s.conflictPending {
		if err = s.markConflict(ctx); err != nil {
			return p, false, false, errors.Join(ErrTelemetryReconciliation, err)
		}
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return p, false, false, sqliteFailure("telemetry.prepare_begin", err)
	}
	defer tx.Rollback()
	p, conflicted, exists, err := readDelivery(ctx, tx)
	if err != nil {
		return p, false, false, err
	}
	if exists {
		if conflicted {
			return p, false, false, conflictError(p)
		}
		return p, false, true, nil
	}
	p, err = s.publicationFrom(ctx, tx)
	if err != nil {
		return p, false, false, err
	}
	if p.Sequence == 0 && p.Stream == previous.Stream && p.LastSequence == previous.LastSequence && p.Dropped == previous.Dropped {
		return p, false, false, nil
	}
	raw, err := json.Marshal(p)
	if err != nil {
		return p, false, false, diagnostic.Wrap("telemetry.encode_delivery", err)
	}
	if p.ResourceFeature == protocol.ResourceFeatureFRPRegistration {
		if err = requireRegistrationTelemetry(ctx, tx); err != nil {
			return p, false, false, err
		}
	} else if p.RequiresExtendedStorage() {
		if err = requireTypedTelemetry(ctx, tx); err != nil {
			return p, false, false, err
		}
	}
	if _, err = tx.ExecContext(ctx, "INSERT INTO telemetry_delivery VALUES(1,?,?,NULL)", raw, time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
		return p, false, false, sqliteFailure("telemetry.insert_delivery", err)
	}
	err = tx.Commit()
	return p, true, err == nil, sqliteFailure("telemetry.prepare_commit", err)
}

func (s *TelemetrySpool) markConflict(ctx context.Context) error {
	s.conflictPending = true
	tag, err := s.db.ExecContext(ctx, "UPDATE telemetry_delivery SET conflicted_at=coalesce(conflicted_at,?) WHERE singleton=1", time.Now().UTC().Format(time.RFC3339Nano))
	if err != nil {
		return sqliteFailure("telemetry.mark_conflict", err)
	}
	n, err := tag.RowsAffected()
	if err != nil {
		return sqliteFailure("telemetry.mark_conflict_rows", err)
	}
	if n != 1 {
		return errors.New("telemetry conflict snapshot not found")
	}
	s.conflictPending = false
	return nil
}

func (s *TelemetrySpool) releaseDelivery(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, "DELETE FROM telemetry_delivery WHERE singleton=1 AND conflicted_at IS NULL")
	return sqliteFailure("telemetry.release_delivery", err)
}

func (s *TelemetrySpool) completeDelivery(ctx context.Context, p protocol.TelemetryPosition) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return sqliteFailure("telemetry.complete_begin", err)
	}
	defer tx.Rollback()
	pending, conflicted, exists, err := readDelivery(ctx, tx)
	if err != nil {
		return err
	}
	if !exists || conflicted || pending.TelemetryPosition != p {
		return errors.New("telemetry delivery snapshot mismatch")
	}
	if p.Sequence > 0 {
		if err = s.ack(ctx, tx, p.Stream, p.Sequence); err != nil {
			return err
		}
	}
	if _, err = tx.ExecContext(ctx, "DELETE FROM telemetry_delivery WHERE singleton=1"); err != nil {
		return sqliteFailure("telemetry.delete_delivery", err)
	}
	return sqliteFailure("telemetry.complete_commit", tx.Commit())
}
