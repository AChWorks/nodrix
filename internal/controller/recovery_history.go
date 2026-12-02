package controller

import (
	"context"
	"errors"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/jackc/pgx/v5"
)

// The count and proof check share the actual exported snapshot. Never
// mutate source history or reclassify omission as retention pruning.
// A retained accepted head must have its independent admission proof:
// otherwise a compact archive could strand an unresolved Agent retry.
// Full exports do not need the count or compact-scope check.
func observeTelemetryOmission(ctx context.Context, tx pgx.Tx) (int64, error) {
	var missingProof bool
	err := tx.QueryRow(ctx, `SELECT EXISTS(
 SELECT 1 FROM public.telemetry_streams s
 JOIN public.telemetry_observations o ON o.node=s.node AND o.epoch=s.epoch
  AND o.stream=s.stream AND o.sequence=s.accepted_sequence
 WHERE s.retained_head_sequence IS DISTINCT FROM o.sequence
  OR s.retained_head_sha256 IS DISTINCT FROM o.payload_sha256
  OR s.retained_head_sha256 IS NULL
  OR s.retained_head_sha256 !~ '^[0-9a-f]{64}$'
 )`).Scan(&missingProof)
	if err != nil {
		return 0, diagnostic.Wrap("recovery.history.head_proof", err)
	}
	if missingProof {
		return 0, diagnostic.Known("recovery.history.head_proof", "conflict", errors.New("retained accepted head proof is inconsistent; use a full backup and reconcile source evidence"))
	}
	var count int64
	err = tx.QueryRow(ctx, "SELECT count(*) FROM public.telemetry_observations").Scan(&count)
	return count, diagnostic.Wrap("recovery.history.count_omitted", err)
}
