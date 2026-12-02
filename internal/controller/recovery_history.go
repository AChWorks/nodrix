package controller

import (
	"context"
	"errors"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

// The count and proof check share the actual exported snapshot. Never
// mutate source history or reclassify omission as retention pruning.
// A retained accepted head must have its independent admission proof:
// otherwise a compact archive could strand an unresolved Agent retry.
// Full exports do not need the count or compact-scope check.
func observeTelemetryOmission(ctx context.Context, tx pgx.Tx) (int64, error) {
	if err := verifyTelemetryHeadProofs(ctx, tx); err != nil {
		return 0, err
	}
	var count int64
	err := tx.QueryRow(ctx, "SELECT count(*) FROM public.telemetry_observations").Scan(&count)
	return count, diagnostic.Wrap("recovery.history.count_omitted", err)
}

// Only the raw row at the accepted frontier can become independent
// retry evidence. Stream those rows (not every historical payload) and
// use the same digest implementation as intake. The left join also
// observes proof surviving an earlier compact restore. A pruned or
// empty head with no proof is legitimate; partial evidence is not.
// No mutation or inferred repair is allowed in the exported snapshot.
func verifyTelemetryHeadProofs(ctx context.Context, tx pgx.Tx) error {
	const stage = "recovery.history.head_proof"
	rows, err := tx.Query(ctx, `SELECT s.accepted_sequence,s.retained_head_sequence,s.retained_head_sha256,
 o.sequence,o.payload_sha256,o.payload
 FROM public.telemetry_streams s
 LEFT JOIN public.telemetry_observations o ON o.node=s.node AND o.epoch=s.epoch
  AND o.stream=s.stream AND o.sequence=s.accepted_sequence
 WHERE o.sequence IS NOT NULL OR s.retained_head_sequence IS NOT NULL OR s.retained_head_sha256 IS NOT NULL`)
	if err != nil {
		if diagnostic.Describe(err).SQLState == "42703" {
			return diagnostic.WithDetail(stage, "database_schema", "source does not have compact-history proof fields; use a full backup or reconcile the source schema", err)
		}
		return diagnostic.Wrap(stage, err)
	}
	defer rows.Close()
	for rows.Next() {
		var accepted int64
		var proofSequence, rawSequence *int64
		var proofDigest, rawDigest *string
		var payload []byte
		if err := rows.Scan(&accepted, &proofSequence, &proofDigest, &rawSequence, &rawDigest, &payload); err != nil {
			return diagnostic.Wrap(stage, err)
		}
		// A nonempty proof must bind the actual positive accepted
		// frontier, including when the original raw head is absent.
		if accepted <= 0 || proofSequence == nil || *proofSequence != accepted ||
			proofDigest == nil || !protocol.ValidDigest(*proofDigest) {
			return diagnostic.Known(stage, "conflict", errors.New("retained accepted head proof is inconsistent; use a full backup and reconcile source evidence"))
		}
		// A retained raw row provides an independent byte check. The
		// copied digest columns can agree while both are wrong.
		if rawSequence != nil && (rawDigest == nil || *rawDigest != *proofDigest || protocol.Digest(payload) != *proofDigest) {
			return diagnostic.Known(stage, "conflict", errors.New("retained accepted head payload and proof disagree; use a full backup and reconcile source evidence"))
		}
	}
	return diagnostic.Wrap(stage, rows.Err())
}
