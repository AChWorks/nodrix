package controller

import (
	"context"
	"errors"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/AChWorks/nodrix/internal/recovery"
	"github.com/jackc/pgx/v5"
)

// Read stream frontiers, not the entire retained telemetry history. For
// the selected spool compare only the next FIFO/status publication and
// any distinct durable pending publication; other stream incarnations
// remain separate. Same snapshot and scope as the management comparison.
func readRestoredTelemetry(ctx context.Context, tx pgx.Tx, node, epoch string, agent *recovery.AgentTelemetryObservation) (out recovery.TelemetryComparison, err error) {
	out.Agent = agent
	out.ControllerStreams = []recovery.SavedTelemetryStream{}
	rows, err := tx.Query(ctx, `SELECT stream,last_sequence,dropped,accepted_sequence,pruned_count,
retained_head_sequence,retained_head_sha256 FROM public.telemetry_streams
WHERE node=$1 AND epoch=$2 ORDER BY stream`, node, epoch)
	if err != nil {
		return out, diagnostic.Wrap("recovery.telemetry.controller_streams", err)
	}
	for rows.Next() {
		var v recovery.SavedTelemetryStream
		if err := rows.Scan(&v.Stream, &v.LastSequence, &v.Dropped, &v.AcceptedSequence, &v.PrunedCount, &v.HeadSequence, &v.HeadSHA256); err != nil {
			rows.Close()
			return out, diagnostic.Wrap("recovery.telemetry.controller_stream", err)
		}
		out.ControllerStreams = append(out.ControllerStreams, v)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return out, diagnostic.Wrap("recovery.telemetry.controller_streams", err)
	}
	switch {
	case agent == nil:
		out.State = "spool_evidence_not_selected"
		return out, nil
	case agent.Evidence == nil:
		out.State = agent.State
		return out, nil
	}
	positions := agent.Evidence
	if positions.Next.Node != node || positions.Next.Epoch != epoch ||
		(positions.Pending != nil && (positions.Pending.Position.Node != node ||
			positions.Pending.Position.Epoch != epoch || positions.Pending.Position.Stream != positions.Next.Stream)) {
		out.State = "spool_identity_different"
		return out, nil
	}
	var stream *recovery.SavedTelemetryStream
	for i := range out.ControllerStreams {
		if out.ControllerStreams[i].Stream == positions.Next.Stream {
			stream = &out.ControllerStreams[i]
			break
		}
	}
	// Cache only the digest evidence for the at most two requested
	// sequences; the payload bytes never appear in the report.
	observed := map[int64]*recovery.SavedTelemetryPayload{}
	compare := func(p protocol.TelemetryPosition) (*recovery.TelemetryPositionComparison, error) {
		if stream != nil && p.Sequence > 0 && p.Sequence <= stream.AcceptedSequence {
			if _, ok := observed[p.Sequence]; !ok {
				var payload []byte
				var digest string
				err := tx.QueryRow(ctx, `SELECT payload,payload_sha256 FROM public.telemetry_observations
WHERE node=$1 AND epoch=$2 AND stream=$3 AND sequence=$4`, node, epoch, p.Stream, p.Sequence).Scan(&payload, &digest)
				switch {
				case errors.Is(err, pgx.ErrNoRows):
					observed[p.Sequence] = nil
				case err != nil:
					return nil, diagnostic.Wrap("recovery.telemetry.controller_payload", err)
				default:
					observed[p.Sequence] = &recovery.SavedTelemetryPayload{Digest: protocol.Digest(payload), RecordedDigest: digest}
				}
			}
		}
		v := recovery.CompareTelemetryPosition(p, stream, observed[p.Sequence])
		return &v, nil
	}
	out.Next, err = compare(positions.Next)
	if err != nil {
		return out, err
	}
	if positions.Pending != nil {
		out.Pending, err = compare(positions.Pending.Position)
		if err != nil {
			return out, err
		}
	}
	out.State = "compared_saved_evidence"
	return out, nil
}
