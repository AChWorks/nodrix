package controller

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

// CounterHistoryQuery scopes an internal analytical read to one resource
// and one native clock domain. No new external API or UI is implied.
type CounterHistoryQuery struct {
	Node, Resource string
	Range          evidence.CounterRange
}

// CounterObservationRef retains the exact raw history identity and first
// Controller receipt time, separately from the typed acquisition itself.
// The payload digest addresses bytes, not a re-encoded sample.
type CounterObservationRef struct {
	Stream        string
	Sequence      int64
	PayloadSHA256 string
	ReceivedAt    time.Time
}

type CounterHistory struct {
	Query CounterHistoryQuery
	Epoch string
	// Streams are node-wide snapshot metadata, NOT resource-specific loss
	// attribution. A pruned raw observation may no longer be retrievable.
	Streams      []TelemetryStreamState
	References   []CounterObservationRef
	Observations []evidence.ManagedLinkEvidence
	Analysis     evidence.LinkCounterHistory
}

// ReadCounterHistory is query-time derivation. One read-only repeatable
// read snapshot binds frontiers, retained observations and provenance.
// Release the DB transaction before CPU derivation; no writer/authority
// locks, durable derived rows, ACK changes or cross-page snapshot claims.
// The caller supplies the request/cancellation budget.
func (s *Store) ReadCounterHistory(ctx context.Context, q CounterHistoryQuery) (CounterHistory, error) {
	out := CounterHistory{Query: q, Epoch: s.epoch, Streams: []TelemetryStreamState{}, References: []CounterObservationRef{}, Observations: []evidence.ManagedLinkEvidence{}}
	if !protocol.ValidID(q.Node) || !strings.HasPrefix(q.Resource, "stl:") || !protocol.ValidSTLLinkID(strings.TrimPrefix(q.Resource, "stl:")) {
		return CounterHistory{}, errHistoryQuery
	}
	if err := q.Range.Validate(); err != nil {
		return CounterHistory{}, diagnostic.Known("counter_history.validate_range", "validation", err)
	}
	tx, err := s.db.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return CounterHistory{}, diagnostic.Wrap("counter_history.begin_snapshot", err)
	}
	defer tx.Rollback(ctx)
	var node string
	if err = tx.QueryRow(ctx, "SELECT id FROM nodes WHERE id=$1", q.Node).Scan(&node); err != nil {
		return CounterHistory{}, diagnostic.Wrap("counter_history.read_node", err)
	}
	rows, err := tx.Query(ctx, `SELECT stream,last_sequence,dropped,accepted_sequence,reported_at,pruned_count,last_pruned_at
FROM telemetry_streams WHERE node=$1 AND epoch=$2 ORDER BY stream`, q.Node, s.epoch)
	if err != nil {
		return CounterHistory{}, diagnostic.Wrap("counter_history.query_streams", err)
	}
	for rows.Next() {
		var st TelemetryStreamState
		if err = rows.Scan(&st.Stream, &st.LastSequence, &st.Dropped, &st.AcceptedSequence, &st.ReportedAt, &st.PrunedCount, &st.LastPrunedAt); err != nil {
			rows.Close()
			return CounterHistory{}, diagnostic.Wrap("counter_history.scan_stream", err)
		}
		out.Streams = append(out.Streams, st)
	}
	rows.Close()
	if err = rows.Err(); err != nil {
		return CounterHistory{}, diagnostic.Wrap("counter_history.iterate_streams", err)
	}
	rows, err = tx.Query(ctx, `SELECT stream,sequence,received_at,payload,payload_sha256
FROM telemetry_observations WHERE node=$1 AND epoch=$2 AND resource=$3 ORDER BY stream,sequence`, q.Node, s.epoch, q.Resource)
	if err != nil {
		return CounterHistory{}, diagnostic.Wrap("counter_history.query_observations", err)
	}
	for rows.Next() {
		var ref CounterObservationRef
		var raw []byte
		var sample evidence.ManagedLinkEvidence
		if err = rows.Scan(&ref.Stream, &ref.Sequence, &ref.ReceivedAt, &raw, &ref.PayloadSHA256); err != nil {
			rows.Close()
			return CounterHistory{}, diagnostic.Wrap("counter_history.scan_observation", err)
		}
		if protocol.Digest(raw) != ref.PayloadSHA256 {
			rows.Close()
			return CounterHistory{}, diagnostic.Known("counter_history.verify_digest", "integrity", errors.New("retained observation payload digest mismatch"))
		}
		if err = json.Unmarshal(raw, &sample); err != nil {
			rows.Close()
			return CounterHistory{}, diagnostic.Wrap("counter_history.decode_observation", err)
		}
		if sample.Node != q.Node || sample.Epoch != s.epoch || sample.Resource != q.Resource {
			rows.Close()
			return CounterHistory{}, diagnostic.Known("counter_history.verify_scope", "integrity", errors.New("retained observation scope mismatch"))
		}
		out.References = append(out.References, ref)
		out.Observations = append(out.Observations, sample)
	}
	rows.Close()
	if err = rows.Err(); err != nil {
		return CounterHistory{}, diagnostic.Wrap("counter_history.iterate_observations", err)
	}
	if err = tx.Commit(ctx); err != nil {
		return CounterHistory{}, diagnostic.Wrap("counter_history.commit_snapshot", err)
	}
	out.Analysis, err = evidence.AnalyzeLinkCounterHistory(ctx, out.Observations, q.Range)
	if err != nil {
		return CounterHistory{}, diagnostic.Wrap("counter_history.analyze", err)
	}
	return out, nil
}
