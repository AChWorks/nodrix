package controller

import (
	"context"
	"encoding/json"
	"errors"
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
	Query      CounterHistoryQuery
	Epoch      string
	SnapshotAt time.Time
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
	out := CounterHistory{Query: q, Epoch: s.epoch}
	if !protocol.ValidID(q.Node) || protocol.TelemetryKind(q.Resource) != protocol.TelemetrySTL {
		return CounterHistory{}, errHistoryQuery
	}
	if err := q.Range.Validate(); err != nil {
		return CounterHistory{}, diagnostic.Known("counter_history.validate_range", "validation", err)
	}
	snapshot, err := readCounterSnapshot(ctx, s, q.Node, q.Resource, func(v evidence.ManagedLinkEvidence) (string, string, string) {
		return v.Node, v.Epoch, v.Resource
	})
	if err != nil {
		return CounterHistory{}, err
	}
	out.SnapshotAt = snapshot.SnapshotAt
	out.Streams, out.References, out.Observations = snapshot.Streams, snapshot.References, snapshot.Observations
	out.Analysis, err = evidence.AnalyzeLinkCounterHistory(ctx, out.Observations, q.Range)
	if err != nil {
		return CounterHistory{}, diagnostic.Wrap("counter_history.analyze", err)
	}
	return out, nil
}

// The existing raw-history snapshot contract is shared by the internal
// analytical consumers. The resource-specific caller selects its type;
// bytes are verified before decoding and scope is checked afterwards.
type counterHistorySnapshot[T any] struct {
	SnapshotAt   time.Time
	Streams      []TelemetryStreamState
	References   []CounterObservationRef
	Observations []T
}

func readCounterSnapshot[T any](ctx context.Context, s *Store, nodeID, resource string, identity func(T) (string, string, string)) (counterHistorySnapshot[T], error) {
	out := counterHistorySnapshot[T]{Streams: []TelemetryStreamState{}, References: []CounterObservationRef{}, Observations: []T{}}
	tx, err := s.db.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return counterHistorySnapshot[T]{}, diagnostic.Wrap("counter_history.begin_snapshot", err)
	}
	defer tx.Rollback(ctx)
	var node string
	if err = tx.QueryRow(ctx, "SELECT id,clock_timestamp() FROM nodes WHERE id=$1", nodeID).Scan(&node, &out.SnapshotAt); err != nil {
		return counterHistorySnapshot[T]{}, diagnostic.Wrap("counter_history.read_node", err)
	}
	rows, err := tx.Query(ctx, `SELECT stream,last_sequence,dropped,accepted_sequence,reported_at,pruned_count,last_pruned_at
FROM telemetry_streams WHERE node=$1 AND epoch=$2 ORDER BY stream`, nodeID, s.epoch)
	if err != nil {
		return counterHistorySnapshot[T]{}, diagnostic.Wrap("counter_history.query_streams", err)
	}
	for rows.Next() {
		var st TelemetryStreamState
		if err = rows.Scan(&st.Stream, &st.LastSequence, &st.Dropped, &st.AcceptedSequence, &st.ReportedAt, &st.PrunedCount, &st.LastPrunedAt); err != nil {
			rows.Close()
			return counterHistorySnapshot[T]{}, diagnostic.Wrap("counter_history.scan_stream", err)
		}
		out.Streams = append(out.Streams, st)
	}
	rows.Close()
	if err = rows.Err(); err != nil {
		return counterHistorySnapshot[T]{}, diagnostic.Wrap("counter_history.iterate_streams", err)
	}
	rows, err = tx.Query(ctx, `SELECT stream,sequence,received_at,payload,payload_sha256
FROM telemetry_observations WHERE node=$1 AND epoch=$2 AND resource=$3 ORDER BY stream,sequence`, nodeID, s.epoch, resource)
	if err != nil {
		return counterHistorySnapshot[T]{}, diagnostic.Wrap("counter_history.query_observations", err)
	}
	for rows.Next() {
		var ref CounterObservationRef
		var raw []byte
		var sample T
		if err = rows.Scan(&ref.Stream, &ref.Sequence, &ref.ReceivedAt, &raw, &ref.PayloadSHA256); err != nil {
			rows.Close()
			return counterHistorySnapshot[T]{}, diagnostic.Wrap("counter_history.scan_observation", err)
		}
		if protocol.Digest(raw) != ref.PayloadSHA256 {
			rows.Close()
			return counterHistorySnapshot[T]{}, diagnostic.Known("counter_history.verify_digest", "integrity", errors.New("retained observation payload digest mismatch"))
		}
		if err = json.Unmarshal(raw, &sample); err != nil {
			rows.Close()
			return counterHistorySnapshot[T]{}, diagnostic.Wrap("counter_history.decode_observation", err)
		}
		node, epoch, key := identity(sample)
		if node != nodeID || epoch != s.epoch || key != resource {
			rows.Close()
			return counterHistorySnapshot[T]{}, diagnostic.Known("counter_history.verify_scope", "integrity", errors.New("retained observation scope mismatch"))
		}
		out.References = append(out.References, ref)
		out.Observations = append(out.Observations, sample)
	}
	rows.Close()
	if err = rows.Err(); err != nil {
		return counterHistorySnapshot[T]{}, diagnostic.Wrap("counter_history.iterate_observations", err)
	}
	if err = tx.Commit(ctx); err != nil {
		return counterHistorySnapshot[T]{}, diagnostic.Wrap("counter_history.commit_snapshot", err)
	}
	return out, nil
}

// NodeResourceHistoryQuery is internal only; an omitted native range
// selects gauge snapshots. Resource selection remains the typed node
// singleton and the caller supplies the cancellation budget.
type NodeResourceHistoryQuery struct {
	Node  string
	Range *evidence.NodeCounterRange
}
type NodeResourceHistory struct {
	Query        NodeResourceHistoryQuery
	Epoch        string
	SnapshotAt   time.Time
	Streams      []TelemetryStreamState
	References   []CounterObservationRef
	Observations []evidence.NodeResourceEvidence
	Analysis     evidence.NodeResourceHistory
}

func (s *Store) ReadNodeResourceHistory(ctx context.Context, q NodeResourceHistoryQuery) (NodeResourceHistory, error) {
	if !protocol.ValidID(q.Node) {
		return NodeResourceHistory{}, errHistoryQuery
	}
	if q.Range != nil {
		if err := q.Range.Validate(); err != nil {
			return NodeResourceHistory{}, diagnostic.Known("node_history.validate_range", "validation", err)
		}
		query := q.Range.Clone()
		q.Range = &query
	}
	snapshot, err := readCounterSnapshot(ctx, s, q.Node, protocol.TelemetryNodeResource, func(v evidence.NodeResourceEvidence) (string, string, string) {
		return v.Node, v.Epoch, v.Resource
	})
	if err != nil {
		return NodeResourceHistory{}, err
	}
	analysis, err := evidence.AnalyzeNodeResourceHistory(ctx, snapshot.Observations, q.Range)
	if err != nil {
		return NodeResourceHistory{}, diagnostic.Wrap("node_history.analyze", err)
	}
	return NodeResourceHistory{Query: q, Epoch: s.epoch, SnapshotAt: snapshot.SnapshotAt, Streams: snapshot.Streams, References: snapshot.References, Observations: snapshot.Observations, Analysis: analysis}, nil
}
