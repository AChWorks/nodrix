package controller

import (
	"context"
	"slices"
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
type CounterObservationRef = evidence.ObservationRef

// CounterHistory owns one sealed source and its qualified analysis. The
// inspection DTO is detached, and has no evaluation methods.
type CounterHistory struct {
	query      CounterHistoryQuery
	epoch      string
	snapshotAt time.Time
	streams    []TelemetryStreamState
	qualified  evidence.QualifiedLinkHistory
}
type CounterHistoryView struct {
	Query      CounterHistoryQuery
	Epoch      string
	SnapshotAt time.Time
	// Streams are node-wide metadata, not resource-specific loss attribution.
	Streams      []TelemetryStreamState
	References   []CounterObservationRef
	Observations []evidence.ManagedLinkEvidence
	Analysis     evidence.LinkCounterHistory
}

func copyStreamStates(s []TelemetryStreamState) []TelemetryStreamState {
	out := slices.Clone(s)
	for i := range out {
		if p := out[i].LastPrunedAt; p != nil {
			v := *p
			out[i].LastPrunedAt = &v
		}
	}
	return out
}

// Streams returns detached frontier metadata without copying observations.
func (h CounterHistory) Streams() []TelemetryStreamState       { return copyStreamStates(h.streams) }
func (h CounterHistory) Analysis() evidence.LinkCounterHistory { return h.qualified.Analysis() }
func (h CounterHistory) View() CounterHistoryView {
	source := h.qualified.Source()
	return CounterHistoryView{Query: h.query, Epoch: h.epoch, SnapshotAt: h.snapshotAt, Streams: copyStreamStates(h.streams),
		References: source.References(), Observations: source.Observations(), Analysis: h.qualified.Analysis()}
}
func (h CounterHistory) Provenance() evidence.PublicationProvenance {
	return h.qualified.Source().Provenance()
}
func (h CounterHistory) Observation(i int) (evidence.ManagedLinkEvidence, bool) {
	return h.qualified.Source().Observation(i)
}

// ReadCounterHistory is query-time derivation. One read-only repeatable
// read snapshot binds frontiers, retained observations and provenance.
// Release the DB transaction before CPU derivation; no writer/authority
// locks, durable derived rows, ACK changes or cross-page snapshot claims.
// The caller supplies the request/cancellation budget.
func (s *Store) ReadCounterHistory(ctx context.Context, q CounterHistoryQuery) (CounterHistory, error) {
	out := CounterHistory{query: q, epoch: s.epoch}
	if !protocol.ValidID(q.Node) || protocol.TelemetryKind(q.Resource) != protocol.TelemetrySTL {
		return CounterHistory{}, errHistoryQuery
	}
	if err := q.Range.Validate(); err != nil {
		return CounterHistory{}, diagnostic.Known("counter_history.validate_range", "validation", err)
	}
	snapshot, err := readCounterSnapshot[evidence.ManagedLinkEvidence](ctx, s, q.Node, q.Resource)
	if err != nil {
		return CounterHistory{}, err
	}
	out.snapshotAt = snapshot.SnapshotAt
	out.streams = snapshot.Streams
	out.qualified, err = evidence.QualifyLinkHistory(ctx, snapshot.Source, q.Range)
	if err != nil {
		return CounterHistory{}, diagnostic.Wrap("counter_history.analyze", err)
	}
	return out, nil
}

// The existing raw-history snapshot contract is shared by the internal
// analytical consumers. The resource-specific caller selects its type;
// bytes are verified before decoding and scope is checked afterwards.
type counterHistorySnapshot[T evidence.TelemetrySample] struct {
	SnapshotAt time.Time
	Streams    []TelemetryStreamState
	Source     evidence.RetainedSnapshot[T]
}

func readCounterSnapshot[T evidence.TelemetrySample](ctx context.Context, s *Store, nodeID, resource string) (counterHistorySnapshot[T], error) {
	out := counterHistorySnapshot[T]{Streams: []TelemetryStreamState{}}
	builder := evidence.NewRetainedBuilder[T](nodeID, s.epoch, resource)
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
		if err = rows.Scan(&ref.Stream, &ref.Sequence, &ref.ReceivedAt, &raw, &ref.PayloadSHA256); err != nil {
			rows.Close()
			return counterHistorySnapshot[T]{}, diagnostic.Wrap("counter_history.scan_observation", err)
		}
		if err = builder.Append(ref, raw); err != nil {
			rows.Close()
			return counterHistorySnapshot[T]{}, err
		}
	}
	rows.Close()
	if err = rows.Err(); err != nil {
		return counterHistorySnapshot[T]{}, diagnostic.Wrap("counter_history.iterate_observations", err)
	}
	if err = tx.Commit(ctx); err != nil {
		return counterHistorySnapshot[T]{}, diagnostic.Wrap("counter_history.commit_snapshot", err)
	}
	out.Source = builder.Seal()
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
	node, epoch string
	snapshotAt  time.Time
	streams     []TelemetryStreamState
	qualified   evidence.QualifiedNodeHistory
}
type NodeResourceHistoryView struct {
	Query        NodeResourceHistoryQuery
	Epoch        string
	SnapshotAt   time.Time
	Streams      []TelemetryStreamState
	References   []CounterObservationRef
	Observations []evidence.NodeResourceEvidence
	Analysis     evidence.NodeResourceHistory
}

func (h NodeResourceHistory) Streams() []TelemetryStreamState        { return copyStreamStates(h.streams) }
func (h NodeResourceHistory) Analysis() evidence.NodeResourceHistory { return h.qualified.Analysis() }
func (h NodeResourceHistory) View() NodeResourceHistoryView {
	source := h.qualified.Source()
	return NodeResourceHistoryView{Query: NodeResourceHistoryQuery{Node: h.node, Range: h.qualified.Range()}, Epoch: h.epoch, SnapshotAt: h.snapshotAt,
		Streams: copyStreamStates(h.streams), References: source.References(), Observations: source.Observations(), Analysis: h.qualified.Analysis()}
}
func (h NodeResourceHistory) Provenance() evidence.PublicationProvenance {
	return h.qualified.Source().Provenance()
}
func (h NodeResourceHistory) Observation(i int) (evidence.NodeResourceEvidence, bool) {
	return h.qualified.Source().Observation(i)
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
	snapshot, err := readCounterSnapshot[evidence.NodeResourceEvidence](ctx, s, q.Node, protocol.TelemetryNodeResource)
	if err != nil {
		return NodeResourceHistory{}, err
	}
	qualified, err := evidence.QualifyNodeHistory(ctx, snapshot.Source, q.Range)
	if err != nil {
		return NodeResourceHistory{}, diagnostic.Wrap("node_history.analyze", err)
	}
	return NodeResourceHistory{node: q.Node, epoch: s.epoch, snapshotAt: snapshot.SnapshotAt, streams: snapshot.Streams, qualified: qualified}, nil
}
