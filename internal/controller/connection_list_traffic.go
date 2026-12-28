package controller

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// A list rate is a local attachment estimate, never a connection-wide sum.
type ConnectionListTraffic struct {
	Node       string    `json:"node"`
	Resource   string    `json:"resource"`
	State      string    `json:"state"`
	Ingress    *float64  `json:"ingress,omitempty"`
	Egress     *float64  `json:"egress,omitempty"`
	ReceivedAt time.Time `json:"received_at,omitempty"`
}

// Enrichment is optional, but its SQL runs inside the authorized catalog's
// snapshot. A savepoint restores that snapshot after an ordinary read error;
// partial rates are discarded, while denied history remains not_read.
func (s *Store) fillOptionalConnectionListTraffic(ctx context.Context, tx pgx.Tx, rows []ConnectionSummary, members [][]CreationPairMember, canHistory func(InspectSelection) bool) error {
	trafficRows := make([]ConnectionSummary, len(rows))
	keys := s.collectConnectionListTraffic(trafficRows, members, canHistory)
	if len(keys) == 0 {
		for i := range rows {
			rows[i].Traffic = trafficRows[i].Traffic
		}
		return nil
	}
	sp, err := tx.Begin(ctx)
	if err != nil {
		return diagnostic.Wrap("connection.list.traffic.begin", err)
	}
	defer sp.Rollback(ctx)
	err = s.readConnectionListTraffic(ctx, sp, trafficRows, members, keys)
	if err != nil {
		if rollback := sp.Rollback(ctx); rollback != nil {
			return diagnostic.Wrap("connection.list.traffic.rollback", errors.Join(err, rollback))
		}
		if ctx.Err() != nil {
			return diagnostic.Wrap("connection.list.traffic.canceled", ctx.Err())
		}
		// 57014 also covers PostgreSQL's statement_timeout. With a live
		// request and a restored savepoint, it is an optional read failure.
		var pgErr *pgconn.PgError
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, ErrDenied) ||
			errors.Is(err, pgx.ErrTxClosed) || errors.Is(err, pgx.ErrTxCommitRollback) ||
			(errors.As(err, &pgErr) && (pgErr.Code == "42501" || strings.HasPrefix(pgErr.Code, "08") || strings.HasPrefix(pgErr.Code, "25") || strings.HasPrefix(pgErr.Code, "28") || strings.HasPrefix(pgErr.Code, "40") || strings.HasPrefix(pgErr.Code, "57P"))) {
			return diagnostic.Wrap("connection.list.traffic", err)
		}
		for i := range trafficRows {
			for j := range trafficRows[i].Traffic {
				entry := &trafficRows[i].Traffic[j]
				if entry.State != "not_read" {
					entry.State = "unavailable"
				}
				entry.Ingress, entry.Egress, entry.ReceivedAt = nil, nil, time.Time{}
			}
		}
	} else if err = sp.Commit(ctx); err != nil {
		return diagnostic.Wrap("connection.list.traffic.release", err)
	}
	for i := range rows {
		rows[i].Traffic = trafficRows[i].Traffic
	}
	return nil
}

func connectionListTrafficIdentity(id *MonitoringLinkIdentity, expected evidence.RuntimeExpectation) bool {
	return id != nil && id.Fence != nil && id.Node == expected.Node && id.Epoch == expected.Epoch &&
		id.Resource == expected.Resource && *id.Fence == expected.Fence && id.SpecSHA256 == expected.SpecSHA256
}

func connectionListTrafficRate(ctx context.Context, src evidence.RetainedSnapshot[evidence.ManagedLinkEvidence], expected evidence.RuntimeExpectation) (ConnectionListTraffic, error) {
	out := ConnectionListTraffic{Node: expected.Node, Resource: expected.Resource, State: "unavailable"}
	if src.Len() == 0 || expected.Validate() != nil {
		return out, nil
	}
	latest := 0
	for i := 1; i < src.Len(); i++ {
		a, _ := src.Reference(i)
		b, _ := src.Reference(latest)
		if a.ReceivedAt.After(b.ReceivedAt) || (a.ReceivedAt.Equal(b.ReceivedAt) && (a.Stream > b.Stream || a.Stream == b.Stream && a.Sequence > b.Sequence)) {
			latest = i
		}
	}
	ref, _ := src.Reference(latest)
	page := MonitoringRates{Resource: expected.Resource, Page: TelemetryHistoryPage{Observations: []TelemetryHistoryRow{{
		Stream: ref.Stream, Sequence: ref.Sequence, ReceivedAt: ref.ReceivedAt, PayloadSHA256: ref.PayloadSHA256,
	}}}}
	rates, err := projectLinkMonitoringRates(ctx, page, src, historyScope{}, 0)
	if err != nil {
		return out, err
	}
	if rates.State != "historical" || len(rates.Rows) != 1 {
		return out, nil
	}
	row := rates.Rows[0]
	if !connectionListTrafficIdentity(row.LinkIdentity, expected) || !connectionListTrafficIdentity(row.LinkPreviousIdentity, expected) ||
		row.Link == nil || row.Link.From == nil || row.Link.Reading == nil {
		return out, nil
	}
	out.Ingress, out.Egress = row.Link.Reading.Ingress.Bytes.PerSecond, row.Link.Reading.Egress.Bytes.PerSecond
	if out.Ingress != nil || out.Egress != nil {
		out.State, out.ReceivedAt = "observed", ref.ReceivedAt
	}
	return out, nil
}

type connectionListTrafficTarget struct {
	entry    *ConnectionListTraffic
	expected evidence.RuntimeExpectation
}

// A stream owns at most one resource's decoded history. SQL must deliver
// each resource contiguously; duplicate list entries share its qualification.
type connectionListTrafficStream struct {
	ctx     context.Context
	epoch   string
	targets map[accessPair][]connectionListTrafficTarget
	key     accessPair
	active  bool
	builder evidence.RetainedBuilder[evidence.ManagedLinkEvidence]
}

func (s *connectionListTrafficStream) finish() error {
	if !s.active {
		return nil
	}
	src := s.builder.Seal()
	// Drop the builder's reference before processing the next resource.
	s.builder = evidence.RetainedBuilder[evidence.ManagedLinkEvidence]{}
	s.active = false
	targets := s.targets[s.key]
	rate, err := connectionListTrafficRate(s.ctx, src, targets[0].expected)
	if err != nil {
		return err
	}
	for _, target := range targets {
		*target.entry = rate
	}
	return nil
}

func (s *connectionListTrafficStream) append(key accessPair, ref CounterObservationRef, raw []byte) error {
	if !s.active || s.key != key {
		if err := s.finish(); err != nil {
			return err
		}
		s.key, s.active = key, true
		s.builder = evidence.NewRetainedBuilder[evidence.ManagedLinkEvidence](key.Node, s.epoch, key.Resource)
	}
	return s.builder.Append(ref, raw)
}

// Only exact selected STL members with history authority enter either query.
func (s *Store) collectConnectionListTraffic(rows []ConnectionSummary, members [][]CreationPairMember, canHistory func(InspectSelection) bool) []accessPair {
	var keys []accessPair
	seen := map[accessPair]bool{}
	for i, group := range members {
		for _, member := range group {
			sel := member.Selection
			if protocol.TelemetryKind(sel.Resource) != protocol.TelemetrySTL {
				continue
			}
			entry := ConnectionListTraffic{Node: sel.Node, Resource: sel.Resource, State: "unavailable"}
			switch {
			case canHistory != nil && !canHistory(sel):
				entry.State = "not_read"
			case sel.Epoch == s.epoch && sel.WriterGeneration == s.writerGeneration:
				key := accessPair{sel.Node, sel.Resource}
				if !seen[key] {
					seen[key] = true
					keys = append(keys, key)
				}
			}
			rows[i].Traffic = append(rows[i].Traffic, entry)
		}
	}
	return keys
}

// Both record matching and telemetry use the list's repeatable-read snapshot.
func (s *Store) fillConnectionListTraffic(ctx context.Context, tx pgx.Tx, rows []ConnectionSummary, members [][]CreationPairMember, canHistory func(InspectSelection) bool) error {
	keys := s.collectConnectionListTraffic(rows, members, canHistory)
	if len(keys) == 0 {
		return nil
	}
	return s.readConnectionListTraffic(ctx, tx, rows, members, keys)
}

func (s *Store) readConnectionListTraffic(ctx context.Context, tx pgx.Tx, rows []ConnectionSummary, members [][]CreationPairMember, keys []accessPair) error {
	records := map[accessPair]connectionListRecord{}
	query := "SELECT a.node,a.resource,a.fence,n.writer_generation," + currentResourceRecordFields + `,
 CASE WHEN d.verified_fence=a.fence THEN j.id IS NOT NULL WHEN r.fence=a.fence THEN le.id IS NOT NULL ELSE false END` + currentResourceRecordTables + `
 JOIN nodes n ON n.id=a.node
 JOIN jsonb_to_recordset($1::jsonb) AS k(node text,resource text) ON k.node=a.node AND k.resource=a.resource
 LEFT JOIN jobs j ON j.id=d.operation_id
 LEFT JOIN local_evidence le ON le.node=r.node AND le.id=r.operation_id`
	result, err := tx.Query(ctx, query, keys)
	if err != nil {
		return err
	}
	for result.Next() {
		var key accessPair
		var r connectionListRecord
		if err = result.Scan(&key.Node, &key.Resource, &r.fence, &r.writer, &r.current.spec, &r.current.present, &r.current.source, &r.current.operation, &r.current.localAuthority, &r.receiptExists); err != nil {
			result.Close()
			return err
		}
		records[key] = r
	}
	result.Close()
	if err = result.Err(); err != nil {
		return err
	}
	targets := map[accessPair][]connectionListTrafficTarget{}
	var eligible []accessPair
	for i, group := range members {
		index := 0
		for _, member := range group {
			sel := member.Selection
			if protocol.TelemetryKind(sel.Resource) != protocol.TelemetrySTL {
				continue
			}
			entry := &rows[i].Traffic[index]
			index++
			key := accessPair{sel.Node, sel.Resource}
			r, ok := records[key]
			if entry.State == "not_read" || !ok || !connectionListRecordMatches(sel, s.epoch, s.writerGeneration, r) || !*r.current.present {
				continue
			}
			spec, e := r.current.resource(sel.Resource)
			if e != nil {
				return e
			}
			expected, e := runtimeExpectationForRecord(sel, inspectionRecord{Spec: spec, RecordedFence: r.fence, Present: true, LocalAuthority: r.current.localAuthority})
			if e != nil {
				return e
			}
			if len(targets[key]) == 0 {
				eligible = append(eligible, key)
			}
			targets[key] = append(targets[key], connectionListTrafficTarget{entry, expected})
		}
	}
	if len(eligible) == 0 {
		return nil
	}
	// Qualification must see every retained acquisition for each authorized
	// member, including competing acquisitions outside the latest interval.
	// The outer ORDER BY guarantees contiguous groups, not just per-scan order.
	result, err = tx.Query(ctx, `SELECT k.value->>'node',k.value->>'resource',o.stream,o.sequence,o.received_at,o.payload,o.payload_sha256
 FROM jsonb_array_elements($1::jsonb) WITH ORDINALITY AS k(value,ordinality)
 CROSS JOIN LATERAL (SELECT stream,sequence,observed_at,received_at,payload,payload_sha256 FROM telemetry_observations
 WHERE node=k.value->>'node' AND epoch=$2 AND resource=k.value->>'resource' ORDER BY observed_at,stream,sequence) o
 ORDER BY k.ordinality,o.observed_at,o.stream,o.sequence`,
		eligible, s.epoch)
	if err != nil {
		return err
	}
	stream := connectionListTrafficStream{ctx: ctx, epoch: s.epoch, targets: targets}
	for result.Next() {
		var key accessPair
		var ref CounterObservationRef
		var raw []byte
		if err = result.Scan(&key.Node, &key.Resource, &ref.Stream, &ref.Sequence, &ref.ReceivedAt, &raw, &ref.PayloadSHA256); err != nil {
			result.Close()
			return err
		}
		if err = stream.append(key, ref, raw); err != nil {
			result.Close()
			return err
		}
	}
	result.Close()
	if err = result.Err(); err != nil {
		return err
	}
	return stream.finish()
}
