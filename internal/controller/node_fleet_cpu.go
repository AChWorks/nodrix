package controller

import (
	"context"
	"time"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

// CPU is an estimate over a qualified interval ending at the unique retained
// observation, not an instantaneous gauge. History authorization is required.
type NodeFleetCPU struct {
	NodeFleetObservation
	ObservedAt time.Time
	Fraction   *float64
}

func fleetCPUProjection(ctx context.Context, src evidence.RetainedSnapshot[evidence.NodeResourceEvidence], head CounterObservationRef) (*float64, error) {
	pos := -1
	for i := 0; i < src.Len(); i++ {
		ref, _ := src.Reference(i)
		if ref.Stream == head.Stream && ref.Sequence == head.Sequence && ref.PayloadSHA256 == head.PayloadSHA256 && ref.ReceivedAt.Equal(head.ReceivedAt) {
			pos = i
			break
		}
	}
	if pos < 0 {
		return nil, nil
	}
	sample, _ := src.Observation(pos)
	domain, ok := evidence.NodeCounterDomain(sample)
	if !ok {
		return nil, nil
	}
	qualified, err := evidence.QualifyNodeHistory(ctx, src, &domain)
	if err != nil {
		return nil, err
	}
	analysis := qualified.Analysis()
	for _, interval := range analysis.CPU.Intervals {
		if interval.To == pos && interval.Exclusion == "" && interval.Reading != nil && interval.Reading.State == "estimated" {
			return interval.Reading.ExecutionFraction, nil
		}
	}
	return nil, nil
}

// One history query covers the authorized page; qualification still considers
// every retained acquisition in each exact node/resource scope.
func (s *Store) readFleetCPU(ctx context.Context, tx pgx.Tx, at time.Time, nodes []string, p *accessPrincipal, entries map[string]*NodeFleetEntry) error {
	var scopes []retainedScope
	for _, node := range nodes {
		if p == nil || p.allows("history", node, protocol.TelemetryNodeResource, "") {
			scopes = append(scopes, retainedScope{node, s.epoch, protocol.TelemetryNodeResource})
		}
	}
	if len(scopes) == 0 {
		return nil
	}
	policy := DefaultDiscoveryPolicy()
	results, err := readRetainedSelections[evidence.NodeResourceEvidence](ctx, s, tx, at, scopes, policy.SourceMaxAge, policy.ReceiptMaxAge)
	if err != nil {
		return err
	}
	builders := make(map[string]evidence.RetainedBuilder[evidence.NodeResourceEvidence])
	heads := make(map[string]CounterObservationRef)
	var selected []string
	for i, r := range results {
		node := scopes[i].Node
		entries[node].CPU = &NodeFleetCPU{NodeFleetObservation: fleetObservation(r)}
		if r.selection.State != "unique_retained" || r.candidate == nil {
			continue
		}
		entries[node].CPU.ObservedAt = r.candidate.Observation.(evidence.NodeResourceEvidence).ObservedAt
		heads[node] = r.candidate.Reference
		builders[node] = evidence.NewRetainedBuilder[evidence.NodeResourceEvidence](node, s.epoch, protocol.TelemetryNodeResource)
		selected = append(selected, node)
	}
	if len(selected) == 0 {
		return nil
	}
	rows, err := tx.Query(ctx, `SELECT o.node,o.stream,o.sequence,o.received_at,o.payload,o.payload_sha256
FROM unnest($1::text[]) k(node)
CROSS JOIN LATERAL (SELECT node,stream,sequence,received_at,payload,payload_sha256
 FROM telemetry_observations WHERE node=k.node AND epoch=$2 AND resource=$3 OFFSET 0) o`, selected, s.epoch, protocol.TelemetryNodeResource)
	if err != nil {
		return diagnostic.Wrap("nodes.cpu.query", err)
	}
	defer rows.Close()
	for rows.Next() {
		var node string
		var ref CounterObservationRef
		var raw []byte
		if err = rows.Scan(&node, &ref.Stream, &ref.Sequence, &ref.ReceivedAt, &raw, &ref.PayloadSHA256); err != nil {
			return diagnostic.Wrap("nodes.cpu.scan", err)
		}
		if err = builders[node].Append(ref, raw); err != nil {
			return err
		}
	}
	rows.Close()
	if err = rows.Err(); err != nil {
		return diagnostic.Wrap("nodes.cpu.iterate", err)
	}
	for _, node := range selected {
		fraction, err := fleetCPUProjection(ctx, builders[node].Seal(), heads[node])
		if err != nil {
			return err
		}
		entries[node].CPU.Fraction = fraction
	}
	return nil
}
