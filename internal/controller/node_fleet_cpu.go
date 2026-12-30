package controller

import (
	"context"
	"time"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

// CPU is an estimate over a qualified interval ending at the unique retained
// observation, not an instantaneous gauge. History authorization is required.
type NodeFleetCPU struct {
	NodeFleetObservation
	ObservedAt time.Time
	Fraction   *float64
	rates      *NodeIntervalRates
}

func fleetCPUProjection(ctx context.Context, src evidence.RetainedSnapshot[evidence.NodeResourceEvidence], head CounterObservationRef, traffic ...*NodeIntervalRates) (*float64, error) {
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
	analysis, err := evidence.AnalyzeRetainedNodeIntervals(ctx, src, domain)
	if err != nil {
		return nil, err
	}
	if len(traffic) > 0 && traffic[0] != nil && analysis.Network != nil {
		traffic[0].collect(src, pos, analysis.Network.Intervals)
	}
	if len(traffic) > 0 && traffic[0] != nil && traffic[0].trend != nil {
		traffic[0].collectTrend(src, analysis)
	}
	for _, interval := range analysis.CPU.Intervals {
		if interval.To == pos && interval.Exclusion == "" && interval.Reading != nil && interval.Reading.State == "estimated" {
			return interval.Reading.ExecutionFraction, nil
		}
	}
	return nil, nil
}

// SQL delivers each selected node contiguously. Only one exact node's
// decoded history is retained while all of its acquisitions are qualified.
type fleetCPUStream struct {
	ctx     context.Context
	epoch   string
	entries map[string]*NodeFleetEntry
	heads   map[string]CounterObservationRef
	node    string
	active  bool
	fleet   *MonitoringFleetPage
	builder evidence.RetainedBuilder[evidence.NodeResourceEvidence]
}

func (s *fleetCPUStream) finish() error {
	if !s.active {
		return nil
	}
	src := s.builder.Seal()
	s.builder = evidence.RetainedBuilder[evidence.NodeResourceEvidence]{}
	s.active = false
	if s.fleet != nil && s.fleet.trends[s.node] != nil && s.fleet.Resources[s.node] != nil {
		at := s.fleet.Nodes.AsOf
		for i := 0; i < src.Len(); i++ {
			ref, _ := src.Reference(i)
			if ref.ReceivedAt.Unix()/60 < at.Unix()/60-59 {
				continue
			}
			sample, _ := src.Observation(i)
			s.fleet.trends[s.node].gauges(at, capacityObservation(sample, ref))
		}
	}
	fraction, err := fleetCPUProjection(s.ctx, src, s.heads[s.node], s.entries[s.node].CPU.rates)
	if err != nil {
		return err
	}
	s.entries[s.node].CPU.Fraction = fraction
	return nil
}

func (s *fleetCPUStream) append(node string, ref CounterObservationRef, raw []byte) error {
	if !s.active || s.node != node {
		if err := s.finish(); err != nil {
			return err
		}
		s.node, s.active = node, true
		s.builder = evidence.NewRetainedBuilder[evidence.NodeResourceEvidence](node, s.epoch, protocol.TelemetryNodeResource)
	}
	return s.builder.Append(ref, raw)
}

// One history query covers the authorized page; qualification still considers
// every retained acquisition in each exact node/resource scope.
func (s *Store) readFleetCPU(ctx context.Context, tx pgx.Tx, at time.Time, nodes []string, p *accessPrincipal, entries map[string]*NodeFleetEntry) error {
	return s.readFleetIntervals(ctx, tx, at, nodes, p, entries, nil, nil)
}
func (s *Store) readFleetIntervals(ctx context.Context, tx pgx.Tx, at time.Time, nodes []string, p *accessPrincipal, entries map[string]*NodeFleetEntry, traffic map[string]*NodeIntervalRates, fleet *MonitoringFleetPage) error {
	// Reuse the authorized page's exact capacity frontier in this snapshot.
	var scopes []retainedScope
	heads := make(map[string]CounterObservationRef)
	var selected, gaugeOnly []string
	for _, node := range nodes {
		history := p == nil || p.allows("history", node, protocol.TelemetryNodeResource, "")
		// Detail already selected the history-authorized resource sample.
		// Only a fresh head needs an interval for the current summary.
		if r := entries[node].Resources; history && r != nil && r.HistoryAllowed {
			if r.Fresh() {
				entries[node].CPU = &NodeFleetCPU{NodeFleetObservation: r.NodeFleetObservation, ObservedAt: r.ObservedAt}
				heads[node] = r.head
			}
			continue
		}
		if fleet != nil && fleet.Resources[node] != nil {
			r := fleet.Resources[node]
			if !r.Fresh() || r.Capacity == nil {
				continue
			}
			if !history {
				if fleet.trends != nil {
					fleet.trends[node] = make(fleetTrend)
					gaugeOnly = append(gaugeOnly, node)
				}
				continue
			}
			entries[node].CPU = &NodeFleetCPU{NodeFleetObservation: r.NodeFleetObservation, ObservedAt: r.ObservedAt}
			heads[node] = r.head
		} else if history {
			scopes = append(scopes, retainedScope{node, s.epoch, protocol.TelemetryNodeResource})
		}
	}
	if len(scopes) > 0 {
		policy := DefaultDiscoveryPolicy()
		results, err := readRetainedSelections[evidence.NodeResourceEvidence](ctx, s, tx, at, scopes, policy.SourceMaxAge, policy.ReceiptMaxAge)
		if err != nil {
			return err
		}
		for i, r := range results {
			node := scopes[i].Node
			entries[node].CPU = &NodeFleetCPU{NodeFleetObservation: fleetObservation(r)}
			if r.selection.State != "unique_retained" || r.candidate == nil {
				continue
			}
			entries[node].CPU.ObservedAt = r.candidate.Observation.(evidence.NodeResourceEvidence).ObservedAt
			heads[node] = r.candidate.Reference
		}
	}
	for _, node := range nodes {
		if _, ok := heads[node]; !ok {
			continue
		}
		cpu := entries[node].CPU
		if cpu.Fresh() {
			cpu.rates = &NodeIntervalRates{At: at, window: time.Duration(s.operatingDefaults().InterfaceWindowSeconds) * time.Second}
			if traffic != nil {
				cpu.rates.History = make(map[int64]OverviewMinute)
				if fleet != nil && fleet.trends != nil {
					fleet.trends[node] = make(fleetTrend)
					cpu.rates.trend = fleet.trends[node]
				}
				traffic[node] = cpu.rates
			}
		} else if traffic != nil {
			continue
		}
		selected = append(selected, node)
	}
	if len(selected)+len(gaugeOnly) == 0 {
		return nil
	}
	// Include older and competing acquisitions; only ordering, not the
	// retained scope, differs from the ungrouped scan.
	// Only gauge-only reads may be clipped before counter qualification.
	start := at.Truncate(time.Minute).Add(-59 * time.Minute)
	rows, err := tx.Query(ctx, `SELECT k.node,o.stream,o.sequence,o.received_at,o.payload,o.payload_sha256
FROM unnest($1::text[]) WITH ORDINALITY k(node,ordinality)
CROSS JOIN LATERAL (SELECT stream,sequence,observed_at,received_at,payload,payload_sha256
 FROM telemetry_observations WHERE node=k.node AND epoch=$2 AND resource=$3 AND (k.ordinality <= $4 OR received_at >= $5) ORDER BY observed_at,stream,sequence) o
ORDER BY k.ordinality,o.observed_at,o.stream,o.sequence`, append(selected, gaugeOnly...), s.epoch, protocol.TelemetryNodeResource, len(selected), start)
	if err != nil {
		return diagnostic.Wrap("nodes.cpu.query", err)
	}
	defer rows.Close()
	stream := fleetCPUStream{ctx: ctx, epoch: s.epoch, entries: entries, heads: heads, fleet: fleet}
	for rows.Next() {
		var node string
		var ref CounterObservationRef
		// Digest verification and JSON decoding finish before Rows.Next.
		var raw pgtype.DriverBytes
		if err = rows.Scan(&node, &ref.Stream, &ref.Sequence, &ref.ReceivedAt, &raw, &ref.PayloadSHA256); err != nil {
			return diagnostic.Wrap("nodes.cpu.scan", err)
		}
		if _, hasHistory := heads[node]; !hasHistory {
			sample, e := evidence.DecodeRetainedObservation[evidence.NodeResourceEvidence](node, s.epoch, protocol.TelemetryNodeResource, ref, raw)
			if e != nil {
				return e
			}
			fleet.trends[node].gauges(at, capacityObservation(sample, ref))
			continue
		}
		if err = stream.append(node, ref, raw); err != nil {
			return err
		}
	}
	rows.Close()
	if err = rows.Err(); err != nil {
		return diagnostic.Wrap("nodes.cpu.iterate", err)
	}
	return stream.finish()
}
