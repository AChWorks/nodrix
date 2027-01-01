package controller

import (
	"context"
	"slices"
	"time"

	"github.com/AChWorks/nodrix/internal/protocol"
)

// The selected measurements and current connections are independent evidence.
// Only exact matches may join them, using exact directional dependencies.
type QualityQuery struct {
	From        time.Time           `json:"from"`
	Until       time.Time           `json:"until"`
	MaxGap      time.Duration       `json:"max_gap_ns,omitempty"`
	Connections []QualityConnection `json:"connections,omitempty" jsonschema:"Current group or workflow connections for stability."`
	RunIDs      []string            `json:"run_ids,omitempty"`
	Comparable  bool                `json:"comparable,omitempty" jsonschema:"Set only for equivalent purposes and network conditions. Enables comparison without triggering tests."`
	Weights     QualityWeights      `json:"weights,omitempty"`
}

type QualityConnection struct {
	Kind string `json:"kind" jsonschema:"group or workflow"`
	ID   string `json:"id"`
}

type QualityWeights struct {
	Speed     float64 `json:"speed,omitempty"`
	Latency   float64 `json:"latency,omitempty"`
	Stability float64 `json:"stability,omitempty"`
}

type QualityNode struct {
	Node       string    `json:"node"`
	ObservedAt time.Time `json:"observed_at,omitzero"`
	CPU        *float64  `json:"cpu_fraction,omitempty"`
	RAM        *float64  `json:"ram_unavailable_fraction,omitempty"`
}

type QualityReport struct {
	From         time.Time           `json:"from"`
	Until        time.Time           `json:"until"`
	AsOf         time.Time           `json:"as_of"`
	Comparable   bool                `json:"comparable"`
	Weights      QualityWeights      `json:"weights"`
	Connections  []QualityStability  `json:"connections"`
	Measurements []QualityComparison `json:"measurements"`
	CurrentNodes []QualityNode       `json:"current_nodes"`
}

func (q QualityQuery) Validate() error {
	if q.From.IsZero() || !q.From.Before(q.Until) || q.MaxGap < 0 || len(q.Connections)+len(q.RunIDs) == 0 ||
		!rankFinite(q.Weights.Speed) || !rankFinite(q.Weights.Latency) || !rankFinite(q.Weights.Stability) {
		return ErrBrowseQuery
	}
	seen := map[[2]string]bool{}
	for _, c := range q.Connections {
		k := [2]string{c.Kind, c.ID}
		if !validConnectionKind(c.Kind) || !protocol.ValidID(c.ID) || seen[k] {
			return ErrBrowseQuery
		}
		seen[k] = true
	}
	runs := map[string]bool{}
	for _, id := range q.RunIDs {
		if !protocol.ValidID(id) || runs[id] {
			return ErrBrowseQuery
		}
		runs[id] = true
	}
	return nil
}

func (s *Store) TunnelQuality(ctx context.Context, q QualityQuery) (QualityReport, error) {
	return s.tunnelQuality(ctx, q, nil)
}

func (s *Store) tunnelQuality(ctx context.Context, q QualityQuery, p *accessPrincipal) (QualityReport, error) {
	var empty QualityReport
	if err := q.Validate(); err != nil {
		return empty, err
	}
	r := QualityReport{From: q.From.UTC(), Until: q.Until.UTC(), Comparable: q.Comparable, Weights: q.Weights, Connections: []QualityStability{}, CurrentNodes: []QualityNode{}}
	var nodes []string
	entries := map[string]*NodeFleetEntry{}
	add := func(node string) {
		if node != "" && entries[node] == nil {
			nodes = append(nodes, node)
			entries[node] = &NodeFleetEntry{}
		}
	}
	// One read snapshot prevents a concurrent edit or pruning pass from
	// changing the operands between authorization, correlation and scoring.
	snap := s.qualitySnapshot(ctx)
	standalone := snap == nil
	if standalone {
		tx, at, err := beginBrowse(ctx, s)
		if err != nil {
			return empty, err
		}
		defer tx.Rollback(ctx)
		snap = &qualitySnapshot{store: s, tx: tx, at: at}
	}
	tx, at := snap.tx, snap.at
	r.AsOf = at.UTC()
	for selected := range slices.Chunk(q.Connections, projectedWorkflowBatch) {
		connections, err := snap.qualityStability(ctx, selected, q, p)
		if err != nil {
			return empty, err
		}
		r.Connections = append(r.Connections, connections...)
	}
	for _, c := range r.Connections {
		for _, n := range c.Nodes {
			add(n)
		}
	}
	rows, err := s.compareQuality(ctx, tx, at, q, p, r.Connections)
	if err != nil {
		return empty, err
	}
	r.Measurements = rows
	for _, m := range rows {
		add(m.Sender)
		add(m.Receiver)
	}
	resources, err := s.readFleetResources(ctx, tx, at, nodes, p, true)
	if err != nil {
		return empty, err
	}
	for n, v := range resources {
		entries[n].Resources = v
	}
	if err = s.readFleetCPU(ctx, tx, at, nodes, p, entries); err != nil {
		return empty, err
	}
	for _, n := range nodes {
		node := QualityNode{Node: n}
		e := entries[n]
		if e.CPU != nil && e.CPU.Fresh() {
			node.CPU = e.CPU.Fraction
			node.ObservedAt = e.CPU.ObservedAt
		}
		if v := e.Resources; v != nil && v.Fresh() && v.Capacity != nil {
			g := v.Capacity.Capacity.MemoryUnavailable
			if g.State == "observed" && g.UsedBytes != nil && g.TotalBytes != nil && *g.TotalBytes > 0 && *g.UsedBytes <= *g.TotalBytes {
				ratio := float64(*g.UsedBytes) / float64(*g.TotalBytes)
				node.RAM = &ratio
				node.ObservedAt = v.ObservedAt
			}
		}
		r.CurrentNodes = append(r.CurrentNodes, node)
	}
	r.score()
	for i := range r.Measurements {
		m := &r.Measurements[i]
		switch {
		case m.Group == 0:
			m.ScoreState = m.State
		case q.Weights == (QualityWeights{}):
			m.ScoreState = "weights_off"
		case m.Score != nil:
			m.ScoreState = "scored"
		case q.Weights.Stability > 0 && m.Stability == nil:
			m.ScoreState = "no_stability"
		case q.Weights.Latency > 0 && m.RTTMS == nil:
			m.ScoreState = "no_latency"
		default:
			m.ScoreState = "insufficient_group"
		}
	}
	if standalone {
		if err := tx.Commit(ctx); err != nil {
			return empty, err
		}
	}
	return r, nil
}
