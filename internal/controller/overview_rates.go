package controller

import (
	"context"
	"time"

	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

func (s *Store) pageRates(ctx context.Context, tx pgx.Tx, at time.Time, visible []protocol.NodeInventory, p *accessPrincipal, fleet *MonitoringFleetPage) (map[string]*NodeIntervalRates, error) {
	rates := make(map[string]*NodeIntervalRates)
	entries := make(map[string]*NodeFleetEntry)
	var nodes []string
	for _, n := range visible {
		if !n.Enrolled || n.Revoked {
			continue
		}
		entries[n.Node] = &NodeFleetEntry{}
		nodes = append(nodes, n.Node)
	}
	if err := s.readFleetIntervals(ctx, tx, at, nodes, p, entries, rates, fleet); err != nil {
		return nil, err
	}
	for id, r := range rates {
		r.CPU = entries[id].CPU.Fraction
	}
	return rates, nil
}

type OverviewTraffic struct {
	Down, Up *float64
	Count    int
	Points   []OverviewPoint
}
type OverviewPoint struct {
	Minute   int64
	Down, Up float64
	Count    int
}

// Receipt-minute sums use one reading per node. Coverage accompanies
// each point because gaps must not be filled with zero traffic.
func (o MonitoringOverview) Traffic() OverviewTraffic {
	return nodeTraffic(o.AsOf, o.NodeRates)
}

func (f MonitoringFleetPage) Traffic() OverviewTraffic {
	return nodeTraffic(f.Nodes.AsOf, f.NodeRates)
}

func nodeTraffic(at time.Time, rates map[string]*NodeIntervalRates) OverviewTraffic {
	var out OverviewTraffic
	sums := map[int64]OverviewPoint{}
	var down, up float64
	for _, r := range rates {
		if r.Down != nil && r.Up != nil {
			out.Count++
			down += *r.Down
			up += *r.Up
		}
		for k, v := range r.History {
			p := sums[k]
			p.Minute = k
			p.Down += v.Down
			p.Up += v.Up
			p.Count++
			sums[k] = p
		}
	}
	if out.Count > 0 {
		out.Down = &down
		out.Up = &up
	}
	for k := at.Unix()/60 - 1439; k <= at.Unix()/60; k++ {
		if p, ok := sums[k]; ok {
			out.Points = append(out.Points, p)
		}
	}
	return out
}
