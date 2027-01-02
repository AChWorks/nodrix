package controller

import (
	"context"

	"github.com/jackc/pgx/v5"
)

// OverviewService is an Owner-only projection of the declared endpoints and
// logical groups that share an exact selected binding. It describes neither
// a live route nor the outcome of a public reachability check.
type OverviewService struct {
	Endpoints []ServiceEndpoint
	Tunnels   []OverviewServiceTunnel
}

type OverviewServiceTunnel struct {
	Kind, ID, Name string
}

type overviewMember struct {
	selection InspectSelection
	tunnel    OverviewServiceTunnel
}

type overviewBindings map[accessPair][]overviewMember

func (index overviewBindings) service(s ServiceSummary) OverviewService {
	var row OverviewService
	if !s.CanDetail || s.Detail == nil {
		return row
	}
	row.Endpoints = s.Detail.Endpoints
	seen := make(map[OverviewServiceTunnel]bool)
	for _, binding := range s.Detail.Bindings {
		sel := binding.Selection
		for _, member := range index[accessPair{Node: sel.Node, Resource: sel.Resource}] {
			if !seen[member.tunnel] && samePairSelection(sel, member.selection) {
				row.Tunnels = append(row.Tunnels, member.tunnel)
				seen[member.tunnel] = true
			}
		}
	}
	return row
}

// Reuse the same snapshot and exact membership used for the connection rows.
// Keep the index local to this read. No detail documents or selections need
// to survive in the service list or be fetched again per row.
func (s *Store) overviewServices(ctx context.Context, tx pgx.Tx, out *MonitoringOverview, groups [][]CreationPairMember) error {
	index := overviewBindings{}
	for i, group := range groups {
		c := out.ConnectionPreview[i]
		for _, m := range group {
			key := accessPair{Node: m.Selection.Node, Resource: m.Selection.Resource}
			index[key] = append(index[key], overviewMember{m.Selection, OverviewServiceTunnel{c.Kind, c.ID, c.Name}})
		}
	}
	out.BoardServices = make(map[string]OverviewService)
	q := BrowseQuery{Limit: 100}
	for {
		services, err := s.listServicesFrom(ctx, tx, out.AsOf, q, nil)
		if err != nil {
			return err
		}
		for _, entry := range services.Items {
			out.BoardServices[entry.ID] = index.service(entry)
			entry.Detail = nil
			out.ServicePreview = append(out.ServicePreview, entry)
		}
		if services.NextCursor == "" {
			return nil
		}
		q.Cursor = services.NextCursor
	}
}
