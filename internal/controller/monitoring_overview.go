package controller

import (
	"context"
	"errors"
	"sort"
	"strings"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/jackc/pgx/v5"
)

// Owner-only Web projection. Catalog counts are retained records, not
// active processes or payload health. The bounded capacity preview uses
// the same selection, freshness and snapshot as the Monitoring fleet.
type MonitoringOverview struct {
	OperationalOverview
	Connections         []OperationalCount
	ConnectionLifecycle []OperationalCount
	ConnectionPreview   []OverviewConnectionTile
	NodeRates           map[string]*NodeIntervalRates
	WorkflowProgress    []OperationalCount
	Services            []OperationalCount
	ServicePreview      []ServiceSummary
	Instances           []MonitoringInstanceCount
	Contacts            []OperationalCount
	IncidentDomains     int64
	RecordedFindings    int64
	Findings            []IncidentDomainReport
	Fleet               MonitoringFleetPage
	Links               BrowsePage[ResourceInventory]
}

// OverviewConnectionTile is a bounded, Owner-only projection of the same
// recorded lifecycle evidence used for totals, with independent observations.
type OverviewConnectionTile struct {
	// Keep endpoint keys for the Owner's board without parsing the displayed path.
	BoardNodes                          []string `json:"-"`
	Kind, ID, Name, State, Path, Engine string
	NativeEvidence                      []ConnectionListMember
	Traffic                             []ConnectionListTraffic
	Delivery                            string
	Samples                             []DeliverySamples
	Latest                              []QualityComparison
}

type MonitoringInstanceCount struct {
	Engine                       string
	Present, Absent, Unqualified int64
}

func (s *Store) ReadMonitoringOverview(ctx context.Context) (MonitoringOverview, error) {
	return s.readMonitoringOverview(ctx, false)
}

// ReadPanelOverview supplies the Owner's searchable resource board. Only
// this projection requests all rows. Existing snapshot consumers keep their
// configured preview and telemetry scope.
func (s *Store) ReadPanelOverview(ctx context.Context) (MonitoringOverview, error) {
	return s.readMonitoringOverview(ctx, true)
}

func (s *Store) readMonitoringOverview(ctx context.Context, board bool) (MonitoringOverview, error) {
	var out MonitoringOverview
	tx, at, err := beginBrowse(ctx, s)
	if err != nil {
		return out, err
	}
	defer tx.Rollback(ctx)
	// Web renders the recent operations and its own contact and lifecycle
	// counts. Keep the full aggregate queries on the operations API only.
	out.Epoch, out.AsOf = s.epoch, at
	out.RecentJobs, _, err = s.readOperationalJobs(ctx, tx, BrowseQuery{}, 0, s.operatingDefaults().JobPreview)
	if err != nil {
		return MonitoringOverview{}, err
	}

	// The same contact predicate drives the Node/Monitoring drill-down.
	rows, err := tx.Query(ctx, "SELECT "+managementContactStateSQL("$1", "$2", "$3")+",count(*) FROM nodes WHERE "+registeredNodePredicate+" GROUP BY 1 ORDER BY 1", s.writerGeneration, at, at.Add(-s.DiscoveryPolicy().ContactMaxAge))
	if err != nil {
		return MonitoringOverview{}, diagnostic.Wrap("monitoring.overview.contact", err)
	}
	for rows.Next() {
		var c OperationalCount
		if err = rows.Scan(&c.State, &c.Count); err != nil {
			rows.Close()
			return MonitoringOverview{}, err
		}
		out.Contacts = append(out.Contacts, c)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return MonitoringOverview{}, err
	}
	// Aggregate checkpoint identities without decoding full retained domains.
	// Validate the checkpoint and ActiveID types used by the count; details
	// are independently decoded and integrity-checked when displayed.
	var invalidCheckpoints int64
	err = tx.QueryRow(ctx, `SELECT count(*),count(*) FILTER (WHERE `+incidentActivePredicate+`),
 count(*) FILTER (WHERE COALESCE(jsonb_typeof(`+incidentCheckpointJSON+`),'null') NOT IN ('object','null')
 OR COALESCE(jsonb_typeof(`+incidentCheckpointJSON+`->'ActiveID'),'null') NOT IN ('string','null'))`+incidentDomainJoin).Scan(
		&out.IncidentDomains, &out.RecordedFindings, &invalidCheckpoints)
	if err != nil {
		return MonitoringOverview{}, diagnostic.Wrap("monitoring.overview.incidents", err)
	}
	if invalidCheckpoints != 0 {
		return MonitoringOverview{}, diagnostic.Known("monitoring.overview.incidents", "integrity", errors.New("invalid incident checkpoint identity"))
	}
	// These are last recorded evaluations, not a live outage verdict.
	rows, err = tx.Query(ctx, "SELECT "+incidentDomainFields+incidentDomainJoin+" WHERE "+incidentActivePredicate+" ORDER BY d.policy_id,d.revision,d.domain_key LIMIT $1", s.operatingDefaults().FindingPreview)
	if err != nil {
		return MonitoringOverview{}, diagnostic.Wrap("monitoring.overview.incidents", err)
	}
	for rows.Next() {
		domain, e := scanIncidentDomain(rows)
		if e != nil {
			rows.Close()
			return MonitoringOverview{}, diagnostic.Wrap("monitoring.overview.incidents", e)
		}
		out.Findings = append(out.Findings, domain)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return MonitoringOverview{}, diagnostic.Wrap("monitoring.overview.incidents", err)
	}

	err = s.overviewConnectionCounts(ctx, tx, &out, board)
	if err != nil {
		return MonitoringOverview{}, diagnostic.Wrap("monitoring.overview.connections", err)
	}

	rows, err = tx.Query(ctx, `SELECT CASE WHEN (r.document->>'retired')::boolean THEN 'retired' ELSE 'active' END,count(*)
 FROM services s JOIN service_revisions r ON r.service=s.id AND r.revision=s.revision GROUP BY 1 ORDER BY 1`)
	if err != nil {
		return MonitoringOverview{}, diagnostic.Wrap("monitoring.overview.services", err)
	}
	for rows.Next() {
		var c OperationalCount
		if err = rows.Scan(&c.State, &c.Count); err != nil {
			rows.Close()
			return MonitoringOverview{}, err
		}
		out.Services = append(out.Services, c)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return MonitoringOverview{}, err
	}

	// One row per authority key. Keep absent and unqualified distinct, and
	// use the identical current-fence and writer precedence as Node fleet.
	rows, err = tx.Query(ctx, `WITH selected AS (
 SELECT split_part(a.resource,':',1) AS engine,CASE WHEN n.writer_generation=$1 THEN `+currentResourcePresence+` END AS present
 `+currentResourceRecordTables+` JOIN nodes n ON n.id=a.node
 WHERE split_part(a.resource,':',1) IN ('stl','backhaul','frp'))
 SELECT engine,count(*) FILTER(WHERE present),count(*) FILTER(WHERE NOT present),count(*) FILTER(WHERE present IS NULL) FROM selected GROUP BY engine ORDER BY engine`, s.writerGeneration)
	if err != nil {
		return MonitoringOverview{}, diagnostic.Wrap("monitoring.overview.instances", err)
	}
	for rows.Next() {
		var c MonitoringInstanceCount
		if err = rows.Scan(&c.Engine, &c.Present, &c.Absent, &c.Unqualified); err != nil {
			rows.Close()
			return MonitoringOverview{}, err
		}
		out.Instances = append(out.Instances, c)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return MonitoringOverview{}, err
	}
	if board {
		// One transaction also covers the entire service list. This board
		// needs names and counts only. Do not retain endpoint definitions.
		q := BrowseQuery{Limit: 100}
		for {
			services, e := s.listServicesFrom(ctx, tx, at, q, nil)
			if e != nil {
				return MonitoringOverview{}, e
			}
			for _, entry := range services.Items {
				entry.Detail = nil
				out.ServicePreview = append(out.ServicePreview, entry)
			}
			if services.NextCursor == "" {
				break
			}
			q.Cursor = services.NextCursor
		}
	}
	out.Links, err = s.listResourcesFrom(ctx, tx, at, BrowseQuery{Limit: s.operatingDefaults().LinkPreview, Engine: "stl"}, false)
	if err != nil {
		return MonitoringOverview{}, err
	}
	out.Fleet, err = s.monitoringFleetSnapshot(ctx, tx, at, BrowseQuery{Limit: s.operatingDefaults().NodePreview}, nil, board)
	if err != nil {
		return MonitoringOverview{}, err
	}
	visible := out.Fleet.Summary.Preview
	if board {
		visible = out.Fleet.Nodes.Items
	}
	out.NodeRates, err = s.pageRates(ctx, tx, at, visible, nil, &out.Fleet)
	if err != nil {
		return MonitoringOverview{}, err
	}
	if err = tx.Commit(ctx); err != nil {
		return MonitoringOverview{}, diagnostic.Wrap("monitoring.overview.commit", err)
	}
	return out, nil
}

// Use the catalog's retirement decision, including verified removals.
func (s *Store) overviewConnectionCounts(ctx context.Context, tx pgx.Tx, out *MonitoringOverview, board bool) error {
	kinds, progress := map[string]int64{}, map[string]int64{}
	var members [][]CreationPairMember
	var tiles []OverviewConnectionTile
	var preview []ConnectionSummary
	count := func(c ConnectionSummary, _ []accessPair, selected []CreationPairMember) (bool, error) {
		if !c.Retired {
			kinds[c.Kind]++
			members = append(members, selected)
			if board || int64(len(tiles)) < s.operatingDefaults().ConnectionPreview {
				preview = append(preview, c)
				tiles = append(tiles, OverviewConnectionTile{Kind: c.Kind, ID: c.ID, Name: c.Name, Path: strings.Join(c.Nodes, " ↔ "), Engine: strings.Join(c.Engines, " + ")})
				if board {
					tiles[len(tiles)-1].BoardNodes = c.Nodes
				}
			}
			if c.Progress != nil {
				progress[c.Progress.State]++
			}
		}
		return true, nil
	}
	err := visitInstanceConnectionGroups(ctx, tx, nil, nil, count)
	if err == nil {
		err = s.visitProjectedWorkflows(ctx, tx, nil, nil, nil, count)
	}
	if err != nil {
		return err
	}
	lifecycle, err := s.overviewRecordedLifecycle(ctx, tx, members, tiles)
	if err != nil {
		return err
	}
	// Owner-only snapshot. Keep endpoint directions separate; summing
	// members would double-count bytes traversing both peers.
	if err := s.fillConnectionListEvidence(ctx, tx, out.AsOf, preview, members[:len(tiles)], nil); err != nil {
		return err
	}
	rates := preview
	if err := s.fillOptionalConnectionListTraffic(ctx, tx, rates, members[:len(tiles)], nil); err != nil {
		return err
	}
	for i := range rates {
		tiles[i].Traffic = rates[i].Traffic
		tiles[i].NativeEvidence = rates[i].NativeEvidence
	}
	if len(tiles) > 0 {
		if err := s.overviewDelivery(ctx, tx, out.AsOf, preview, members[:len(tiles)], tiles); err != nil {
			return err
		}
	}
	var connections, workflowProgress []OperationalCount
	for _, kind := range []string{"group", "workflow"} {
		if kinds[kind] > 0 {
			connections = append(connections, OperationalCount{State: kind, Count: kinds[kind]})
		}
	}
	for state, count := range progress {
		workflowProgress = append(workflowProgress, OperationalCount{State: state, Count: count})
	}
	sort.Slice(workflowProgress, func(i, j int) bool { return workflowProgress[i].State < workflowProgress[j].State })
	out.Connections, out.WorkflowProgress, out.ConnectionLifecycle, out.ConnectionPreview = connections, workflowProgress, lifecycle, tiles
	return nil
}
