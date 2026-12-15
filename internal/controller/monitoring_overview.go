package controller

import (
	"context"

	"github.com/AChWorks/nodrix/internal/diagnostic"
)

// Owner-only Web projection. Catalog counts are retained records, not
// active processes or payload health. The bounded capacity preview uses
// the same selection, freshness and snapshot as the Monitoring fleet.
type MonitoringOverview struct {
	OperationalOverview
	Connections     []OperationalCount
	Services        []OperationalCount
	Instances       []MonitoringInstanceCount
	Contacts        []OperationalCount
	IncidentDomains int64
	Fleet           MonitoringFleetPage
	Links           BrowsePage[ResourceInventory]
}

type MonitoringInstanceCount struct {
	Engine                       string
	Present, Absent, Unqualified int64
}

func (s *Store) ReadMonitoringOverview(ctx context.Context) (MonitoringOverview, error) {
	var out MonitoringOverview
	tx, at, err := beginBrowse(ctx, s)
	if err != nil {
		return out, err
	}
	defer tx.Rollback(ctx)
	out.OperationalOverview, err = s.readOperationalOverviewFrom(ctx, tx, at)
	if err != nil {
		return MonitoringOverview{}, err
	}

	// The same contact predicate drives the Node/Monitoring drill-down.
	rows, err := tx.Query(ctx, "SELECT "+managementContactStateSQL("$1", "$2", "$3")+",count(*) FROM nodes GROUP BY 1 ORDER BY 1", s.writerGeneration, at, at.Add(-DefaultDiscoveryPolicy().ContactMaxAge))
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
	// Count retained domains, not open/live incidents or notifications.
	if err = tx.QueryRow(ctx, "SELECT count(*) FROM incident_domains").Scan(&out.IncidentDomains); err != nil {
		return MonitoringOverview{}, diagnostic.Wrap("monitoring.overview.incidents", err)
	}

	// The catalog's namespace-aware current-revision selection is also the
	// denominator here. Count all records, including retired groups.
	rows, err = tx.Query(ctx, connectionCandidateCTE+` SELECT kind,count(*) FROM candidates WHERE (id,kind)>($1,$2) GROUP BY kind ORDER BY kind`, "", "", []string(nil), "")
	if err != nil {
		return MonitoringOverview{}, diagnostic.Wrap("monitoring.overview.connections", err)
	}
	for rows.Next() {
		var c OperationalCount
		if err = rows.Scan(&c.State, &c.Count); err != nil {
			rows.Close()
			return MonitoringOverview{}, err
		}
		out.Connections = append(out.Connections, c)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return MonitoringOverview{}, err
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
	out.Links, err = s.listResourcesFrom(ctx, tx, at, BrowseQuery{Limit: 8, Engine: "stl"}, false)
	if err != nil {
		return MonitoringOverview{}, err
	}
	out.Fleet, err = s.readMonitoringFleetFrom(ctx, tx, at, BrowseQuery{Limit: 8}, nil)
	if err != nil {
		return MonitoringOverview{}, err
	}
	if err = tx.Commit(ctx); err != nil {
		return MonitoringOverview{}, diagnostic.Wrap("monitoring.overview.commit", err)
	}
	return out, nil
}
