package controller

import (
	"context"
	"fmt"
	"time"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

// A page of independently managed native instances. The existing authority
// inventory determines membership. Supplemental native evidence follows
// the existing diagnosis grant, never a new collection or health vote.
type MonitoringInstancePage struct {
	BrowsePage[MonitoringInstance]
	Discovery []MonitoringInstanceDiscovery
}

type MonitoringInstance struct {
	Node, Resource                       string
	Fence                                int64
	RecordState, LocalState, LocalReason string
	Mode, Role                           string
	LocalAuthority                       bool
	ConnectionsRead                      bool
	Connections                          []MonitoringInstanceConnection
	Selection                            *InspectSelection
	Runtime                              *RuntimeSelection
	CanDiagnose, CanHistory, CanPaths    bool
}

func (s *Store) ReadMonitoringInstances(ctx context.Context, q BrowseQuery) (MonitoringInstancePage, error) {
	return s.readMonitoringInstances(ctx, q, nil)
}
func (h *HumanAccess) ReadMonitoringInstances(ctx context.Context, session HumanAccessSession, q BrowseQuery) (MonitoringInstancePage, error) {
	return h.store.readMonitoringInstances(ctx, q, &session)
}

func (s *Store) readMonitoringInstances(ctx context.Context, q BrowseQuery, session *HumanAccessSession) (MonitoringInstancePage, error) {
	var out MonitoringInstancePage
	tx, at, err := beginBrowse(ctx, s)
	if err != nil {
		return out, err
	}
	defer tx.Rollback(ctx)
	var principal *accessPrincipal
	if session != nil {
		a, e := s.readHumanSession(ctx, tx, *session)
		if e != nil {
			return out, e
		}
		b, e := a.binding("web")
		if e != nil {
			return out, e
		}
		p := a.principal(b, nil)
		principal = &p
		q, err = p.browseActions("resources", q, false, "monitoring-instances", "")
		if err != nil {
			return out, err
		}
	}
	out, err = s.readMonitoringInstancesFrom(ctx, tx, at, q, principal)
	if err != nil {
		return MonitoringInstancePage{}, err
	}
	return out, diagnostic.Wrap("monitoring.instances.commit", tx.Commit(ctx))
}

func (s *Store) readMonitoringInstancesFrom(ctx context.Context, tx pgx.Tx, at time.Time, q BrowseQuery, p *accessPrincipal) (MonitoringInstancePage, error) {
	var out MonitoringInstancePage
	q.nativeOnly = true
	// Filters and conjunctive resource scope run before pagination.
	page, err := s.listResourcesFrom(ctx, tx, at, q, false)
	if err != nil {
		return out, err
	}
	return s.nativeInstanceEvidence(ctx, tx, at, page, p, true)
}

// Monitoring supplies a same-transaction page. The resource catalog passes
// an earlier page and already loads independently paginated discovery.
func (s *Store) nativeInstanceEvidence(ctx context.Context, tx pgx.Tx, at time.Time, page BrowsePage[ResourceInventory], p *accessPrincipal, sameSnapshot bool) (MonitoringInstancePage, error) {
	var out MonitoringInstancePage
	out.BrowsePage = BrowsePage[MonitoringInstance]{Epoch: page.Epoch, WriterGeneration: page.WriterGeneration, AsOf: page.AsOf, NextCursor: page.NextCursor, Items: []MonitoringInstance{}}
	if len(page.Items) == 0 {
		return out, nil
	}
	keys := make([]accessPair, len(page.Items))
	positions := make(map[accessPair]int, len(keys))
	selections := make(map[accessPair]InspectSelection, len(keys))
	for i, r := range page.Items {
		k := accessPair{Node: r.Node, Resource: r.Resource}
		keys[i] = k
		positions[k] = i
		out.Items = append(out.Items, MonitoringInstance{Node: r.Node, Resource: r.Resource, Fence: r.Fence, LocalAuthority: r.LocalAuthority, RecordState: "unobserved", LocalState: "unknown", LocalReason: "unobserved",
			CanDiagnose: p == nil || p.allows("diagnosis", r.Node, r.Resource, ""),
			CanHistory:  p == nil || p.allows("history", r.Node, r.Resource, ""),
			CanPaths:    p == nil || p.allows("path_runs", "*", "*", ""),
		})
	}
	// Reuse exactly the repair/connection current-fence precedence. A
	// bounded second read supplies current writer and selected spec for
	// the entire authorized page; no per-instance SQL or history scan.
	rows, err := tx.Query(ctx, "SELECT a.node,a.resource,a.fence,n.writer_generation,"+currentResourceRecordFields+currentResourceRecordTables+
		`JOIN nodes n ON n.id=a.node JOIN jsonb_to_recordset($1::jsonb) AS k(node text,resource text) ON k.node=a.node AND k.resource=a.resource`, keys)
	if err != nil {
		return out, diagnostic.Wrap("monitoring.instances.records", err)
	}
	defer rows.Close()
	var expectations []evidence.RuntimeExpectation
	var indices []int
	seen := map[accessPair]bool{}
	for rows.Next() {
		var k accessPair
		var fence int64
		var writer string
		var r currentResourceRecord
		if err = rows.Scan(&k.Node, &k.Resource, &fence, &writer, &r.spec, &r.present, &r.source, &r.operation, &r.localAuthority); err != nil {
			return out, err
		}
		i, ok := positions[k]
		if !ok || seen[k] {
			return out, fmt.Errorf("unexpected native inventory identity")
		}
		seen[k] = true
		row := &out.Items[i]
		switch {
		case writer != s.writerGeneration:
			row.RecordState, row.LocalReason = "historical_writer", "historical_writer"
		case r.present == nil || r.source == "":
		default:
			snapshot := page.Items[i].CentralDesired
			if r.source == "returned" {
				snapshot = page.Items[i].ReturnedState
			}
			if fence != row.Fence || r.localAuthority != row.LocalAuthority || snapshot == nil || snapshot.Fence != row.Fence || snapshot.OperationID != r.operation || snapshot.Present != *r.present {
				if !sameSnapshot {
					continue
				}
				return out, fmt.Errorf("inconsistent current native record")
			}
			sel := InspectSelection{Node: k.Node, Resource: k.Resource, Source: r.source, OperationID: r.operation, Fence: row.Fence, Epoch: page.Epoch, WriterGeneration: page.WriterGeneration}
			selections[k] = sel
			row.RecordState = "retained_match"
			if !*r.present {
				row.RecordState = "retained_absent"
			}
			if !row.CanDiagnose {
				row.LocalState, row.LocalReason = "not_read", "monitoring_diagnosis_scope"
				continue
			}
			row.Selection = &sel
			spec, e := r.resource(k.Resource)
			if e != nil {
				return out, e
			}
			row.Mode, row.Role = monitoringInstanceRecordedModeRole(spec)
			switch {
			case snapshot.DesiredLifecycle == protocol.InstanceStopped:
				row.LocalReason = "intentionally_stopped"
			case snapshot.DesiredLifecycle == protocol.InstanceDetached:
				row.LocalReason = "detached"
			case !*r.present:
				row.LocalReason = "managed_configuration_absent"
			default:
				expectation, e := runtimeExpectationForRecord(sel, inspectionRecord{Spec: spec, RecordedFence: row.Fence, Present: true, LocalAuthority: r.localAuthority})
				if e != nil {
					return out, e
				}
				expectations = append(expectations, expectation)
				indices = append(indices, i)
			}
		}
		if !row.CanDiagnose {
			row.LocalState, row.LocalReason = "not_read", "monitoring_diagnosis_scope"
		}
	}
	rows.Close()
	if err = rows.Err(); err != nil {
		return out, err
	}
	if sameSnapshot && len(seen) != len(keys) {
		return out, fmt.Errorf("incomplete native inventory snapshot")
	}
	runtime, err := s.readNativeRuntimeBatch(ctx, tx, at, DefaultDiscoveryPolicy(), expectations)
	if err != nil {
		return out, err
	}
	for i, v := range runtime {
		row := &out.Items[indices[i]]
		row.Runtime = &v
		row.LocalState, row.LocalReason = selectedLocalRuntime(v)
	}
	if sameSnapshot {
		if err = s.supplementInstanceDiscovery(ctx, tx, at, &out, p); err != nil {
			return MonitoringInstancePage{}, err
		}
	}
	if err = s.supplementInstanceConnections(ctx, tx, &out, p, positions, selections); err != nil {
		return MonitoringInstancePage{}, err
	}
	return out, nil
}
