package controller

import (
	"context"
	"encoding/json"
	"strings"
	"time"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

// ConnectionMemberInspection identifies an ordinary retained Job, not an
// inspection of live native state. It is deliberately a minimal projection.
type ConnectionMemberInspection struct {
	ID                     string     `json:"id"`
	State                  string     `json:"state"`
	FinishedAt             *time.Time `json:"finished_at,omitempty"`
	readyForProbe          bool
	ConfigurationAvailable bool `json:"configuration_available,omitempty"`
}

// One scoped, indexed read for the selected current records in the detail
// snapshot. A previous inspection of the same key is not reusable merely
// because its spec or resource ID happens to match: it must also belong to
// the selected writer/fence and follow the exact effective record.
func (s *Store) fillConnectionMemberInspections(ctx context.Context, tx pgx.Tx, members []CreationEvidenceMember, allowJob func(protocol.Command) bool) error {
	selected := []InspectSelection{}
	positions := map[accessPair]int{}
	for i := range members {
		current := members[i].Current
		if current == nil {
			continue
		}
		sel := current.Selection
		engine, instance, _ := strings.Cut(sel.Resource, ":")
		if engine != "stl" && engine != "backhaul" && engine != "frp" {
			continue
		}
		if allowJob != nil && !allowJob(protocol.Command{Node: sel.Node, Resource: protocol.Resource{Engine: engine, Instance: instance}}) {
			continue
		}
		selected = append(selected, sel)
		positions[accessPair{sel.Node, sel.Resource}] = i
	}
	if len(selected) == 0 {
		return nil
	}
	raw, err := json.Marshal(selected)
	if err != nil {
		return err
	}
	rows, err := tx.Query(ctx, `SELECT x.node,x.resource,i.id,i.state,i.finished_at,i.command,i.receipt
        FROM jsonb_to_recordset($1::jsonb) AS x(node text,resource text,source text,operation_id text,fence bigint,epoch text,writer_generation text)
        LEFT JOIN desired d ON x.source='central' AND d.node=x.node AND d.resource=x.resource AND d.operation_id=x.operation_id AND d.verified_fence=x.fence
        LEFT JOIN jobs origin ON origin.id=d.operation_id
        LEFT JOIN returned_state r ON x.source='returned' AND r.node=x.node AND r.resource=x.resource AND r.operation_id=x.operation_id AND r.fence=x.fence
        CROSS JOIN LATERAL (
            SELECT j.id,j.state,j.finished_at,j.command,j.receipt FROM jobs j
            WHERE j.node=x.node AND j.resource=x.resource
            AND j.command->>'action'='inspect' AND j.command ? 'instance_lifecycle'
            AND coalesce(j.command->>'writer_generation','')=coalesce(x.writer_generation,'') AND j.command->>'epoch'=x.epoch
            AND j.command->'fence'=to_jsonb(x.fence)
            AND j.command->'resource'=coalesce(d.spec,r.spec)
            AND j.created_at>=coalesce(origin.finished_at,r.received_at)
            AND (origin.seq IS NULL OR j.seq>origin.seq)
            ORDER BY j.seq DESC LIMIT 1
        ) i`, raw)
	if err != nil {
		return diagnostic.Wrap("connection.inspection.query", err)
	}
	defer rows.Close()
	for rows.Next() {
		var node, resource string
		var item ConnectionMemberInspection
		var command protocol.Command
		var receipt *protocol.Receipt
		if err = rows.Scan(&node, &resource, &item.ID, &item.State, &item.FinishedAt, &command, &receipt); err != nil {
			return diagnostic.Wrap("connection.inspection.decode", err)
		}
		if allowJob != nil && !allowJob(command) {
			continue
		}
		item.readyForProbe = item.State == "verified" && receipt != nil && !receipt.LocalAuthority &&
			receipt.Observed == "present" && receipt.NativeLifecycle == protocol.InstanceActive && receipt.DesiredLifecycle == protocol.InstanceActive
		item.ConfigurationAvailable = NativeConfigurationAvailable(Job{State: item.State, Command: command, Receipt: receipt})
		members[positions[accessPair{node, resource}]].Inspection = &item
	}
	return diagnostic.Wrap("connection.inspection.iterate", rows.Err())
}

// NativeConfigurationAvailable is presentation eligibility, not authority or
// a substitute for the exact selection checks performed at preview and submit.
func NativeConfigurationAvailable(j Job) bool {
	c, r := j.Command, j.Receipt
	return j.State == "verified" && c.Action == "inspect" && c.InstanceLifecycle != nil && r != nil && !r.LocalAuthority &&
		(c.Resource.Backhaul != nil || c.Resource.FRP != nil) && (r.DesiredLifecycle == protocol.InstanceActive || r.DesiredLifecycle == protocol.InstanceStopped) &&
		r.LifecycleRevision != "" && r.NativeInstanceIdentity != "" && r.NativeInstanceRevision != ""
}
