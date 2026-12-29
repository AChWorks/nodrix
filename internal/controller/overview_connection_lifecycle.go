package controller

import (
	"context"
	"encoding/json"
	"reflect"

	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

// A lifecycle receipt is a retained observation, not a current runtime or
// peer-health measurement. Ordinary ensure receipts do not prove activation.
func overviewValidLifecycleReceipt(commandRaw, receiptRaw []byte, fingerprint, source, state string, sel InspectSelection, spec protocol.Resource, inspection bool) (protocol.Command, protocol.Receipt, bool) {
	var c protocol.Command
	var r protocol.Receipt
	if state != "verified" || json.Unmarshal(commandRaw, &c) != nil || json.Unmarshal(receiptRaw, &r) != nil ||
		c.Validate() != nil || (source == "remote" && c.Fingerprint() != fingerprint) ||
		r.State != "verified" || r.ValidateFor(c, source) != nil || r.LocalAuthority ||
		c.Node != sel.Node || c.Resource.Key() != sel.Resource ||
		c.Epoch != sel.Epoch || c.WriterGeneration != sel.WriterGeneration || r.CurrentFence != sel.Fence ||
		(!inspection && c.ID != sel.OperationID) || (inspection && (c.Action != "inspect" || c.InstanceLifecycle == nil || c.Fence != sel.Fence)) {
		return c, r, false
	}
	result, err := r.VerifiedResource(c)
	if err != nil || !reflect.DeepEqual(result, spec) {
		return c, r, false
	}
	return c, r, true
}

func overviewLifecycleReceipt(c protocol.Command, r protocol.Receipt) string {
	switch {
	case r.DesiredLifecycle == protocol.InstanceActive && r.NativeLifecycle == protocol.InstanceActive:
		return "running"
	case r.DesiredLifecycle == protocol.InstanceStopped && r.NativeLifecycle == protocol.InstanceStopped:
		return "inactive"
	case r.DesiredLifecycle == protocol.InstanceAbsent && r.NativeLifecycle == protocol.InstanceAbsent:
		return "inactive"
	case c.Action == "remove" && r.Observed == "absent":
		return "inactive"
	default:
		return "unknown"
	}
}

// Unknown takes precedence over mixed: every selected member must have a
// qualified receipt before the breakdown can describe the whole connection.
func overviewLifecycleBucket(states []string) string {
	if len(states) == 0 {
		return "unknown"
	}
	running, inactive := false, false
	for _, state := range states {
		switch state {
		case "running":
			running = true
		case "inactive":
			inactive = true
		default:
			return "unknown"
		}
	}
	if running && inactive {
		return "mixed"
	}
	if running {
		return "running"
	}
	return "inactive"
}

type overviewLifecycleRecord struct {
	record                                                                 connectionListRecord
	originCommand, originReceipt, inspectionCommand, inspectionReceipt     []byte
	originFingerprint, originState, inspectionFingerprint, inspectionState *string
}

// Read each selected authority key once in the same snapshot. The lateral
// lookup uses the existing lifecycle-inspection index and the same causal
// selection rules as the connection detail inspection projection.
func (s *Store) overviewRecordedLifecycle(ctx context.Context, tx pgx.Tx, groups [][]CreationPairMember, preview []OverviewConnectionTile) ([]OperationalCount, error) {
	keys := []accessPair{}
	seen := map[accessPair]bool{}
	for _, group := range groups {
		for _, member := range group {
			sel := member.Selection
			key := accessPair{sel.Node, sel.Resource}
			if nativeListResource(sel.Resource) && sel.Epoch == s.epoch && sel.WriterGeneration == s.writerGeneration && !seen[key] {
				seen[key] = true
				keys = append(keys, key)
			}
		}
	}
	query := "SELECT a.node,a.resource,a.fence,n.writer_generation," + currentResourceRecordFields + `,
 CASE WHEN d.verified_fence=a.fence THEN j.command WHEN r.fence=a.fence THEN le.command END,
 CASE WHEN d.verified_fence=a.fence THEN j.receipt WHEN r.fence=a.fence THEN le.receipt END,
 CASE WHEN d.verified_fence=a.fence THEN j.fingerprint END,
 CASE WHEN d.verified_fence=a.fence THEN j.state WHEN r.fence=a.fence THEN le.receipt->>'state' END,
 i.command,i.receipt,i.fingerprint,i.state` + currentResourceRecordTables + `
 JOIN nodes n ON n.id=a.node
 JOIN jsonb_to_recordset($1::jsonb) AS k(node text,resource text) ON k.node=a.node AND k.resource=a.resource
 LEFT JOIN jobs j ON j.id=d.operation_id AND d.verified_fence=a.fence
 LEFT JOIN local_evidence le ON le.node=r.node AND le.id=r.operation_id AND r.fence=a.fence
 LEFT JOIN LATERAL (
   SELECT x.command,x.receipt,x.fingerprint,x.state FROM jobs x
   WHERE x.node=a.node AND x.resource=a.resource
     AND x.command->>'action'='inspect' AND x.command ? 'instance_lifecycle'
      AND x.command->>'epoch'=$2 AND coalesce(x.command->>'writer_generation','')=$3
     AND x.command->'fence'=to_jsonb(a.fence)
     AND x.command->'resource'=CASE WHEN d.verified_fence=a.fence THEN d.spec WHEN r.fence=a.fence THEN r.spec END
     AND x.created_at>=CASE WHEN d.verified_fence=a.fence THEN j.finished_at WHEN r.fence=a.fence THEN r.received_at END
     AND (j.seq IS NULL OR x.seq>j.seq)
   ORDER BY x.seq DESC LIMIT 1
 ) i ON true`
	rows, err := tx.Query(ctx, query, keys, s.epoch, s.writerGeneration)
	if err != nil {
		return nil, err
	}
	records := map[accessPair]overviewLifecycleRecord{}
	for rows.Next() {
		var key accessPair
		var v overviewLifecycleRecord
		r := &v.record
		if err = rows.Scan(&key.Node, &key.Resource, &r.fence, &r.writer, &r.current.spec, &r.current.present, &r.current.source, &r.current.operation, &r.current.localAuthority,
			&v.originCommand, &v.originReceipt, &v.originFingerprint, &v.originState,
			&v.inspectionCommand, &v.inspectionReceipt, &v.inspectionFingerprint, &v.inspectionState); err != nil {
			rows.Close()
			return nil, err
		}
		r.receiptExists = len(v.originReceipt) != 0
		records[key] = v
	}
	rows.Close()
	if err = rows.Err(); err != nil {
		return nil, err
	}
	counts := map[string]int64{}
	for i, group := range groups {
		states := make([]string, 0, len(group))
		for _, member := range group {
			sel := member.Selection
			state := "unknown"
			v, ok := records[accessPair{sel.Node, sel.Resource}]
			if ok && nativeListResource(sel.Resource) && connectionListRecordMatches(sel, s.epoch, s.writerGeneration, v.record) && !v.record.current.localAuthority {
				spec, e := v.record.current.resource(sel.Resource)
				if e != nil {
					return nil, e
				}
				source, fingerprint, jobState := "remote", "", ""
				if sel.Source == "returned" {
					source = "local"
				}
				if v.originFingerprint != nil {
					fingerprint = *v.originFingerprint
				}
				if v.originState != nil {
					jobState = *v.originState
				}
				c, receipt, valid := overviewValidLifecycleReceipt(v.originCommand, v.originReceipt, fingerprint, source, jobState, sel, spec, false)
				if valid && receipt.ManagedConfigurationPresent(c) == *v.record.current.present {
					state = overviewLifecycleReceipt(c, receipt)
					if v.inspectionState != nil && v.inspectionFingerprint != nil {
						c, receipt, valid = overviewValidLifecycleReceipt(v.inspectionCommand, v.inspectionReceipt, *v.inspectionFingerprint, "remote", *v.inspectionState, sel, spec, true)
						state = "unknown"
						if valid && receipt.ManagedConfigurationPresent(c) == *v.record.current.present {
							state = overviewLifecycleReceipt(c, receipt)
						}
					}
				}
			}
			states = append(states, state)
		}
		bucket := overviewLifecycleBucket(states)
		counts[bucket]++
		if i < len(preview) {
			preview[i].State = bucket
		}
	}
	var out []OperationalCount
	for _, state := range []string{"running", "inactive", "mixed", "unknown"} {
		out = append(out, OperationalCount{State: state, Count: counts[state]})
	}
	return out, nil
}
