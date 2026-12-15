package controller

import (
	"context"
	"errors"
	"sort"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/recovery"
	"github.com/jackc/pgx/v5"
)

type RestoredNodeManagement struct {
	ControllerWriterGeneration string                         `json:"controller_writer_generation,omitempty"`
	NodeWriterGeneration       string                         `json:"node_writer_generation,omitempty"`
	Telemetry                  *recovery.TelemetryComparison  `json:"telemetry,omitempty"`
	FailureSQLState            string                         `json:"failure_sqlstate,omitempty"`
	Node                       string                         `json:"node"`
	Registered                 bool                           `json:"registered"`
	Enrolled                   bool                           `json:"enrolled"`
	Revoked                    bool                           `json:"revoked"`
	State                      string                         `json:"state"`
	AgentSnapshots             []recovery.AgentStateManifest  `json:"agent_snapshots,omitempty"`
	Comparison                 *recovery.ManagementComparison `json:"comparison,omitempty"`
	FailureStage               string                         `json:"failure_stage,omitempty"`
	FailureClass               string                         `json:"failure_class,omitempty"`
}

type RestoredManagementReport struct {
	Operation RestoreOperation           `json:"operation"`
	Identity  RestoreIdentityObservation `json:"identity"`
	Nodes     []RestoredNodeManagement   `json:"nodes,omitempty"`
}

// ObserveRestoredManagement compares the exact independently staged Agent
// snapshots against a read-only observation of the recorded restore target.
// Management and telemetry rows share the same observed target and repeatable-read
// snapshot. Agent snapshots are independent historical observations.
// Unselected, different-epoch, unavailable or multiply selected nodes
// cannot acquire an invented comparison; no effect or writer is admitted.
// The trusted local caller selects the restore record and observations.
// No old Controller connection, Agent network call, Store.Open, schema
// migration, operation replay, credential change or telemetry change.
func ObserveRestoredManagement(ctx context.Context, recordPath string, target *pgx.ConnConfig, agents []recovery.AgentManagementObservation) (out RestoredManagementReport, err error) {
	var nodes []RestoredNodeManagement
	out.Operation, out.Identity, err = reconcileRestoreOperationWith(ctx, recordPath, target, func(tx pgx.Tx, epoch string) error {
		nodes, err = readRestoredManagement(ctx, tx, epoch, agents)
		return err
	})
	if err == nil && out.Identity.State == RestoreIdentityMatches {
		out.Nodes = nodes
	}
	return out, err
}

func readRestoredManagement(ctx context.Context, tx pgx.Tx, epoch string, agents []recovery.AgentManagementObservation) ([]RestoredNodeManagement, error) {
	var version int
	if err := tx.QueryRow(ctx, "SELECT schema_version FROM public.controller_identity WHERE singleton").Scan(&version); err != nil {
		return nil, diagnostic.Wrap("recovery.management.schema_version", err)
	}
	if !SupportsControllerSchema(version) {
		return nil, writerConflict("management_schema", "unsupported restored Controller schema")
	}
	var writerGeneration string
	query := "SELECT id,enrolled,revoked,''::text FROM public.nodes ORDER BY id"
	if controllerSchemaBound(version) {
		if err := tx.QueryRow(ctx, "SELECT writer_generation FROM public.controller_identity WHERE singleton").Scan(&writerGeneration); err != nil {
			return nil, diagnostic.Wrap("recovery.management.writer_generation", err)
		}
		query = "SELECT id,enrolled,revoked,writer_generation FROM public.nodes ORDER BY id"
	}
	rows, err := tx.Query(ctx, query)
	if err != nil {
		return nil, diagnostic.Wrap("recovery.management.nodes", err)
	}
	nodes := map[string]*RestoredNodeManagement{}
	for rows.Next() {
		var n RestoredNodeManagement
		if err := rows.Scan(&n.Node, &n.Enrolled, &n.Revoked, &n.NodeWriterGeneration); err != nil {
			rows.Close()
			return nil, diagnostic.Wrap("recovery.management.node", err)
		}
		n.Registered = true
		n.ControllerWriterGeneration = writerGeneration
		nodes[n.Node] = &n
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, diagnostic.Wrap("recovery.management.nodes", err)
	}
	selected := map[string][]recovery.AgentManagementObservation{}
	for _, observation := range agents {
		node := observation.Manifest.Node
		selected[node] = append(selected[node], observation)
		if _, ok := nodes[node]; !ok {
			nodes[node] = &RestoredNodeManagement{Node: node, ControllerWriterGeneration: writerGeneration}
		}
	}
	keys := make([]string, 0, len(nodes))
	for node := range nodes {
		keys = append(keys, node)
	}
	sort.Strings(keys)
	out := make([]RestoredNodeManagement, 0, len(keys))
	for _, node := range keys {
		n := nodes[node]
		observations := selected[node]
		for _, a := range observations {
			n.AgentSnapshots = append(n.AgentSnapshots, a.Manifest)
		}
		switch {
		case len(observations) == 0:
			n.State = "agent_evidence_not_selected"
		case len(observations) > 1:
			n.State = "multiple_agent_snapshots"
		case observations[0].Manifest.Epoch != epoch:
			n.State = "different_epoch"
		default:
			agent := observations[0]
			if agent.Evidence == nil {
				n.State = "agent_evidence_unavailable"
				n.FailureStage, n.FailureClass = agent.FailureStage, agent.FailureClass
			} else {
				state, failed, err := readRecoveryScope(ctx, tx, "recovery.management", func(nodeTx pgx.Tx) (recovery.ManagementEvidence, error) {
					return readControllerManagement(ctx, nodeTx, node, epoch)
				})
				if err != nil {
					return nil, err
				}
				if failed != nil {
					n.State, n.FailureStage, n.FailureClass, n.FailureSQLState = "controller_evidence_unavailable", failed.Stage, failed.Class, failed.SQLState
				} else {
					state.WriterGeneration = n.NodeWriterGeneration
					c := recovery.CompareManagement(state, *agent.Evidence)
					n.State, n.Comparison = "compared_saved_evidence", &c
				}
			}
			// Telemetry and management are independent observations from
			// the same restored snapshot. Neither failure erases the other.
			comparison, failed, err := readRecoveryScope(ctx, tx, "recovery.telemetry", func(nodeTx pgx.Tx) (recovery.TelemetryComparison, error) {
				return readRestoredTelemetry(ctx, nodeTx, node, epoch, agent.Telemetry)
			})
			if err != nil {
				return nil, err
			}
			if failed != nil {
				comparison = recovery.TelemetryComparison{
					State: "controller_evidence_unavailable", Agent: agent.Telemetry,
					FailureStage: failed.Stage, FailureClass: failed.Class, FailureSQLState: failed.SQLState,
				}
			}
			n.Telemetry = &comparison
		}
		out = append(out, *n)
	}
	return out, nil
}

// A query or application projection failure is confined to its savepoint.
// Failure to restore the outer snapshot is a report-level failure.
func readRecoveryScope[T any](ctx context.Context, tx pgx.Tx, scope string, read func(pgx.Tx) (T, error)) (value T, failure *diagnostic.Details, err error) {
	sub, err := tx.Begin(ctx)
	if err != nil {
		return value, nil, diagnostic.Wrap(scope+".node_begin", err)
	}
	value, err = read(sub)
	if err != nil {
		if rollback := sub.Rollback(ctx); rollback != nil {
			return value, nil, diagnostic.Wrap(scope+".node_rollback", errors.Join(err, rollback))
		}
		d := diagnostic.Describe(err)
		return value, &d, nil
	}
	if err := sub.Commit(ctx); err != nil {
		return value, nil, diagnostic.Wrap(scope+".node_commit", err)
	}
	return value, nil, nil
}

// Project only the selected node's rows, without joining raw telemetry.
// Physical scan costs depend on the database plan and retained history.
// Historical desired/returned rows
// remain separate from the current durable authority row.
func readControllerManagement(ctx context.Context, tx pgx.Tx, node, epoch string) (out recovery.ManagementEvidence, err error) {
	rows, err := tx.Query(ctx, `WITH keys AS (
 SELECT resource FROM public.resource_authority WHERE node=$1
 UNION SELECT resource FROM public.desired WHERE node=$1
 UNION SELECT resource FROM public.returned_state WHERE node=$1
)
SELECT k.resource,a.fence,a.local_authority,d.verified_fence,d.present,d.spec,d.operation_id,r.fence,r.present,r.spec,r.operation_id,coalesce(j.receipt->>'desired_lifecycle',''),coalesce(j.receipt->>'native_lifecycle',''),coalesce(le.receipt->>'desired_lifecycle',''),coalesce(le.receipt->>'native_lifecycle','')
FROM keys k
LEFT JOIN public.resource_authority a ON a.node=$1 AND a.resource=k.resource
LEFT JOIN public.desired d ON d.node=$1 AND d.resource=k.resource
LEFT JOIN public.returned_state r ON r.node=$1 AND r.resource=k.resource
LEFT JOIN public.jobs j ON j.id=d.operation_id
LEFT JOIN public.local_evidence le ON le.node=r.node AND le.id=r.operation_id ORDER BY k.resource`, node)
	if err != nil {
		return out, diagnostic.Wrap("recovery.management.controller_resources", err)
	}
	for rows.Next() {
		var v recovery.ManagementAuthority
		var fence, desiredFence, returnedFence *int64
		var local, desiredPresent, returnedPresent *bool
		var desiredSpec, returnedSpec []byte
		var desiredOp, returnedOp *string
		var desiredLifecycle, desiredNative, returnedLifecycle, returnedNative string
		if err := rows.Scan(&v.Resource, &fence, &local, &desiredFence, &desiredPresent, &desiredSpec, &desiredOp, &returnedFence, &returnedPresent, &returnedSpec, &returnedOp, &desiredLifecycle, &desiredNative, &returnedLifecycle, &returnedNative); err != nil {
			rows.Close()
			return out, diagnostic.Wrap("recovery.management.controller_resource", err)
		}
		if fence != nil && local != nil {
			v.AuthorityKnown, v.Fence, v.LocalAuthority = true, *fence, *local
		}
		for _, historical := range []struct {
			to                **recovery.HistoricalResourceEvidence
			fence             *int64
			present           *bool
			spec              []byte
			op                *string
			lifecycle, native string
		}{{&v.Desired, desiredFence, desiredPresent, desiredSpec, desiredOp, desiredLifecycle, desiredNative}, {&v.Returned, returnedFence, returnedPresent, returnedSpec, returnedOp, returnedLifecycle, returnedNative}} {
			if historical.fence == nil {
				continue
			}
			if historical.present == nil || historical.op == nil {
				rows.Close()
				return out, diagnostic.Known("recovery.management.historical_resource", "validation", errors.New("incomplete historical resource evidence"))
			}
			digest, err := recovery.ManagementSpecDigest(v.Resource, historical.spec)
			if err != nil {
				rows.Close()
				return out, err
			}
			*historical.to = &recovery.HistoricalResourceEvidence{Fence: *historical.fence, Present: *historical.present, SpecSHA256: digest, Operation: *historical.op, DesiredLifecycle: historical.lifecycle, NativeLifecycle: historical.native}
		}
		out.Resources = append(out.Resources, v)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return out, diagnostic.Wrap("recovery.management.controller_resources", err)
	}
	rows, err = tx.Query(ctx, `SELECT 'remote',id,resource,fingerprint,state,command,receipt FROM public.jobs WHERE node=$1
UNION ALL
SELECT 'local',id,receipt->>'resource',NULL,receipt->>'state',command,receipt FROM public.local_evidence WHERE node=$1
ORDER BY 1,2`, node)
	if err != nil {
		return out, diagnostic.Wrap("recovery.management.controller_operations", err)
	}
	defer rows.Close()
	for rows.Next() {
		var key recovery.OperationIdentity
		var resource, state string
		var fingerprint *string
		var command, receipt []byte
		if err := rows.Scan(&key.Source, &key.ID, &resource, &fingerprint, &state, &command, &receipt); err != nil {
			return out, diagnostic.Wrap("recovery.management.controller_operation", err)
		}
		if key.Source == "remote" && fingerprint == nil {
			return out, diagnostic.Known("recovery.management.controller_fingerprint", "validation", errors.New("saved remote job fingerprint unavailable"))
		}
		v, err := recovery.ProjectManagementOperation(key, node, epoch, state, &resource, fingerprint, command, receipt, nil)
		if err != nil {
			return out, err
		}
		out.Operations = append(out.Operations, v)
	}
	return out, diagnostic.Wrap("recovery.management.controller_operations", rows.Err())
}
