package controller

import (
	"context"
	"time"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/jackc/pgx/v5"
)

// RecoveryWriterStatus is a read-only observation of the independently
// selected restored target. Contact is historical evidence of an
// authenticated current-generation session, not a liveness guarantee.
type RecoveryWriterStatus struct {
	State      string               `json:"state"`
	Generation string               `json:"writer_generation,omitempty"`
	Nodes      []RecoveryNodeStatus `json:"nodes,omitempty"`
	ObservedAt time.Time            `json:"observed_at"`
}

type RecoveryNodeStatus struct {
	Node        string     `json:"node"`
	State       string     `json:"state"`
	Enrolled    bool       `json:"enrolled"`
	Revoked     bool       `json:"revoked"`
	LastContact *time.Time `json:"last_contact,omitempty"`
	Handover    bool       `json:"handover_recorded"`

	// Extra panel evidence. Preserve the native status contract.
	Name       string            `json:"-"`
	AcceptedAt *time.Time        `json:"-"`
	Payload    []RecoveryPayload `json:"-"`
}

// ObserveRecoveryWriter uses the existing restore identity and transition
// evidence. In particular it never opens a Store (which can
// initialize a database), prepares a writer, or changes a node.
func ObserveRecoveryWriter(ctx context.Context, recordPath string, target *pgx.ConnConfig, generation, predecessor string) (RecoveryWriterStatus, error) {
	return observeRecoveryWriter(ctx, recordPath, target, generation, predecessor, false)
}

// ObservePanelRecoveryWriter optionally adds names, admission times and
// transfer evidence to the same snapshot. Native admission and resume
// never depend on optional history or additional column privileges.
func ObservePanelRecoveryWriter(ctx context.Context, recordPath string, target *pgx.ConnConfig, generation, predecessor string) (RecoveryWriterStatus, error) {
	return observeRecoveryWriter(ctx, recordPath, target, generation, predecessor, true)
}

func observeRecoveryWriter(ctx context.Context, recordPath string, target *pgx.ConnConfig, generation, predecessor string, panel bool) (out RecoveryWriterStatus, err error) {
	out.State = "unobserved"
	record, err := ReadRestoreOperation(recordPath)
	if err != nil {
		return out, err
	}
	if record.Intent == nil || record.State == RestoreNotStarted {
		out.State = "restore_not_admitted"
		return out, nil
	}
	if target == nil {
		return out, writerConflict("status_target", "select the recorded destination connection")
	}
	conn, err := pgx.ConnectConfig(ctx, target.Copy())
	if err != nil {
		return out, diagnostic.Wrap("recovery.writer.status_connect", err)
	}
	defer conn.Close(context.Background())
	tx, err := conn.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return out, diagnostic.Wrap("recovery.writer.status_begin", err)
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, "SET LOCAL search_path=pg_catalog"); err != nil {
		return out, diagnostic.Wrap("recovery.writer.status_path", err)
	}
	_, source := restoreSourceCatalog(record.Intent.Source)
	actual, err := readRestoreTarget(ctx, tx, source)
	if err != nil {
		return out, err
	}
	result := RecoveryWriterStatus{State: "target_different", ObservedAt: actual.ObservedAt}
	if sameRestoreDatabase(record.Intent.Target, actual) {
		result.State = "identity_absent"
		if actual.ControllerIdentityRelation {
			var epoch string
			var version int
			if err := tx.QueryRow(ctx, "SELECT epoch,schema_version FROM public.controller_identity WHERE singleton").Scan(&epoch, &version); err != nil {
				return out, diagnostic.Wrap("recovery.writer.status_identity", err)
			}
			result.State = "identity_different"
			if epoch == record.Intent.Source.Snapshot.Epoch && SupportsControllerSchema(version) {
				// Observe current ordinary or explicitly recovered writer identity.
				switch {
				case !controllerSchemaBound(version):
					if version == record.Intent.Source.Snapshot.SchemaVersion {
						result.State = "not_prepared"
					}
				default:
					var operation, previous *string
					if err := tx.QueryRow(ctx, `SELECT i.writer_generation,t.restore_operation,t.predecessor_key
FROM public.controller_identity i LEFT JOIN public.writer_transitions t ON t.generation=i.writer_generation WHERE singleton`).Scan(&result.Generation, &operation, &previous); err != nil {
						return out, diagnostic.Wrap("recovery.writer.status_transition", err)
					}
					result.State = "different_writer"
					if result.Generation == generation && operation != nil && *operation == record.Start.ID && previous != nil && *previous == predecessor {
						result.State = "prepared"
						result.Nodes, err = observeRecoveryNodes(ctx, tx, epoch, generation, panel)
						if err != nil {
							return out, diagnostic.Wrap("recovery.writer.status_nodes", err)
						}
					} else if version == record.Intent.Source.Snapshot.SchemaVersion && result.Generation == predecessor {
						// A restored prior recovered generation is not the
						// selected successor. Preparation revalidates its key
						// and predecessor against the accepted source.
						result.State = "successor_not_prepared"
					}
				}
			}
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return out, diagnostic.Wrap("recovery.writer.status_commit", err)
	}
	return result, nil
}

// RecoveryPayload describes one measured direction only. It cannot attest
// to other paths, the application, or continuing availability.
type RecoveryPayload struct {
	RunID, Sender, Receiver string
	Bytes                   uint64
	CapturedAt              time.Time
}

func observeRecoveryNodes(ctx context.Context, tx pgx.Tx, epoch, generation string, panel bool) ([]RecoveryNodeStatus, error) {
	// Keep basic status available to an observer with no access to optional
	// metadata or job history. Both queries use only the recorded destination.
	var extended bool
	if panel {
		if err := tx.QueryRow(ctx, `SELECT has_table_privilege('public.jobs','SELECT') AND has_table_privilege('public.node_metadata','SELECT') AND has_column_privilege('public.writer_handover_receipts','accepted_at','SELECT')`).Scan(&extended); err != nil {
			return nil, err
		}
	}
	const core = `SELECT n.id,n.enrolled,n.revoked,n.writer_generation,
 CASE WHEN n.writer_generation=$1 AND n.contact_generation=$1 THEN n.last_seen END,
 h.node IS NOT NULL`
	const source = ` FROM public.nodes n LEFT JOIN public.writer_handover_receipts h ON h.generation=$1 AND h.node=n.id`
	query := core + `,NULL::timestamptz,''::text,''::text` + source
	// Select only the last submitted Network Test per node. Never substitute
	// an earlier success if the latest evidence is pending or broken.
	if extended {
		query = `WITH latest AS (
 SELECT DISTINCT ON (node) node, command->'path_workload'->>'run_id' AS run
 FROM public.jobs
 WHERE command->>'action' IN ('path_measure','path_service_measure')
 AND command->>'writer_generation'=$1 ORDER BY node,seq DESC
 )
 ` + core + `,h.accepted_at,coalesce(m.labels->>'name',''),coalesce(l.run,'')` + source + `
 LEFT JOIN public.node_metadata m ON m.node=n.id
 LEFT JOIN latest l ON l.node=n.id`
	}
	rows, err := tx.Query(ctx, query+" ORDER BY n.id", generation)
	if err != nil {
		return nil, err
	}
	var nodes []RecoveryNodeStatus
	byRun := make(map[string][]int)
	for rows.Next() {
		var n RecoveryNodeStatus
		var current, run string
		if err := rows.Scan(&n.Node, &n.Enrolled, &n.Revoked, &current, &n.LastContact, &n.Handover, &n.AcceptedAt, &n.Name, &run); err != nil {
			rows.Close()
			return nil, err
		}

		switch {
		case n.Revoked:
			n.State = "revoked"
		case current != generation:
			n.State = "not_admitted"
		case !n.Enrolled:
			n.State = "enrollment_pending"
		case n.LastContact != nil:
			n.State = "contact_observed"
			if n.Handover && run != "" {
				byRun[run] = append(byRun[run], len(nodes))
			}
		default:
			n.State = "admitted_no_contact"
		}
		nodes = append(nodes, n)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(byRun) == 0 {
		return nodes, nil
	}
	// Reuse normal run/receipt validation inside the same read-only snapshot.
	// The projection needs only the two identities, never an initialized Store.
	s := Store{epoch: epoch, writerGeneration: generation}
	var batch pgx.Batch
	var ids []string
	for id := range byRun {
		ids = append(ids, id)
		batch.Queue(pathRunSQL, id)
	}
	results := tx.SendBatch(ctx, &batch)
	defer results.Close()
	for _, id := range ids {
		rows, err := results.Query()
		if err != nil {
			return nil, err
		}
		run, err := s.scanPathRun(rows, id)
		if err != nil {
			continue // malformed evidence cannot prove payload
		}
		for _, i := range byRun[id] {
			nodes[i].Payload = recoveryPayload(nodes[i], run, epoch, generation)
		}
	}
	return nodes, results.Close()
}

func recoveryPayload(n RecoveryNodeStatus, run PathRunView, epoch, generation string) []RecoveryPayload {
	if n.State != "contact_observed" || n.AcceptedAt == nil || !run.CreatedAt.After(*n.AcceptedAt) || len(run.Children) == 0 {
		return nil
	}
	for _, child := range run.Children {
		if child.Command.Epoch != epoch || child.Command.WriterGeneration != generation {
			return nil
		}
	}
	var out []RecoveryPayload
	for _, d := range run.Directions {
		m := d.Receiver
		if d.State != "observed" || m == nil || m.Bytes == 0 || m.GoodputBPS <= 0 || (m.Sender.Node != n.Node && m.Receiver.Node != n.Node) {
			continue
		}
		o := rankingObservation(run, d)
		if o.ReceiptCount != 2 || o.OldestReceiptAt == nil || o.OldestReceiptAt.Before(run.CreatedAt) {
			continue
		}
		out = append(out, RecoveryPayload{RunID: m.RunID, Sender: m.Sender.Node, Receiver: m.Receiver.Node, Bytes: m.Bytes, CapturedAt: m.CapturedAt})
	}
	return out
}
