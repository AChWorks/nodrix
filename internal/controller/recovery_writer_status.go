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
}

// ObserveRecoveryWriter uses the existing restore identity and transition
// evidence. In particular it never opens a Store (which can migrate or
// initialize a database), prepares a writer, or changes a node.
func ObserveRecoveryWriter(ctx context.Context, recordPath string, target *pgx.ConnConfig, generation, predecessor string) (out RecoveryWriterStatus, err error) {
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
				// Observe the same schema families as startup and writer preparation.
				// Later feature activation preserves the bound/unbound distinction.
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
						rows, err := tx.Query(ctx, `SELECT n.id,n.enrolled,n.revoked,n.writer_generation,
CASE WHEN n.writer_generation=$1 AND n.contact_generation=$1 THEN n.last_seen END,
EXISTS(SELECT 1 FROM public.writer_handover_receipts h WHERE h.generation=$1 AND h.node=n.id)
FROM public.nodes n ORDER BY n.id`, generation)
						if err != nil {
							return out, diagnostic.Wrap("recovery.writer.status_nodes", err)
						}
						for rows.Next() {
							var n RecoveryNodeStatus
							var current string
							if err := rows.Scan(&n.Node, &n.Enrolled, &n.Revoked, &current, &n.LastContact, &n.Handover); err != nil {
								rows.Close()
								return out, diagnostic.Wrap("recovery.writer.status_node", err)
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
							default:
								n.State = "admitted_no_contact"
							}
							result.Nodes = append(result.Nodes, n)
						}
						rows.Close()
						if err := rows.Err(); err != nil {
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
