package controller

import (
	"context"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// InstallationDatabase is deliberately narrower than recovery catalog
// evidence. It identifies an existing reachable database without returning
// its connection string, credentials, application data or role names.
// Relation counts are advisory; even a matching identity is not permission
// to initialize, migrate, restore or replace a writer.
type InstallationDatabase struct {
	PostgreSQLVersion int    `json:"postgresql_version_num"`
	Relations         int64  `json:"non_system_relations"`
	State             string `json:"state"`
	SchemaVersion     int    `json:"schema_version,omitempty"`
}

// ObserveInstallationDatabase uses the same DSN parser as startup and the
// existing read-only recovery destination snapshot, not Store.Open (which
// initializes a fresh database). No fixed PostgreSQL version or new admission gate.
func ObserveInstallationDatabase(ctx context.Context, dsn, epoch string) (out InstallationDatabase, err error) {
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return out, err
	}
	// Protect even pre-transaction queries made by the client.
	cfg.ConnConfig.RuntimeParams["default_transaction_read_only"] = "on"
	conn, err := pgx.ConnectConfig(ctx, cfg.ConnConfig)
	if err != nil {
		return out, err
	}
	defer conn.Close(ctx)
	_, err = observeRestoreTargetWith(ctx, conn, nil, func(tx pgx.Tx, t *RestoreTarget) error {
		out.PostgreSQLVersion, out.Relations = t.PostgreSQLVersion, t.NonSystemRelations
		if !t.ControllerIdentityRelation {
			out.State = "existing_relations"
			if t.NonSystemRelations == 0 {
				out.State = "no_non_system_relations_observed"
			}
			return nil
		}
		var actual string
		if err := tx.QueryRow(ctx, "SELECT epoch,schema_version FROM public.controller_identity WHERE singleton").Scan(&actual, &out.SchemaVersion); err != nil {
			return err
		}
		switch {
		case actual != epoch:
			out.State = "different_identity"
		case !SupportsControllerSchema(out.SchemaVersion):
			out.State = "schema_not_supported_by_current_reader"
		default:
			out.State = "matching_identity"
		}
		return nil
	})
	return out, err
}
