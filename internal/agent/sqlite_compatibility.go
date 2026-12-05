package agent

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// Journal versions encode both independent durable requirements. V4
// deliberately does not imply a writer binding, and V5 never loses it.
// Existing legacy-only databases retain V2 or V3. These markers are
// monotonic within a database incarnation, not software version gates.
const (
	journalTyped                  = 4
	journalTypedBound             = 5
	journalNativeMigration        = 6
	journalNativeMigrationBound   = 7
	journalVersionedCommands      = 8
	journalVersionedCommandsBound = 9
	telemetryTyped                = 3
	telemetryRegistration         = 4
)

func journalSchemaSupported(v int) bool {
	return v >= 1 && v <= journalVersionedCommandsBound
}

func journalSchemaBound(v int) bool {
	return v == 3 || v == journalTypedBound || v == journalNativeMigrationBound || v == journalVersionedCommandsBound
}

func telemetrySchemaSupported(v int) bool {
	return v >= 1 && v <= telemetryRegistration
}

func telemetrySchemaHasDelivery(v int) bool {
	return v == 2 || v == telemetryTyped || v == telemetryRegistration
}

// Called only on the typed durable write path, in the same transaction.
// A failed or rolled-back admission cannot advance the marker.
func requireTypedJournal(ctx context.Context, tx *sql.Tx) error {
	var v int
	if err := tx.QueryRowContext(ctx, "PRAGMA user_version").Scan(&v); err != nil {
		return sqliteFailure("journal.typed_schema.read", err)
	}
	var statement string
	switch v {
	case 2:
		statement = "PRAGMA user_version=4"
	case 3:
		statement = "PRAGMA user_version=5"
	case journalTyped, journalTypedBound, journalNativeMigration, journalNativeMigrationBound, journalVersionedCommands, journalVersionedCommandsBound:
		return nil
	default:
		return unsupportedSQLiteSchema("journal.typed_schema", v)
	}
	_, err := tx.ExecContext(ctx, statement)
	return sqliteFailure("journal.typed_schema.activate", err)
}

func journalSchemaNativeMigration(v int) bool {
	return v >= journalNativeMigration && v <= journalVersionedCommandsBound
}

func requireNativeMigrationJournal(ctx context.Context, tx *sql.Tx) error {
	var v int
	if err := tx.QueryRowContext(ctx, "PRAGMA user_version").Scan(&v); err != nil {
		return sqliteFailure("journal.native_migration_schema.read", err)
	}
	var statement string
	switch v {
	case 2, journalTyped:
		statement = "PRAGMA user_version=6"
	case 3, journalTypedBound:
		statement = "PRAGMA user_version=7"
	case journalNativeMigration, journalNativeMigrationBound, journalVersionedCommands, journalVersionedCommandsBound:
		return nil
	default:
		return unsupportedSQLiteSchema("journal.native_migration_schema", v)
	}
	_, err := tx.ExecContext(ctx, statement)
	return sqliteFailure("journal.native_migration_schema.activate", err)
}

func requireTypedTelemetry(ctx context.Context, tx *sql.Tx) error {
	var v int
	if err := tx.QueryRowContext(ctx, "PRAGMA user_version").Scan(&v); err != nil {
		return sqliteFailure("telemetry.typed_schema.read", err)
	}
	switch v {
	case 2:
		_, err := tx.ExecContext(ctx, "PRAGMA user_version=3")
		return sqliteFailure("telemetry.typed_schema.activate", err)
	case telemetryTyped, telemetryRegistration:
		return nil
	default:
		return unsupportedSQLiteSchema("telemetry.typed_schema", v)
	}
}

// A versioned effect record, including a rejected one, requires a reader
// which understands its original intent. No startup-only upgrade.
func requireVersionedCommandJournal(ctx context.Context, tx *sql.Tx) error {
	var v int
	if err := tx.QueryRowContext(ctx, "PRAGMA user_version").Scan(&v); err != nil {
		return err
	}
	var statement string
	switch v {
	case 2, journalTyped, journalNativeMigration:
		statement = "PRAGMA user_version=8"
	case 3, journalTypedBound, journalNativeMigrationBound:
		statement = "PRAGMA user_version=9"
	case journalVersionedCommands, journalVersionedCommandsBound:
		return nil
	default:
		return unsupportedSQLiteSchema("journal.command_codec", v)
	}
	_, err := tx.ExecContext(ctx, statement)
	return sqliteFailure("journal.command_codec.activate", err)
}

// Validate only records of the newer effect shape on open/recovery. A
// legacy schema cannot contain them, even when an offline edit mislabeled
// the database. The original fingerprint is never reconstructed lossily.
func validateVersionedCommandStorage(ctx context.Context, tx *sql.Tx, version int) error {
	rows, err := tx.QueryContext(ctx, `SELECT id,source,fingerprint,command FROM operations
WHERE json_valid(CAST(command AS TEXT)) AND (json_extract(CAST(command AS TEXT),'$.version') <> 1
OR json_type(CAST(command AS TEXT),'$.resource.frp.server.registration')='object'
OR coalesce(json_extract(CAST(command AS TEXT),'$.resource.frp.client.client_id'),'')<>''
OR coalesce(json_extract(CAST(command AS TEXT),'$.resource.frp.client.user'),'')<>'')`)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var id, source, fp string
		var raw []byte
		var c protocol.Command
		if err := rows.Scan(&id, &source, &fp, &raw); err != nil {
			return err
		}
		if version < journalVersionedCommands || json.Unmarshal(raw, &c) != nil || c.Version != protocol.CommandFRPRegistrationVersion ||
			c.Validate() != nil || c.ValidateSource(source) != nil || id != operationKey(source, c.ID) || fp != c.Fingerprint() {
			return errors.New("invalid retained versioned command or incompatible journal schema")
		}
	}
	return rows.Err()
}

func requireRegistrationTelemetry(ctx context.Context, tx *sql.Tx) error {
	var v int
	if err := tx.QueryRowContext(ctx, "PRAGMA user_version").Scan(&v); err != nil {
		return err
	}
	switch v {
	case 2, telemetryTyped:
		_, err := tx.ExecContext(ctx, "PRAGMA user_version=4")
		return sqliteFailure("telemetry.registration_schema.activate", err)
	case telemetryRegistration:
		return nil
	default:
		return unsupportedSQLiteSchema("telemetry.registration_schema", v)
	}
}

func unsupportedSQLiteSchema(stage string, v int) error {
	return diagnostic.Known(stage, "configuration", fmt.Errorf("unsupported SQLite schema %d; preserve the selected database and use a compatible Agent or explicit verified recovery", v))
}
