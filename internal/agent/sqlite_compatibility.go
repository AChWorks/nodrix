package agent

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/AChWorks/nodrix/internal/diagnostic"
)

// Journal versions encode both independent durable requirements. V4
// deliberately does not imply a writer binding, and V5 never loses it.
// Existing legacy-only databases retain V2 or V3. These markers are
// monotonic within a database incarnation, not software version gates.
const (
	journalTyped      = 4
	journalTypedBound = 5
	telemetryTyped    = 3
)

func journalSchemaSupported(v int) bool {
	return v >= 1 && v <= journalTypedBound
}

func journalSchemaBound(v int) bool {
	return v == 3 || v == journalTypedBound
}

func telemetrySchemaSupported(v int) bool {
	return v >= 1 && v <= telemetryTyped
}

func telemetrySchemaHasDelivery(v int) bool {
	return v == 2 || v == telemetryTyped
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
	case journalTyped, journalTypedBound:
		return nil
	default:
		return unsupportedSQLiteSchema("journal.typed_schema", v)
	}
	_, err := tx.ExecContext(ctx, statement)
	return sqliteFailure("journal.typed_schema.activate", err)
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
	case telemetryTyped:
		return nil
	default:
		return unsupportedSQLiteSchema("telemetry.typed_schema", v)
	}
}

func unsupportedSQLiteSchema(stage string, v int) error {
	return diagnostic.Known(stage, "configuration", fmt.Errorf("unsupported SQLite schema %d; preserve the selected database and use a compatible Agent or explicit verified recovery", v))
}
