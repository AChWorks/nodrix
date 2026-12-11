package agent

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/AChWorks/nodrix/internal/recovery"
)

// Journal versions encode both independent durable requirements. V4
// deliberately does not imply a writer binding, and V5 never loses it.
// Existing legacy-only databases retain V2 or V3. These markers are
// monotonic within a database incarnation, not software version gates.
const (
	journalTyped                       = recovery.AgentJournalTyped
	journalTypedBound                  = recovery.AgentJournalTypedBound
	journalNativeMigration             = recovery.AgentJournalNativeMigration
	journalNativeMigrationBound        = recovery.AgentJournalNativeMigrationBound
	journalVersionedCommands           = recovery.AgentJournalVersionedCommands
	journalVersionedCommandsBound      = recovery.AgentJournalVersionedCommandsBound
	journalInstanceLifecycle           = recovery.AgentJournalInstanceLifecycle
	journalInstanceLifecycleBound      = recovery.AgentJournalInstanceLifecycleBound
	journalNativeBackhaul              = recovery.AgentJournalNativeBackhaul
	journalNativeBackhaulBound         = recovery.AgentJournalNativeBackhaulBound
	journalCertificateApplication      = recovery.AgentJournalCertificateApplication
	journalCertificateApplicationBound = recovery.AgentJournalCertificateApplicationBound
	journalSTLPlain                    = recovery.AgentJournalSTLPlain
	journalSTLPlainBound               = recovery.AgentJournalSTLPlainBound
	journalSTLTuning                   = recovery.AgentJournalSTLTuning
	journalSTLTuningBound              = recovery.AgentJournalSTLTuningBound
	journalSTLProtected                = recovery.AgentJournalSTLProtected
	journalSTLProtectedBound           = recovery.AgentJournalSTLProtectedBound
	journalSTLQuickPairing             = recovery.AgentJournalSTLQuickPairing
	journalSTLQuickPairingBound        = recovery.AgentJournalSTLQuickPairingBound
	journalCreationCleanup             = recovery.AgentJournalCreationCleanup
	journalCreationCleanupBound        = recovery.AgentJournalCreationCleanupBound
	journalCreationMaterial            = recovery.AgentJournalCreationMaterial
	journalCreationMaterialBound       = recovery.AgentJournalCreationMaterialBound
	telemetryTyped                     = 3
	telemetryRegistration              = 4
)

func journalSchemaSupported(v int) bool {
	return recovery.SupportsAgentJournalSchema(v)
}

func journalSchemaBound(v int) bool {
	return recovery.AgentJournalSchemaBound(v)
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
	case journalTyped, journalTypedBound, journalNativeMigration, journalNativeMigrationBound, journalVersionedCommands, journalVersionedCommandsBound, journalInstanceLifecycle, journalInstanceLifecycleBound, journalNativeBackhaul, journalNativeBackhaulBound, journalCertificateApplication, journalCertificateApplicationBound, journalSTLPlain, journalSTLPlainBound, journalSTLTuning, journalSTLTuningBound, journalSTLProtected, journalSTLProtectedBound, journalSTLQuickPairing, journalSTLQuickPairingBound, journalCreationCleanup, journalCreationCleanupBound, journalCreationMaterial, journalCreationMaterialBound:
		return nil
	default:
		return unsupportedSQLiteSchema("journal.typed_schema", v)
	}
	_, err := tx.ExecContext(ctx, statement)
	return sqliteFailure("journal.typed_schema.activate", err)
}

func journalSchemaNativeMigration(v int) bool {
	return v >= journalNativeMigration && v <= journalCreationMaterialBound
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
	case journalNativeMigration, journalNativeMigrationBound, journalVersionedCommands, journalVersionedCommandsBound, journalInstanceLifecycle, journalInstanceLifecycleBound, journalNativeBackhaul, journalNativeBackhaulBound, journalCertificateApplication, journalCertificateApplicationBound, journalSTLPlain, journalSTLPlainBound, journalSTLTuning, journalSTLTuningBound, journalSTLProtected, journalSTLProtectedBound, journalSTLQuickPairing, journalSTLQuickPairingBound, journalCreationCleanup, journalCreationCleanupBound, journalCreationMaterial, journalCreationMaterialBound:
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
	case journalVersionedCommands, journalVersionedCommandsBound, journalInstanceLifecycle, journalInstanceLifecycleBound, journalNativeBackhaul, journalNativeBackhaulBound, journalCertificateApplication, journalCertificateApplicationBound, journalSTLPlain, journalSTLPlainBound, journalSTLTuning, journalSTLTuningBound, journalSTLProtected, journalSTLProtectedBound, journalSTLQuickPairing, journalSTLQuickPairingBound, journalCreationCleanup, journalCreationCleanupBound, journalCreationMaterial, journalCreationMaterialBound:
		return nil
	default:
		return unsupportedSQLiteSchema("journal.command_codec", v)
	}
	_, err := tx.ExecContext(ctx, statement)
	return sqliteFailure("journal.command_codec.activate", err)
}

func requireInstanceLifecycleJournal(ctx context.Context, tx *sql.Tx) error {
	var v int
	if err := tx.QueryRowContext(ctx, "PRAGMA user_version").Scan(&v); err != nil {
		return err
	}
	if v >= journalInstanceLifecycle && journalSchemaSupported(v) {
		return nil
	}
	if !journalSchemaSupported(v) {
		return unsupportedSQLiteSchema("journal.instance_lifecycle", v)
	}
	statement := "PRAGMA user_version=10"
	if journalSchemaBound(v) {
		statement = "PRAGMA user_version=11"
	}
	_, err := tx.ExecContext(ctx, statement)
	return sqliteFailure("journal.instance_lifecycle.activate", err)
}

func requireNativeBackhaulJournal(ctx context.Context, tx *sql.Tx) error {
	var v int
	if err := tx.QueryRowContext(ctx, "PRAGMA user_version").Scan(&v); err != nil {
		return err
	}
	if v >= journalNativeBackhaul && journalSchemaSupported(v) {
		return nil
	}
	if !journalSchemaSupported(v) {
		return unsupportedSQLiteSchema("journal.native_backhaul", v)
	}
	statement := "PRAGMA user_version=12"
	if journalSchemaBound(v) {
		statement = "PRAGMA user_version=13"
	}
	_, err := tx.ExecContext(ctx, statement)
	return sqliteFailure("journal.native_backhaul.activate", err)
}

func requireCertificateApplicationJournal(ctx context.Context, tx *sql.Tx) error {
	var v int
	if err := tx.QueryRowContext(ctx, "PRAGMA user_version").Scan(&v); err != nil {
		return err
	}
	if v >= journalCertificateApplication && journalSchemaSupported(v) {
		return nil
	}
	if !journalSchemaSupported(v) {
		return unsupportedSQLiteSchema("journal.certificate_application", v)
	}
	statement := "PRAGMA user_version=14"
	if journalSchemaBound(v) {
		statement = "PRAGMA user_version=15"
	}
	_, err := tx.ExecContext(ctx, statement)
	return sqliteFailure("journal.certificate_application.activate", err)
}

func requireSTLPlainJournal(ctx context.Context, tx *sql.Tx) error {
	var v int
	if err := tx.QueryRowContext(ctx, "PRAGMA user_version").Scan(&v); err != nil {
		return err
	}
	if v >= journalSTLPlain && journalSchemaSupported(v) {
		return nil
	}
	if !journalSchemaSupported(v) {
		return unsupportedSQLiteSchema("journal.stl_plain", v)
	}
	statement := "PRAGMA user_version=16"
	if journalSchemaBound(v) {
		statement = "PRAGMA user_version=17"
	}
	_, err := tx.ExecContext(ctx, statement)
	return sqliteFailure("journal.stl_plain.activate", err)
}

func requireSTLTuningJournal(ctx context.Context, tx *sql.Tx) error {
	var v int
	if err := tx.QueryRowContext(ctx, "PRAGMA user_version").Scan(&v); err != nil {
		return err
	}
	if v >= journalSTLTuning && journalSchemaSupported(v) {
		return nil
	}
	if !journalSchemaSupported(v) {
		return unsupportedSQLiteSchema("journal.stl_tuning", v)
	}
	statement := "PRAGMA user_version=18"
	if journalSchemaBound(v) {
		statement = "PRAGMA user_version=19"
	}
	_, err := tx.ExecContext(ctx, statement)
	return sqliteFailure("journal.stl_tuning.activate", err)
}

func requireSTLProtectedJournal(ctx context.Context, tx *sql.Tx) error {
	var v int
	if err := tx.QueryRowContext(ctx, "PRAGMA user_version").Scan(&v); err != nil {
		return err
	}
	if v >= journalSTLProtected && journalSchemaSupported(v) {
		return nil
	}
	if !journalSchemaSupported(v) {
		return unsupportedSQLiteSchema("journal.stl_protected", v)
	}
	statement := "PRAGMA user_version=20"
	if journalSchemaBound(v) {
		statement = "PRAGMA user_version=21"
	}
	_, err := tx.ExecContext(ctx, statement)
	return sqliteFailure("journal.stl_protected.activate", err)
}

func requireCreationCleanupJournal(ctx context.Context, tx *sql.Tx) error {
	var v int
	if err := tx.QueryRowContext(ctx, "PRAGMA user_version").Scan(&v); err != nil {
		return err
	}
	if v >= journalCreationCleanup && journalSchemaSupported(v) {
		return nil
	}
	if !journalSchemaSupported(v) {
		return unsupportedSQLiteSchema("journal.creation_cleanup", v)
	}
	statement := "PRAGMA user_version=24"
	if journalSchemaBound(v) {
		statement = "PRAGMA user_version=25"
	}
	_, err := tx.ExecContext(ctx, statement)
	return sqliteFailure("journal.creation_cleanup.activate", err)
}

func requireCreationMaterialJournal(ctx context.Context, tx *sql.Tx) error {
	var v int
	if err := tx.QueryRowContext(ctx, "PRAGMA user_version").Scan(&v); err != nil {
		return err
	}
	if v >= journalCreationMaterial && journalSchemaSupported(v) {
		return nil
	}
	if !journalSchemaSupported(v) {
		return unsupportedSQLiteSchema("journal.creation_material", v)
	}
	statement := "PRAGMA user_version=26"
	if journalSchemaBound(v) {
		statement = "PRAGMA user_version=27"
	}
	_, err := tx.ExecContext(ctx, statement)
	return sqliteFailure("journal.creation_material.activate", err)
}

func requireSTLQuickPairingJournal(ctx context.Context, tx *sql.Tx) error {
	var v int
	if err := tx.QueryRowContext(ctx, "PRAGMA user_version").Scan(&v); err != nil {
		return err
	}
	if v >= journalSTLQuickPairing && journalSchemaSupported(v) {
		return nil
	}
	if !journalSchemaSupported(v) {
		return unsupportedSQLiteSchema("journal.stl_quick_pairing", v)
	}
	statement := "PRAGMA user_version=22"
	if journalSchemaBound(v) {
		statement = "PRAGMA user_version=23"
	}
	_, err := tx.ExecContext(ctx, statement)
	return sqliteFailure("journal.stl_quick_pairing.activate", err)
}

// Validate only records of the newer effect shape on open/recovery. A
// legacy schema cannot contain them, even when an offline edit mislabeled
// the database. The original fingerprint is never reconstructed lossily.
func validateVersionedCommandStorage(ctx context.Context, tx *sql.Tx, version int) error {
	rows, err := tx.QueryContext(ctx, `SELECT id,source,fingerprint,command,state,receipt FROM operations
WHERE json_valid(CAST(command AS TEXT)) AND (json_extract(CAST(command AS TEXT),'$.version') <> 1
OR json_type(CAST(command AS TEXT),'$.resource.frp.server.registration')='object'
OR coalesce(json_extract(CAST(command AS TEXT),'$.resource.frp.client.client_id'),'')<>''
OR coalesce(json_extract(CAST(command AS TEXT),'$.resource.frp.client.user'),'')<>''
 OR json_type(CAST(command AS TEXT),'$.resource.backhaul.native')='object'
OR json_type(CAST(command AS TEXT),'$.resource.backhaul.tls')='object'
OR coalesce(json_extract(CAST(command AS TEXT),'$.resource.backhaul.transport'),'') NOT IN ('','tcp')
 OR json_type(CAST(command AS TEXT),'$.resource.link.ipsec')='object'
 OR json_type(CAST(command AS TEXT),'$.resource.link.carrier')='object'
 OR json_extract(CAST(command AS TEXT),'$.resource.link.backend') IN ('wireguard-wss','wireguard-quic','masque')
 OR json_extract(CAST(command AS TEXT),'$.resource.link.backend') IN ('ipsec-esp','ipsec-nat-t')
 OR json_type(CAST(command AS TEXT),'$.creation_material')='object'
 OR json_type(CAST(command AS TEXT),'$.quick_pairing')='object'
 OR json_type(CAST(command AS TEXT),'$.stl_tuning')='object'
 OR json_extract(CAST(command AS TEXT),'$.action')='stl_tune'
 OR json_type(CAST(command AS TEXT),'$.resource.link.native')='object'
 OR json_extract(CAST(command AS TEXT),'$.resource.link.backend') IN ('gre-gue','ipip-fou','ipip-gue','l2tpv3')
 OR json_type(CAST(command AS TEXT),'$.configuration_application')='object'
 OR json_type(CAST(command AS TEXT),'$.configuration_recovery')='object'
 OR json_extract(CAST(command AS TEXT),'$.action')='configuration_apply'
 OR json_type(CAST(command AS TEXT),'$.certificate_application')='object'
 OR json_type(CAST(command AS TEXT),'$.certificate_recovery')='object'
 OR json_extract(CAST(command AS TEXT),'$.action')='certificate_apply'
 OR json_type(CAST(command AS TEXT),'$.instance_lifecycle')='object'
 OR json_extract(CAST(command AS TEXT),'$.action') IN ('start','stop','restart','detach'))`)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var id, source, fp, state string
		var raw, receipt []byte
		var c protocol.Command
		if err := rows.Scan(&id, &source, &fp, &raw, &state, &receipt); err != nil {
			return err
		}
		if version < journalVersionedCommands || json.Unmarshal(raw, &c) != nil || (c.Version != protocol.CommandFRPRegistrationVersion && c.Version != protocol.CommandInstanceLifecycleVersion && c.Version != protocol.CommandNativeBackhaulVersion && c.Version != protocol.CommandCertificateApplicationVersion && c.Version != protocol.CommandSTLPlainVersion && c.Version != protocol.CommandSTLTuningVersion && c.Version != protocol.CommandSTLProtectedVersion && c.Version != protocol.CommandSTLQuickPairingVersion && c.Version != protocol.CommandNativeConfigurationVersion && c.Version != protocol.CommandCreationCleanupVersion && c.Version != protocol.CommandCreationMaterialVersion) ||
			c.Validate() != nil || c.ValidateSource(source) != nil || id != operationKey(source, c.ID) || fp != c.Fingerprint() {
			return errors.New("invalid retained versioned command or incompatible journal schema")
		}
		if c.Version == protocol.CommandCreationMaterialVersion && version < journalCreationMaterial {
			return errors.New("generated material requires compatible journal schema")
		}
		if c.Version == protocol.CommandCreationCleanupVersion && version < journalCreationCleanup {
			return errors.New("guarded removal requires compatible journal schema")
		}
		if (c.Version == protocol.CommandSTLQuickPairingVersion || c.Version == protocol.CommandNativeConfigurationVersion) && version < journalSTLQuickPairing {
			return errors.New("native pairing requires compatible journal schema")
		}
		if c.Version == protocol.CommandSTLProtectedVersion && version < journalSTLProtected {
			return errors.New("protected STL resource requires compatible journal schema")
		}
		if c.Version == protocol.CommandSTLTuningVersion && version < journalSTLTuning {
			return errors.New("STL tuning requires compatible journal schema")
		}
		if c.Version == protocol.CommandSTLPlainVersion && version < journalSTLPlain {
			return errors.New("native STL configuration requires compatible journal schema")
		}
		if c.Version == protocol.CommandCertificateApplicationVersion && version < journalCertificateApplication {
			return errors.New("certificate application requires compatible journal schema")
		}
		if c.Version == protocol.CommandNativeBackhaulVersion || c.Version == protocol.CommandInstanceLifecycleVersion || c.Version == protocol.CommandCertificateApplicationVersion || c.Version == protocol.CommandSTLPlainVersion || c.Version == protocol.CommandSTLTuningVersion || c.Version == protocol.CommandSTLProtectedVersion || c.Version == protocol.CommandSTLQuickPairingVersion || c.Version == protocol.CommandNativeConfigurationVersion || c.Version == protocol.CommandCreationCleanupVersion || c.Version == protocol.CommandCreationMaterialVersion {
			if c.Version == protocol.CommandNativeBackhaulVersion && version < journalNativeBackhaul {
				return errors.New("native Backhaul command requires its compatible journal schema")
			}
			if version < journalInstanceLifecycle {
				return errors.New("instance lifecycle command requires its compatible journal schema")
			}
			if state == "pending" {
				if len(receipt) != 0 {
					return errors.New("pending lifecycle command has terminal receipt")
				}
			} else {
				var r protocol.Receipt
				if json.Unmarshal(receipt, &r) != nil || r.State != state || r.ValidateFor(c, source) != nil {
					return errors.New("invalid retained instance lifecycle receipt")
				}
			}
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
