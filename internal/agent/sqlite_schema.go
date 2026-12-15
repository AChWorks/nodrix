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

const (
	journalCurrent   = recovery.AgentJournalCurrent
	journalRecovered = recovery.AgentJournalRecovered
	telemetryCurrent = 5
)

func journalSchemaSupported(v int) bool   { return recovery.SupportsAgentJournalSchema(v) }
func journalSchemaBound(v int) bool       { return recovery.AgentJournalSchemaBound(v) }
func telemetrySchemaSupported(v int) bool { return v == telemetryCurrent }

// Validate retained versioned commands and receipts without changing their
// original source-qualified identities or fingerprints.
func validateVersionedCommandStorage(ctx context.Context, tx *sql.Tx) error {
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
		if json.Unmarshal(raw, &c) != nil || (c.Version != protocol.CommandFRPRegistrationVersion && c.Version != protocol.CommandInstanceLifecycleVersion && c.Version != protocol.CommandNativeBackhaulVersion && c.Version != protocol.CommandCertificateApplicationVersion && c.Version != protocol.CommandSTLPlainVersion && c.Version != protocol.CommandSTLTuningVersion && c.Version != protocol.CommandSTLProtectedVersion && c.Version != protocol.CommandSTLQuickPairingVersion && c.Version != protocol.CommandNativeConfigurationVersion && c.Version != protocol.CommandCreationCleanupVersion && c.Version != protocol.CommandCreationMaterialVersion) ||
			c.Validate() != nil || c.ValidateSource(source) != nil || id != operationKey(source, c.ID) || fp != c.Fingerprint() {
			return errors.New("invalid retained versioned command")
		}
		if c.Version == protocol.CommandNativeBackhaulVersion || c.Version == protocol.CommandInstanceLifecycleVersion || c.Version == protocol.CommandCertificateApplicationVersion || c.Version == protocol.CommandSTLPlainVersion || c.Version == protocol.CommandSTLTuningVersion || c.Version == protocol.CommandSTLProtectedVersion || c.Version == protocol.CommandSTLQuickPairingVersion || c.Version == protocol.CommandNativeConfigurationVersion || c.Version == protocol.CommandCreationCleanupVersion || c.Version == protocol.CommandCreationMaterialVersion {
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

func unsupportedSQLiteSchema(stage string, v int) error {
	return diagnostic.Known(stage, "configuration", fmt.Errorf("unsupported SQLite schema %d; preserve the selected database and use a fresh current installation", v))
}
