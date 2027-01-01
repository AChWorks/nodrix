package agent

import (
	"context"
	"database/sql"
	"errors"
	"sort"
	"strings"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/recovery"
)

// StageOfflineManagement uses ordinary verified staging and additionally
// observes management and optional telemetry evidence on the same private
// immutable native components
// before publication. No second copy, runtime startup or new admission
// requirement. A malformed historical row makes the affected projection
// unavailable, but does not erase independent evidence or prevent staging.
func StageOfflineManagement(ctx context.Context, directory, destination string, expected recovery.AgentStateManifest) (recovery.AgentManagementObservation, error) {
	out := recovery.AgentManagementObservation{Manifest: expected, Telemetry: &recovery.AgentTelemetryObservation{State: "spool_absent"}}
	err := stageOfflineState(ctx, directory, destination, expected, func(path string, component recovery.AgentStateComponent) {
		if component.Name == recovery.AgentTelemetryMember {
			out.Telemetry = observeOfflineTelemetry(ctx, path, expected.Node, expected.Epoch, component.SchemaVersion)
			return
		}
		if component.Name != recovery.AgentJournalMember {
			return
		}
		evidence, err := readOfflineManagement(ctx, path, expected.Node, expected.Epoch, component.SchemaVersion, nil)
		if err != nil {
			d := diagnostic.Describe(err)
			out.FailureStage, out.FailureClass = d.Stage, d.Class
			return
		}
		out.Evidence = &evidence
	})
	if err != nil {
		// A partial/unpublished result is not the selected staged artifact.
		return recovery.AgentManagementObservation{}, err
	}
	return out, nil
}

func savedOperationIdentity(source, id string) (recovery.OperationIdentity, error) {
	id, ok := strings.CutPrefix(id, source+":")
	if !ok {
		return recovery.OperationIdentity{}, diagnostic.Known("agent.recovery.management.operation_key", "validation", errors.New("saved operation key and source differ"))
	}
	return recovery.OperationIdentity{Source: source, ID: id}, nil
}

func readOfflineManagement(ctx context.Context, path, node, epoch string, version int, handover *recovery.WriterHandover) (out recovery.ManagementEvidence, err error) {
	db, err := sql.Open("sqlite", sqliteRecoveryURI(path, "ro", true))
	if err != nil {
		return out, sqliteFailure("agent.recovery.management.open", err)
	}
	defer func() { err = errors.Join(err, sqliteFailure("agent.recovery.management.close", db.Close())) }()
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return out, sqliteFailure("agent.recovery.management.begin", err)
	}
	defer tx.Rollback()
	var retired map[string]bool
	if handover != nil {
		retired = make(map[string]bool)
		handover.RetiredWriters = retired
	}
	binding, err := readWriterBindingHistory(ctx, tx, version, retired)
	if err != nil {
		return out, err
	}
	out.WriterGeneration = binding.Generation
	out.PreviousWriterGeneration = binding.Predecessor
	rows, err := tx.QueryContext(ctx, `SELECT r.key,r.fence,r.local_authority,r.managed,r.spec,r.pending,o.source
FROM resources r LEFT JOIN operations o ON o.id=r.pending ORDER BY r.key`)
	if err != nil {
		return out, sqliteFailure("agent.recovery.management.resources", err)
	}
	for rows.Next() {
		var v recovery.ManagementAuthority
		var local recovery.LocalResourceEvidence
		var spec []byte
		var pending, source sql.NullString
		if err := rows.Scan(&v.Resource, &v.Fence, &v.LocalAuthority, &local.Managed, &spec, &pending, &source); err != nil {
			rows.Close()
			return out, sqliteFailure("agent.recovery.management.resource", err)
		}
		if len(spec) > 0 && (strings.HasPrefix(v.Resource, "stl:") || strings.HasPrefix(v.Resource, "backhaul:") || strings.HasPrefix(v.Resource, "frp:")) {
			local.DesiredLifecycle, err = instanceIntent(ctx, tx, v.Resource, local.Managed)
			if err != nil {
				rows.Close()
				return out, diagnostic.Wrap("agent.recovery.management.lifecycle", err)
			}
		}
		local.SpecSHA256, err = recovery.ManagementSpecDigest(v.Resource, spec)
		if err != nil {
			rows.Close()
			return out, err
		}
		if pending.Valid {
			key, err := savedOperationIdentity(source.String, pending.String)
			if err != nil {
				rows.Close()
				return out, err
			}
			local.Pending = &key
		}
		v.AuthorityKnown = true
		v.Local = &local
		out.Resources = append(out.Resources, v)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return out, sqliteFailure("agent.recovery.management.resources", err)
	}
	rows, err = tx.QueryContext(ctx, "SELECT id,source,fingerprint,command,state,receipt,sent FROM operations ORDER BY seq")
	if err != nil {
		return out, sqliteFailure("agent.recovery.management.operations", err)
	}
	for rows.Next() {
		var id, source, fingerprint, state string
		var command, receipt []byte
		var sent bool
		if err := rows.Scan(&id, &source, &fingerprint, &command, &state, &receipt, &sent); err != nil {
			rows.Close()
			return out, sqliteFailure("agent.recovery.management.operation", err)
		}
		key, err := savedOperationIdentity(source, id)
		if err != nil {
			rows.Close()
			return out, err
		}
		v, err := recovery.ProjectManagementOperation(key, node, epoch, state, nil, &fingerprint, command, receipt, &sent)
		if err != nil {
			rows.Close()
			return out, err
		}
		out.Operations = append(out.Operations, v)
		if handover != nil {
			handover.Operations = append(handover.Operations, recovery.SavedWriterOperation{Evidence: v, Command: command, Receipt: receipt})
		}
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return out, sqliteFailure("agent.recovery.management.operations", err)
	}
	sort.Slice(out.Operations, func(i, j int) bool {
		a, b := out.Operations[i].Identity, out.Operations[j].Identity
		if a.Source != b.Source {
			return a.Source < b.Source
		}
		return a.ID < b.ID
	})
	return out, sqliteFailure("agent.recovery.management.commit", tx.Commit())
}
