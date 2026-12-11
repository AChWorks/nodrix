package agent

import (
	"context"
	"database/sql"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/AChWorks/nodrix/internal/recovery"
	"modernc.org/sqlite"
)

// BackupOfflineState uses the same exclusive executor/spool locks as normal
// Agent startup at the actual configured path, not an alternate alias.
// Other writers outside that contract must already be absent.
// Both locks remain held across both native snapshots and
// publication, including when the spool is absent. This is an offline
// operation, not a claim that independent online captures are atomic.
// Stop the selected Agent normally, or recover its abandoned locks after
// process loss. Never stop another process, initialize a missing database,
// trim a spool, rewrite a fence, or reopen the source with runtime migration.
func BackupOfflineState(ctx context.Context, journalPath, node, epoch, destination string) (recovery.AgentStateManifest, error) {
	return backupOfflineState(ctx, journalPath, node, epoch, destination, true, nil)
}

// BindAndBackupWriterGeneration commits the explicit binding and captures
// the exact selected journal/spool under the same existing ownership
// locks. The source Agent must remain the sole local owner. If capture
// fails after the binding commits, repeat the same selection; no rollback
// to the old writer or restoration of stale journal bytes is implied.
func BindAndBackupWriterGeneration(ctx context.Context, journalPath, node, epoch, destination, previous, next string) (binding WriterBinding, manifest recovery.AgentStateManifest, err error) {
	manifest, err = backupOfflineState(ctx, journalPath, node, epoch, destination, false, func() error {
		var e error
		binding, e = bindLockedWriterGeneration(ctx, journalPath, node, epoch, previous, next)
		return e
	})
	return
}

func backupOfflineState(ctx context.Context, journalPath, node, epoch, destination string, captureLocalState bool, beforeCapture func() error) (recovery.AgentStateManifest, error) {
	if err := ctx.Err(); err != nil {
		return recovery.AgentStateManifest{}, diagnostic.Wrap("agent.recovery.before_capture", err)
	}
	if !protocol.ValidID(node) || !protocol.ValidID(epoch) {
		return recovery.AgentStateManifest{}, diagnostic.Known("agent.recovery.identity", "validation", errors.New("explicit node and epoch required"))
	}
	// A missing spool or sidecar is still reserved for the original Agent.
	// Split preserves the configured directory spelling. Dir/Clean can
	// resolve link/.. lexically to a different parent from the filesystem
	// namespace actually used by native SQLite and the ownership locks.
	parent, name := filepath.Split(journalPath)
	if err := recovery.CheckAgentStateDestination(destination, parent, []string{name, name + ".telemetry"}, name+".handoffs", name+".engine-profiles"); err != nil {
		return recovery.AgentStateManifest{}, err
	}
	// Check existence before acquiring a lock; recheck after both locks
	// have been acquired. The normal owned-path contract applies.
	if _, err := os.Lstat(journalPath); err != nil {
		return recovery.AgentStateManifest{}, diagnostic.Wrap("agent.recovery.source_journal", err)
	}
	journalLock, err := lockOwnedSQLite(journalPath, "journal")
	if err != nil {
		return recovery.AgentStateManifest{}, offlineLockFailure("agent.recovery.lock_journal", err)
	}
	defer journalLock.Close()
	spoolPath := journalPath + ".telemetry"
	spoolLock, err := lockOwnedSQLite(spoolPath, "telemetry spool")
	if err != nil {
		return recovery.AgentStateManifest{}, offlineLockFailure("agent.recovery.lock_spool", err)
	}
	defer spoolLock.Close()
	present, err := offlineSQLitePresent(journalPath)
	if err != nil {
		return recovery.AgentStateManifest{}, diagnostic.Wrap("agent.recovery.source_journal", err)
	}
	if !present {
		return recovery.AgentStateManifest{}, diagnostic.Known("agent.recovery.source_journal", "not_found", errors.New("source journal is absent"))
	}
	telemetry, err := offlineSQLitePresent(spoolPath)
	if err != nil {
		return recovery.AgentStateManifest{}, diagnostic.Wrap("agent.recovery.source_spool", err)
	}
	// The migration-only callback runs inside the private publisher,
	// after destination namespace/ownership preparation and before
	// the first native snapshot; never run it for an occupied target.
	handoffSource, engineSource := "", ""
	if captureLocalState {
		handoffSource = journalPath + ".handoffs"
		engineSource = journalPath + ".engine-profiles"
	}
	return recovery.CreateAgentState(ctx, destination, node, epoch, telemetry, handoffSource, engineSource, func(path, member string) (int, error) {
		if member == recovery.AgentJournalMember && beforeCapture != nil {
			if err := beforeCapture(); err != nil {
				return 0, err
			}
		}
		source := journalPath
		if member == recovery.AgentTelemetryMember {
			source = spoolPath
		}
		if err := nativeSQLiteBackup(ctx, source, path); err != nil {
			return 0, err
		}
		return inspectOfflineSQLite(ctx, path, member, node, epoch)
	})
}

// A local offline mutation already owns the normal journal lock and has
// established that the selected source exists. Never run runtime startup
// migration or change the journal mode just to open the source.
func openExistingOfflineJournal(path string) (*sql.DB, error) {
	u := url.URL{Scheme: "file", Path: path}
	q := u.Query()
	q.Set("mode", "rw")
	q.Add("_pragma", "busy_timeout(5000)")
	q.Add("_pragma", "synchronous(FULL)")
	q.Add("_pragma", "foreign_keys(ON)")
	u.RawQuery = q.Encode()
	db, err := sql.Open("sqlite", u.String())
	if err == nil {
		db.SetMaxOpenConns(1)
	}
	return db, err
}

func validateSelectedOfflineJournal(ctx context.Context, tx *sql.Tx, node, epoch string) (version int, binding WriterBinding, err error) {
	if err = tx.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil {
		return version, binding, sqliteFailure("agent.recovery.journal_version", err)
	}
	if !journalSchemaSupported(version) {
		return version, binding, diagnostic.Known("agent.recovery.journal_version", "validation", errors.New("unsupported selected journal schema"))
	}
	definition, err := journalOfflineDefinition(ctx, tx, version)
	if err != nil {
		return version, binding, err
	}
	if err = validateOfflineStructure(ctx, tx, definition); err != nil {
		return version, binding, err
	}
	if err = validateOfflineJournal(ctx, tx, version, node, epoch); err != nil {
		return version, binding, err
	}
	binding, err = readWriterBinding(ctx, tx, version)
	return version, binding, err
}

func offlineLockFailure(stage string, err error) error {
	if errors.Is(err, syscall.EWOULDBLOCK) {
		return diagnostic.WithDetail(stage, "conflict", "selected Agent SQLite lock is still owned by another executor; stop the selected writer before offline capture", err)
	}
	return diagnostic.Wrap(stage, err)
}

// Absent is different from a missing main file with surviving SQLite
// recovery material. Never silently describe the latter as no spool.
func offlineSQLitePresent(path string) (bool, error) {
	st, err := os.Lstat(path)
	if err == nil {
		if !st.Mode().IsRegular() {
			return false, diagnostic.Known("agent.recovery.source_member", "validation", errors.New("expected a regular source SQLite database"))
		}
		return true, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	for _, suffix := range []string{"-wal", "-shm", "-journal"} {
		if _, err := os.Lstat(path + suffix); err == nil {
			return false, diagnostic.Known("agent.recovery.source_member", "conflict", errors.New("SQLite main file absent but recovery sidecar remains; preserve and reconcile it"))
		} else if !errors.Is(err, os.ErrNotExist) {
			return false, err
		}
	}
	return false, nil
}

func sqliteRecoveryURI(path, mode string, immutable bool) string {
	u := url.URL{Scheme: "file", Path: path}
	q := u.Query()
	q.Set("mode", mode)
	q.Add("_pragma", "busy_timeout(5000)")
	if immutable {
		q.Set("immutable", "1")
	}
	u.RawQuery = q.Encode()
	return u.String()
}

// Under the stopped Agent's exact configured-path locks and trusted stable
// source ownership, a checkpointed DB without any recovery sidecar can be
// opened immutable, avoiding creation of empty WAL/shared-memory files.
// With a sidecar, use ordinary read-only SQLite so committed WAL pages are
// visible and native recovery requirements are diagnosed. Never use
// immutable=1 for a source with surviving recovery material.
func offlineSQLiteImmutable(path string) (bool, error) {
	immutable := true
	for _, suffix := range []string{"-wal", "-shm", "-journal"} {
		info, err := os.Lstat(path + suffix)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return false, err
		}
		if !info.Mode().IsRegular() {
			return false, diagnostic.Known("agent.recovery.source_member", "validation", errors.New("nonregular SQLite source sidecar"))
		}
		immutable = false
	}
	return immutable, nil
}

// Native SQLite backup includes committed WAL pages; copying just the
// main file is not a valid backup. The source is read-only. SQLite may
// use native shared-memory sidecars for a WAL source. The destination
// alone is normalized to a standalone file.
func nativeSQLiteBackup(ctx context.Context, source, destination string) (err error) {
	f, err := os.OpenFile(destination, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return diagnostic.Wrap("agent.recovery.create_native", err)
	}
	if err = f.Close(); err != nil {
		return diagnostic.Wrap("agent.recovery.close_native", err)
	}
	immutable, err := offlineSQLiteImmutable(source)
	if err != nil {
		return diagnostic.Wrap("agent.recovery.source_sidecars", err)
	}
	db, err := sql.Open("sqlite", sqliteRecoveryURI(source, "ro", immutable))
	if err != nil {
		return sqliteFailure("agent.recovery.open_source", err)
	}
	defer func() { err = errors.Join(err, sqliteFailure("agent.recovery.close_source", db.Close())) }()
	conn, err := db.Conn(ctx)
	if err != nil {
		return sqliteFailure("agent.recovery.connect_source", err)
	}
	err = conn.Raw(func(driverConn any) (err error) {
		native, ok := driverConn.(interface {
			NewBackup(string) (*sqlite.Backup, error)
		})
		if !ok {
			return diagnostic.Known("agent.recovery.native_api", "configuration", errors.New("SQLite driver does not expose native backup"))
		}
		backup, err := native.NewBackup(sqliteRecoveryURI(destination, "rw", false))
		if err != nil {
			return err
		}
		defer func() { err = errors.Join(err, backup.Finish()) }()
		for {
			if err := ctx.Err(); err != nil {
				return err
			}
			more, err := backup.Step(128) // cancellation granularity, not a database size cap
			if err != nil || !more {
				return err
			}
		}
	})
	if err = errors.Join(err, conn.Close()); err != nil {
		return sqliteFailure("agent.recovery.native_backup", err)
	}
	target, err := sql.Open("sqlite", sqliteRecoveryURI(destination, "rw", false))
	if err != nil {
		return sqliteFailure("agent.recovery.open_capture", err)
	}
	var mode string
	err = target.QueryRowContext(ctx, "PRAGMA journal_mode=DELETE").Scan(&mode)
	if err == nil && mode != "delete" {
		err = diagnostic.Known("agent.recovery.standalone_mode", "configuration", errors.New("standalone SQLite journal mode unavailable"))
	}
	return sqliteFailure("agent.recovery.standalone_capture", errors.Join(err, target.Close()))
}

// Inspect a standalone private copy with native integrity and foreign-key
// checks, the canonical table structure and existing recovery preconditions. This
// does not run runtime migrations, reclassify pending operations, apply a
// retention budget or certify actual host/Controller authority.
func inspectOfflineSQLite(ctx context.Context, path, member, node, epoch string) (version int, err error) {
	db, err := sql.Open("sqlite", sqliteRecoveryURI(path, "ro", true))
	if err != nil {
		return 0, sqliteFailure("agent.recovery.inspect_open", err)
	}
	defer func() { err = errors.Join(err, sqliteFailure("agent.recovery.inspect_close", db.Close())) }()
	if err = db.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil {
		return 0, sqliteFailure("agent.recovery.inspect_schema", err)
	}
	// These are the existing native schemas accepted by Journal.init and
	// TelemetrySpool.init, not new product/version policy.
	if (member == recovery.AgentJournalMember && !journalSchemaSupported(version)) ||
		(member == recovery.AgentTelemetryMember && !telemetrySchemaSupported(version)) {
		return 0, diagnostic.Known("agent.recovery.inspect_schema", "configuration", errors.New("unsupported saved Agent SQLite schema"))
	}
	rows, err := db.QueryContext(ctx, "PRAGMA integrity_check")
	if err != nil {
		return 0, sqliteFailure("agent.recovery.integrity", err)
	}
	var count int
	for rows.Next() {
		var result string
		if err := rows.Scan(&result); err != nil {
			rows.Close()
			return 0, sqliteFailure("agent.recovery.integrity", err)
		}
		if result != "ok" {
			rows.Close()
			return 0, diagnostic.Known("agent.recovery.integrity", "validation", errors.New("native SQLite integrity check failed"))
		}
		count++
	}
	if err = errors.Join(rows.Err(), rows.Close()); err != nil {
		return 0, sqliteFailure("agent.recovery.integrity", err)
	}
	if count != 1 {
		return 0, diagnostic.Known("agent.recovery.integrity", "validation", errors.New("native SQLite integrity result unavailable"))
	}
	rows, err = db.QueryContext(ctx, "PRAGMA foreign_key_check")
	if err != nil {
		return 0, sqliteFailure("agent.recovery.foreign_keys", err)
	}
	if rows.Next() {
		rows.Close()
		return 0, diagnostic.Known("agent.recovery.foreign_keys", "validation", errors.New("native SQLite foreign-key check failed"))
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return 0, sqliteFailure("agent.recovery.foreign_keys", err)
	}
	// Check the actual native structure and application preconditions on
	// the same immutable private copy, without running runtime migrations.
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return 0, sqliteFailure("agent.recovery.inspect_begin", err)
	}
	defer tx.Rollback()
	var definition string
	switch member {
	case recovery.AgentJournalMember:
		definition, err = journalOfflineDefinition(ctx, tx, version)
		if err != nil {
			return 0, err
		}
	case recovery.AgentTelemetryMember:
		definition = telemetrySchemaV1
		if telemetrySchemaHasDelivery(version) {
			definition += telemetrySchemaDelivery
		}
	default:
		return 0, diagnostic.Known("agent.recovery.inspect_component", "validation", errors.New("unknown Agent recovery component"))
	}
	if err := validateOfflineStructure(ctx, tx, definition); err != nil {
		return 0, err
	}
	switch member {
	case recovery.AgentJournalMember:
		err = validateOfflineJournal(ctx, tx, version, node, epoch)
	case recovery.AgentTelemetryMember:
		err = validateOfflineTelemetry(ctx, tx, version, node, epoch)
	}
	if err != nil {
		return 0, err
	}
	return version, sqliteFailure("agent.recovery.inspect_commit", tx.Commit())
}

func validateOfflineJournal(ctx context.Context, tx *sql.Tx, version int, node, epoch string) error {
	if err := validateJournalIdentity(ctx, tx, node, epoch); err != nil {
		return sqliteFailure("agent.recovery.journal_identity", err)
	}
	if _, err := readWriterBinding(ctx, tx, version); err != nil {
		return err
	}
	if err := validateNativeMigrationState(ctx, tx, version); err != nil {
		return err
	}
	if err := validateVersionedCommandStorage(ctx, tx, version); err != nil {
		return err
	}
	if err := validateOfflineProbeConfigurations(ctx, tx); err != nil {
		return err
	}
	ops, err := readUnresolvedOperations(ctx, tx, true)
	if err != nil {
		return sqliteFailure("agent.recovery.unresolved_operations", err)
	}
	// Each unresolved operation must own exactly its own resource's pending
	// reference, in the source version's namespace. Matching cardinality
	// also excludes orphan, terminal and duplicate resource references.
	var refs int
	if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM resources WHERE pending IS NOT NULL").Scan(&refs); err != nil {
		return sqliteFailure("agent.recovery.pending_references", err)
	}
	mutations := 0
	for _, op := range ops {
		if op.command.Action != "measure" && !op.command.IsPathWorkload() && op.command.SnapshotRecovery() == nil {
			mutations++
		}
	}
	if refs != mutations {
		return diagnostic.Known("agent.recovery.pending_references", "validation", errors.New("unresolved operation and resource reference counts differ"))
	}
	for _, op := range ops {
		if op.command.IsPathWorkload() {
			var refs int
			if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM resources WHERE pending=?", op.id).Scan(&refs); err != nil {
				return err
			}
			if op.command.Validate() != nil || op.source != "remote" || op.command.Node != node || op.command.Epoch != epoch || refs != 0 {
				return diagnostic.Known("agent.recovery.pending_workload", "validation", errors.New("inconsistent saved workload admission"))
			}
			continue
		}
		if op.command.SnapshotRecovery() != nil {
			if err := validateCertificateRecoveryAttempt(ctx, tx, op.command); err != nil {
				return err
			}
			state, err := readState(ctx, tx, op.command.Resource.Key())
			if err != nil || op.command.ValidateSource(op.source) != nil || op.command.Node != node || op.command.Epoch != epoch || state.Pending.String == op.id {
				return errors.New("inconsistent saved certificate recovery attempt")
			}
			continue
		}
		if op.command.Action == "measure" {
			state, err := readState(ctx, tx, op.command.Resource.Key())
			if err != nil || op.command.Validate() != nil || op.command.ValidateSource(op.source) != nil ||
				op.command.Node != node || op.command.Epoch != epoch || state.Pending.String == op.id {
				return diagnostic.Known("agent.recovery.pending_measurement", "validation", errors.New("inconsistent saved measurement admission"))
			}
			continue
		}
		state, err := unresolvedResourceState(ctx, tx, op, version)
		if err != nil {
			return sqliteFailure("agent.recovery.pending_resource", err)
		}
		if !state.Pending.Valid || state.Pending.String != op.id || op.command.Node != node || op.command.Epoch != epoch {
			return diagnostic.Known("agent.recovery.pending_resource", "validation", errors.New("unresolved operation identity or pending resource reference is inconsistent"))
		}
	}
	return nil
}

// Inspect only the new monitoring metadata and its matching native
// resources, using the same typed projection as runtime. Historical
// journals with no probe metadata retain their existing recovery path.
func validateOfflineProbeConfigurations(ctx context.Context, tx *sql.Tx) error {
	var exists bool
	if err := tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE name='probe_config_state' AND type='table')").Scan(&exists); err != nil {
		return err
	}
	if !exists {
		return nil
	}
	var foreign int
	if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM probe_config_state WHERE resource<? OR resource>=?", "probe:", "probe;").Scan(&foreign); err != nil {
		return err
	}
	if foreign != 0 {
		return diagnostic.Known("agent.recovery.probe_metadata", "validation", errors.New("monitoring metadata refers to non-probe resource"))
	}
	rows, err := tx.QueryContext(ctx, `SELECT r.key,r.fence,r.local_authority,r.managed,r.spec,r.pending,coalesce(m.revision,''),coalesce(m.adopted_local,'')
 FROM resources r LEFT JOIN probe_config_state m ON m.resource=r.key WHERE r.key>=? AND r.key<?`, "probe:", "probe;")
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var key string
		var state resourceState
		var meta probeConfigState
		if err = rows.Scan(&key, &state.Fence, &state.Local, &state.Managed, &state.Spec, &state.Pending, &meta.revision, &meta.adopted); err != nil {
			return err
		}
		if !protocol.ValidID(strings.TrimPrefix(key, "probe:")) {
			return diagnostic.Known("agent.recovery.probe_metadata", "validation", errors.New("invalid saved probe identity"))
		}
		if _, err = projectProbeConfiguration(nil, strings.TrimPrefix(key, "probe:"), state, meta); err != nil {
			return diagnostic.Wrap("agent.recovery.probe_metadata", err)
		}
	}
	return rows.Err()
}

func validateOfflineTelemetry(ctx context.Context, tx *sql.Tx, version int, node, epoch string) error {
	if err := validateTelemetryApplication(ctx, tx); err != nil {
		return sqliteFailure("agent.recovery.telemetry_application", err)
	}
	stats, err := readTelemetryRecoveryStats(ctx, tx, node, epoch)
	if err != nil {
		return sqliteFailure("agent.recovery.telemetry_accounting", err)
	}
	if telemetrySchemaHasDelivery(version) {
		return sqliteFailure("agent.recovery.telemetry_delivery", validateTelemetryRecoveryDelivery(ctx, tx, node, epoch, stats))
	}
	// V1 startup creates the delivery table. Its name must not already
	// be occupied by a table, view or index in a declared V1 database.
	var occupied bool
	if err := tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE name='telemetry_delivery' COLLATE NOCASE AND type IN ('table','view','index'))").Scan(&occupied); err != nil {
		return sqliteFailure("agent.recovery.telemetry_legacy", err)
	}
	if occupied {
		return diagnostic.Known("agent.recovery.telemetry_legacy", "validation", errors.New("legacy telemetry delivery migration namespace is already occupied"))
	}
	return nil
}

// StageOfflineState makes a verified private independent candidate, not an
// in-place restore. Selection of node/epoch is through the accepted manifest.
// A later normal startup can mutate its own staged DBs; never activate
// them alongside an original writer or infer epoch/fence reconciliation.
func StageOfflineState(ctx context.Context, directory, destination string, expected recovery.AgentStateManifest) error {
	return stageOfflineState(ctx, directory, destination, expected, nil)
}

// The optional observation consumes only a verified private copy; it does
// not change the original staging verification or publication contract.
func stageOfflineState(ctx context.Context, directory, destination string, expected recovery.AgentStateManifest, observe func(string, recovery.AgentStateComponent)) error {
	return recovery.StageAgentState(ctx, directory, destination, expected, func(path string, component recovery.AgentStateComponent) error {
		version, err := inspectOfflineSQLite(ctx, path, component.Name, expected.Node, expected.Epoch)
		if err != nil {
			return err
		}
		if version != component.SchemaVersion {
			return diagnostic.Known("agent.recovery.inspect_schema", "conflict", errors.New("native SQLite schema differs from accepted manifest"))
		}
		if observe != nil {
			observe(path, component)
		}
		return nil
	})
}
