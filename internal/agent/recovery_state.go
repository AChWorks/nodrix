package agent

import (
	"context"
	"database/sql"
	"errors"
	"net/url"
	"os"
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
	if err := ctx.Err(); err != nil {
		return recovery.AgentStateManifest{}, diagnostic.Wrap("agent.recovery.before_capture", err)
	}
	if !protocol.ValidID(node) || !protocol.ValidID(epoch) {
		return recovery.AgentStateManifest{}, diagnostic.Known("agent.recovery.identity", "validation", errors.New("explicit node and epoch required"))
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
	return recovery.CreateAgentState(ctx, destination, node, epoch, telemetry, func(path, member string) (int, error) {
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
// checks, explicit schema/identity and the expected table inventory. This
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
	if version != 1 && version != 2 {
		return 0, diagnostic.Known("agent.recovery.inspect_schema", "configuration", errors.New("unsupported saved Agent SQLite schema"))
	}
	var actualNode, actualEpoch string
	var tables []string
	switch member {
	case recovery.AgentJournalMember:
		err = db.QueryRowContext(ctx, "SELECT node,epoch FROM identity WHERE singleton=1").Scan(&actualNode, &actualEpoch)
		tables = []string{"identity", "resources", "operations", "claims"}
	case recovery.AgentTelemetryMember:
		var stream string
		var appID int64
		if err = db.QueryRowContext(ctx, "PRAGMA application_id").Scan(&appID); err != nil {
			return 0, sqliteFailure("agent.recovery.inspect_application", err)
		}
		if appID != 0 {
			return 0, diagnostic.Known("agent.recovery.inspect_application", "validation", errors.New("foreign telemetry application identity"))
		}
		err = db.QueryRowContext(ctx, "SELECT node,epoch,stream FROM telemetry_identity WHERE singleton=1").Scan(&actualNode, &actualEpoch, &stream)
		if err == nil && !protocol.ValidID(stream) {
			return 0, diagnostic.Known("agent.recovery.inspect_identity", "validation", errors.New("invalid saved telemetry stream identity"))
		}
		tables = []string{"telemetry_identity", "telemetry_outbox"}
		if version == 2 {
			tables = append(tables, "telemetry_delivery")
		}
	default:
		return 0, diagnostic.Known("agent.recovery.inspect_component", "validation", errors.New("unknown Agent recovery component"))
	}
	if err != nil {
		return 0, sqliteFailure("agent.recovery.inspect_identity", err)
	}
	if actualNode != node || actualEpoch != epoch {
		return 0, diagnostic.Known("agent.recovery.inspect_identity", "conflict", errors.New("saved Agent SQLite identity differs from selected node or epoch"))
	}
	for _, table := range tables {
		var exists bool
		if err := db.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name=?)", table).Scan(&exists); err != nil {
			return 0, sqliteFailure("agent.recovery.inspect_tables", err)
		}
		if !exists {
			return 0, diagnostic.Known("agent.recovery.inspect_tables", "validation", errors.New("required saved Agent SQLite table missing: "+table))
		}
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
	return version, sqliteFailure("agent.recovery.foreign_keys", errors.Join(rows.Err(), rows.Close()))
}

// StageOfflineState makes a verified private independent candidate, not an
// in-place restore. Selection of node/epoch is through the accepted manifest.
// A later normal startup can mutate its own staged DBs; never activate
// them alongside an original writer or infer epoch/fence reconciliation.
func StageOfflineState(ctx context.Context, directory, destination string, expected recovery.AgentStateManifest) error {
	return recovery.StageAgentState(ctx, directory, destination, expected, func(path string, component recovery.AgentStateComponent) error {
		version, err := inspectOfflineSQLite(ctx, path, component.Name, expected.Node, expected.Epoch)
		if err != nil {
			return err
		}
		if version != component.SchemaVersion {
			return diagnostic.Known("agent.recovery.inspect_schema", "conflict", errors.New("native SQLite schema differs from accepted manifest"))
		}
		return nil
	})
}
