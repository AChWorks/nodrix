package agent

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// Version 3 is used only when explicitly rebinding an owned journal.
// Older binaries cannot silently ignore the durable generation pin.
// No ordinary V1/V2 journal is upgraded to V3 by startup.
const writerBindingSchema = `
CREATE TABLE writer_bindings (
 seq integer PRIMARY KEY AUTOINCREMENT,
 generation text NOT NULL UNIQUE,
 predecessor text NOT NULL,
 bound_at text NOT NULL
);
`

type WriterBinding struct {
	Generation  string `json:"writer_generation"`
	Predecessor string `json:"previous_generation"`
}

func writerBindingConflict(detail string) error {
	return diagnostic.Known("agent.writer_binding", "conflict", errors.New(detail))
}

func readWriterBinding(ctx context.Context, tx *sql.Tx, version int) (out WriterBinding, err error) {
	if !journalSchemaBound(version) {
		// A declared old journal cannot quietly discard a newer
		// binding table. This is schema consistency, not a new policy.
		var exists bool
		if err := tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE name='writer_bindings' COLLATE NOCASE)").Scan(&exists); err != nil {
			return out, sqliteFailure("agent.writer_binding.inspect", err)
		}
		if exists {
			return out, writerBindingConflict("writer binding exists in a journal declared to use an older schema")
		}
		return out, nil
	}
	rows, err := tx.QueryContext(ctx, "SELECT generation,predecessor FROM writer_bindings ORDER BY seq")
	if err != nil {
		return out, sqliteFailure("agent.writer_binding.read", err)
	}
	defer rows.Close()
	for rows.Next() {
		var v WriterBinding
		if err := rows.Scan(&v.Generation, &v.Predecessor); err != nil {
			return out, sqliteFailure("agent.writer_binding.read", err)
		}
		if !protocol.ValidDigest(v.Generation) || v.Predecessor != out.Generation || v.Generation == v.Predecessor {
			return WriterBinding{}, writerBindingConflict("saved writer binding history is inconsistent")
		}
		out = v
	}
	if err := rows.Err(); err != nil {
		return WriterBinding{}, sqliteFailure("agent.writer_binding.read", err)
	}
	if out.Generation == "" {
		return out, writerBindingConflict("bound journal has no writer generation")
	}
	return out, nil
}

// BindWriterGeneration is an explicit offline transition of the actual
// configured Agent journal, not of an independently activated clone.
// The caller stops the selected Agent and owns stable source paths and
// independently selected fresh trust. Existing lock excludes ordinary
// concurrent executor. Preserve native effects, claims, fences, old
// commands/receipts (including sent bits) and the separate telemetry
// spool. No network call, startup migration of pending effects or replay.
// A repeated exact transition is observable/idempotent; a successor must
// use a fresh key, never revert to a previously bound writer.
func BindWriterGeneration(ctx context.Context, path, node, epoch, previous, next string) (out WriterBinding, err error) {
	if !protocol.ValidID(node) || !protocol.ValidID(epoch) || !protocol.ValidWriterGeneration(previous) || !protocol.ValidDigest(next) || previous == next {
		return out, diagnostic.Known("agent.writer_binding.selection", "validation", errors.New("explicit node, epoch, predecessor and fresh writer key required"))
	}
	lock, err := lockOwnedSQLite(path, "journal")
	if err != nil {
		return out, offlineLockFailure("agent.writer_binding.lock", err)
	}
	defer lock.Close()
	return bindLockedWriterGeneration(ctx, path, node, epoch, previous, next)
}

// The caller owns the normal journal lock for the complete transition.
func bindLockedWriterGeneration(ctx context.Context, path, node, epoch, previous, next string) (out WriterBinding, err error) {
	if !protocol.ValidID(node) || !protocol.ValidID(epoch) || !protocol.ValidWriterGeneration(previous) || !protocol.ValidDigest(next) || previous == next {
		return out, diagnostic.Known("agent.writer_binding.selection", "validation", errors.New("explicit node, epoch, predecessor and fresh writer key required"))
	}
	present, err := offlineSQLitePresent(path)
	if err != nil {
		return out, diagnostic.Wrap("agent.writer_binding.source", err)
	}
	if !present {
		return out, diagnostic.Known("agent.writer_binding.source", "not_found", errors.New("selected journal does not exist"))
	}
	db, err := openExistingOfflineJournal(path)
	if err != nil {
		return out, sqliteFailure("agent.writer_binding.open", err)
	}
	defer func() { err = errors.Join(err, sqliteFailure("agent.writer_binding.close", db.Close())) }()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return out, sqliteFailure("agent.writer_binding.begin", err)
	}
	defer tx.Rollback()
	version, current, err := validateSelectedOfflineJournal(ctx, tx, node, epoch)
	if err != nil {
		return out, err
	}
	if current.Generation == next && current.Predecessor == previous {
		return current, sqliteFailure("agent.writer_binding.observe_commit", tx.Commit())
	}
	if current.Generation != previous {
		return out, writerBindingConflict("selected predecessor differs from durable writer binding")
	}
	if !journalSchemaBound(version) {
		if version == 1 {
			if err := migrateJournalKeys(ctx, tx); err != nil {
				return out, sqliteFailure("agent.writer_binding.migrate_keys", err)
			}
		}
		statement := writerBindingSchema + "PRAGMA user_version=3;"
		if version == journalTyped {
			statement = writerBindingSchema + "PRAGMA user_version=5;"
		}
		if version == journalNativeMigration {
			statement = writerBindingSchema + "PRAGMA user_version=7;"
		}
		if version == journalVersionedCommands {
			statement = writerBindingSchema + "PRAGMA user_version=9;"
		}
		if version == journalInstanceLifecycle {
			statement = writerBindingSchema + "PRAGMA user_version=11;"
		}
		if version == journalNativeBackhaul {
			statement = writerBindingSchema + "PRAGMA user_version=13;"
		}
		if version == journalCertificateApplication {
			statement = writerBindingSchema + "PRAGMA user_version=15;"
		}
		if version == journalSTLPlain {
			statement = writerBindingSchema + "PRAGMA user_version=17;"
		}
		if version == journalSTLTuning {
			statement = writerBindingSchema + "PRAGMA user_version=19;"
		}
		if version == journalSTLProtected {
			statement = writerBindingSchema + "PRAGMA user_version=21;"
		}
		if version == journalSTLQuickPairing {
			statement = writerBindingSchema + "PRAGMA user_version=23;"
		}
		if version == journalCreationCleanup {
			statement = writerBindingSchema + "PRAGMA user_version=25;"
		}
		if version == journalCreationMaterial {
			statement = writerBindingSchema + "PRAGMA user_version=27;"
		}
		if _, err := tx.ExecContext(ctx, statement); err != nil {
			return out, sqliteFailure("agent.writer_binding.create", err)
		}
	}
	var used bool
	if err := tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM writer_bindings WHERE generation=?)", next).Scan(&used); err != nil {
		return out, sqliteFailure("agent.writer_binding.previous_keys", err)
	}
	if used {
		return out, writerBindingConflict("previously bound writer cannot be reused; select a fresh successor")
	}
	if _, err := tx.ExecContext(ctx, "INSERT INTO writer_bindings(generation,predecessor,bound_at) VALUES(?,?,?)", next, previous, time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
		return out, sqliteFailure("agent.writer_binding.write", err)
	}
	// A commit error is not proof that the binding failed. The same
	// explicit selection can be observed again under the same lock.
	if err := tx.Commit(); err != nil {
		return out, sqliteFailure("agent.writer_binding.commit_unknown", err)
	}
	return WriterBinding{Generation: next, Predecessor: previous}, nil
}
