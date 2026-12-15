package agent

import (
	"context"
	"errors"
	"os"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// WithLocalEnrollmentJournal protects the ordinary same-epoch transition
// of an existing stopped Agent. Observe its actual retained identity and
// writer binding under the normal executor lock without starting the
// runtime, initializing a missing journal, or changing any journal data.
// The caller publishes only the selected local configuration; recovered
// writers continue to use their existing explicit recovery procedure.
func WithLocalEnrollmentJournal(ctx context.Context, path, node, epoch string, publish func() error) error {
	if !protocol.ValidID(node) || !protocol.ValidID(epoch) || publish == nil {
		return writerBindingConflict("select the actual existing Node and Controller epoch")
	}
	if _, err := os.Lstat(path); err != nil {
		return diagnostic.Wrap("agent.local_enrollment.journal", err)
	}
	lock, err := lockOwnedSQLite(path, "journal")
	if err != nil {
		return offlineLockFailure("agent.local_enrollment.lock", err)
	}
	defer lock.Close()
	present, err := offlineSQLitePresent(path)
	if err != nil {
		return err
	}
	if !present {
		return diagnostic.Known("agent.local_enrollment.journal", "not_found", errors.New("selected existing journal is absent"))
	}
	db, err := openExistingOfflineJournal(path)
	if err != nil {
		return sqliteFailure("agent.local_enrollment.open", err)
	}
	defer db.Close()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var version int
	if err := tx.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil {
		return err
	}
	if !journalSchemaSupported(version) {
		return unsupportedSQLiteSchema("agent.local_enrollment.journal", version)
	}
	if err := validateJournalIdentity(ctx, tx, node, epoch); err != nil {
		return err
	}
	binding, err := readWriterBinding(ctx, tx, version)
	if err != nil {
		return err
	}
	if binding.Generation != "" {
		return writerBindingConflict("selected journal belongs to a recovered writer; use its existing binding and admission recovery")
	}
	if err := tx.Rollback(); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return publish()
}
