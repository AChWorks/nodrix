package agent

import (
	"context"
	"database/sql"
	"errors"
	"net/http"

	"github.com/AChWorks/nodrix/internal/protocol"
)

// ErrInitialWork keeps management offline until explicit handover.
// Local authority remains available.
var ErrInitialWork = errors.New("local state predates initial writer selection; use explicit Agent handover")

// This short-lived marker belongs to first enrollment, not to the
// versioned layout. Neither an empty operations list nor a pending
// registration alone can distinguish a new journal from an old one.
func initialCredential(ctx context.Context, tx interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}) (string, error) {
	var pending bool
	if err := tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name='initial_enrollment')").Scan(&pending); err != nil || !pending {
		return "", err
	}
	var digest string
	err := tx.QueryRowContext(ctx, `SELECT digest FROM initial_enrollment WHERE
 NOT EXISTS(SELECT 1 FROM operations) AND NOT EXISTS(SELECT 1 FROM resources)
 AND NOT EXISTS(SELECT 1 FROM agent_update_admissions)`).Scan(&digest)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return digest, err
}

// A selection is not a session. Verify the key on this exact exchange,
// including the ordinary CA and hostname verification performed by TLS.
func verifyInitialWriter(resp *http.Response, v protocol.JoinResult) error {
	if resp.TLS == nil || len(resp.TLS.VerifiedChains) == 0 || len(resp.TLS.PeerCertificates) == 0 ||
		protocol.WriterKey(resp.TLS.PeerCertificates[0]) != v.InitialWriter {
		return writerBindingConflict("initial writer differs from authenticated Controller key")
	}
	return nil
}

// CompleteInitialWriter runs only after all workers and local requests
// have drained. The original journal lock is still held. Reopen the normal
// runtime to install the existing TLS pin on every route before Join.
func (s *Syncer) CompleteInitialWriter(ctx context.Context) (bool, error) {
	if s == nil || s.selectedWriter == "" {
		return false, nil
	}
	j := s.j
	tx, err := j.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	digest, err := initialCredential(ctx, tx)
	if err != nil {
		return false, err
	}
	if digest == "" {
		return false, ErrInitialWork
	}
	if digest != j.initialJoin || j.writerGeneration != "" || !protocol.ValidDigest(s.selectedWriter) {
		return false, writerBindingConflict("initial enrollment requires a fresh journal")
	}
	if err = validateJournalIdentity(ctx, tx, j.node, j.epoch); err != nil {
		return false, err
	}
	if err = appendWriterBinding(ctx, tx, journalCurrent, "", s.selectedWriter); err != nil {
		return false, err
	}
	if err = tx.Commit(); err != nil {
		return false, sqliteFailure("agent.initial_writer.commit_unknown", err)
	}
	return true, nil
}
