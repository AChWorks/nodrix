package controller

import (
	"context"
	"encoding/json"
	"errors"
	"math"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

// Controller-owned catalog edits use the same writer boundary as other
// durable management state, without locking Agent contact or native IO.
func (s *Store) catalogWrite(ctx context.Context, domain, id, writer string, fn func(pgx.Tx) error) error {
	if writer != s.writerGeneration {
		return catalogConflict(domain)
	}
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return diagnostic.Wrap(domain+".begin", err)
	}
	defer tx.Rollback(ctx)
	var active bool
	if err = tx.QueryRow(ctx, "SELECT writer_generation=$1 FROM controller_identity WHERE singleton FOR SHARE", writer).Scan(&active); err != nil {
		return diagnostic.Wrap(domain+".writer", err)
	}
	if !active {
		return diagnostic.Known(domain+".writer", "denied", ErrDenied)
	}
	if _, err = tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1,0))", "nodrix:"+domain+":"+id); err != nil {
		return diagnostic.Wrap(domain+".lock", err)
	}
	if _, err = tx.Exec(ctx, "SET LOCAL synchronous_commit=on"); err != nil {
		return diagnostic.Wrap(domain+".durability", err)
	}
	if err = fn(tx); err != nil {
		return err
	}
	if err = s.checkHumanRequest(ctx, tx); err != nil {
		return err
	}
	return diagnostic.Wrap(domain+".commit", tx.Commit(ctx))
}

func catalogInvalid(domain string) error {
	return diagnostic.Known(domain+".selection", "validation", errors.New("invalid catalog identity, revision or explicit selection"))
}
func catalogConflict(domain string) error {
	return diagnostic.Known(domain+".revision", "conflict", ErrConflict)
}

type CatalogEdit struct {
	WriterGeneration string `json:"writer_generation"`
	ExpectedRevision int64  `json:"expected_revision"`
}

func (e CatalogEdit) valid() bool {
	return protocol.ValidWriterGeneration(e.WriterGeneration) && e.ExpectedRevision >= 0 && e.ExpectedRevision < math.MaxInt64
}

// Reuse the same exact-retry rule for metadata and binding documents.
// A retry after another revision or writer never overwrites newer intent.
func (e CatalogEdit) next(domain string, current int64, oldDigest, digest string) (bool, error) {
	if current == e.ExpectedRevision+1 && oldDigest == digest {
		return true, nil
	}
	if current != e.ExpectedRevision {
		return false, catalogConflict(domain)
	}
	return false, nil
}
func catalogDigest(v any, actor string) (string, error) {
	raw, err := json.Marshal(struct {
		Change any
		Actor  string
	}{v, actor})
	if err != nil {
		return "", err
	}
	return protocol.Digest(raw), nil
}
