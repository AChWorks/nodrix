package recovery

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"math"
	"os"
	"syscall"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// ArchiveExpectation is optional independent transfer evidence. An exact
// size is a content identity assertion, not a configured product quota.
type ArchiveExpectation struct {
	Bytes  *uint64
	SHA256 string
}

// ReceiveArchive streams an explicitly selected ordinary ZIP into the same
// private no-replace publisher used by native creation. Verify independent
// expectations when supplied, then validate the complete native ZIP on the
// same staging descriptor before publication. With no independent digest,
// the result proves only observed bytes and internal archive integrity.
func ReceiveArchive(ctx context.Context, destination string, source io.Reader, expected ArchiveExpectation, accept func(ArchiveReceipt) error) (ArchiveReceipt, error) {
	if source == nil || (expected.SHA256 != "" && !protocol.ValidDigest(expected.SHA256)) ||
		(expected.Bytes != nil && *expected.Bytes > math.MaxInt64) {
		return ArchiveReceipt{}, invalid("receive", "invalid archive source or expected identity")
	}
	return publishPrivateArchive(ctx, destination, func(f *os.File) (ArchiveReceipt, error) {
		h := sha256.New()
		w := &ctxWriter{ctx: ctx, w: io.MultiWriter(f, h)}
		r := &contextReader{ctx: ctx, reader: source}
		if expected.Bytes != nil {
			if _, err := io.CopyN(w, r, int64(*expected.Bytes)); err != nil {
				return ArchiveReceipt{}, diagnostic.Wrap("recovery.receive_archive", err)
			}
			var extra [1]byte
			if n, err := io.ReadFull(r, extra[:]); n != 0 || err != io.EOF {
				if n != 0 {
					return ArchiveReceipt{}, invalid("receive", "archive exceeds expected exact byte count")
				}
				return ArchiveReceipt{}, diagnostic.Wrap("recovery.receive_archive", err)
			}
		} else if _, err := io.Copy(w, r); err != nil {
			return ArchiveReceipt{}, diagnostic.Wrap("recovery.receive_archive", err)
		}
		digest := hex.EncodeToString(h.Sum(nil))
		if expected.SHA256 != "" && digest != expected.SHA256 {
			return ArchiveReceipt{}, diagnostic.Known("recovery.receive_digest", "conflict", errors.New("received archive differs from independently accepted digest"))
		}
		m, err := VerifyArchiveFile(ctx, f)
		if err != nil {
			return ArchiveReceipt{}, err
		}
		result := ArchiveReceipt{Manifest: m, Bytes: w.n, SHA256: digest}
		if accept != nil {
			if err := accept(result); err != nil {
				return ArchiveReceipt{}, err
			}
		}
		return result, nil
	})
}

// OpenArchiveInput opens an explicitly selected regular local backup. Its
// authority is the process's OS access, not ownership of executable config.
// The caller must verify or stage the opened bytes and close the descriptor.
func OpenArchiveInput(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, diagnostic.Wrap("recovery.open_archive", err)
	}
	info, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, diagnostic.Wrap("recovery.stat_archive", err)
	}
	if !info.Mode().IsRegular() {
		f.Close()
		return nil, invalid("archive", "recovery artifact must be a regular file")
	}
	return f, nil
}
