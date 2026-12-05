// Package artifact provides byte identity, not publisher authentication.
package artifact

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
)

type Identity struct {
	Bytes  int64  `json:"bytes"`
	SHA256 string `json:"sha256"`
}

// Cancel between reads, including the final read. Hide WriterTo so an
// implementation-specific fast path cannot skip cancellation checks.
type reader struct {
	ctx context.Context
	src io.Reader
}

func (r reader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	n, err := r.src.Read(p)
	if canceled := r.ctx.Err(); canceled != nil {
		return 0, canceled
	}
	return n, err
}

// Copy hashes exactly the successfully copied stream. A caller may select
// a length-limited source from authenticated metadata; no global size cap.
func Copy(ctx context.Context, dst io.Writer, src io.Reader) (Identity, error) {
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(dst, h), reader{ctx, src})
	if err != nil {
		return Identity{}, err
	}
	if err := ctx.Err(); err != nil {
		return Identity{}, err
	}
	return Identity{Bytes: n, SHA256: hex.EncodeToString(h.Sum(nil))}, nil
}
func Hash(ctx context.Context, src io.Reader) (Identity, error) {
	return Copy(ctx, io.Discard, src)
}
