package engine

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"syscall"
)

func verifyBinary(ctx context.Context, path, digest string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !filepath.IsAbs(path) {
		return errors.New("engine path must be absolute")
	}
	resolved, e := filepath.EvalSymlinks(path)
	if e != nil {
		return e
	}
	for dir := filepath.Dir(path); ; dir = filepath.Dir(dir) {
		if err := ctx.Err(); err != nil {
			return err
		}
		st, e := os.Lstat(dir)
		if e != nil {
			return e
		}
		if !st.IsDir() || st.Sys().(*syscall.Stat_t).Uid != 0 || st.Mode().Perm()&0022 != 0 {
			return errors.New("untrusted engine executable ancestor")
		}
		if dir == "/" {
			break
		}
	}
	if resolved != path {
		return errors.New("pin resolved engine executable path")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	st, e := os.Lstat(path)
	if e != nil {
		return e
	}
	if !st.Mode().IsRegular() || st.Mode().Perm()&0022 != 0 || st.Mode().Perm()&0111 == 0 || st.Sys().(*syscall.Stat_t).Uid != 0 {
		return errors.New("engine executable ownership/mode invalid")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	f, e := os.Open(path)
	if e != nil {
		return e
	}
	defer f.Close()
	return verifyArtifactDigest(ctx, f, digest)
}

// Hide source-specific WriterTo fast paths so io.Copy reads
// incrementally and checks cancellation between reads. A filesystem call
// blocked in the kernel is not guaranteed to return at the deadline.
type artifactReader struct {
	ctx context.Context
	r   io.Reader
}

func (r artifactReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	n, err := r.r.Read(p)
	if canceled := r.ctx.Err(); canceled != nil {
		return 0, canceled
	}
	return n, err
}

func verifyArtifactDigest(ctx context.Context, r io.Reader, digest string) error {
	h := sha256.New()
	if _, err := io.Copy(h, artifactReader{ctx, r}); err != nil {
		return err
	}
	// Cancellation during the final read (including EOF) must also
	// prevent a successful verification and subsequent native command.
	if err := ctx.Err(); err != nil {
		return err
	}
	if hex.EncodeToString(h.Sum(nil)) != digest {
		return errors.New("engine artifact changed; requalify configured binary")
	}
	return nil
}
