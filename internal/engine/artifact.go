package engine

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"syscall"

	"github.com/AChWorks/nodrix/internal/artifact"
)

// VerifyExecutable checks the same protected local artifact identity used
// by native adapters. It does not run the executable or assert compatibility.
func VerifyExecutable(ctx context.Context, path, digest string) error {
	return verifyBinary(ctx, path, digest)
}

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

func verifyArtifactDigest(ctx context.Context, r io.Reader, digest string) error {
	identity, err := artifact.Hash(ctx, r)
	if err != nil {
		return err
	}
	if identity.SHA256 != digest {
		return errors.New("engine artifact changed; requalify configured binary")
	}
	return nil
}
