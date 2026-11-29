package engine

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"syscall"
)

func verifyBinary(path, digest string) error {
	if !filepath.IsAbs(path) {
		return errors.New("engine path must be absolute")
	}
	resolved, e := filepath.EvalSymlinks(path)
	if e != nil {
		return e
	}
	for dir := filepath.Dir(path); ; dir = filepath.Dir(dir) {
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
	st, e := os.Lstat(path)
	if e != nil {
		return e
	}
	if !st.Mode().IsRegular() || st.Mode().Perm()&0022 != 0 || st.Mode().Perm()&0111 == 0 || st.Sys().(*syscall.Stat_t).Uid != 0 {
		return errors.New("engine executable ownership/mode invalid")
	}
	f, e := os.Open(path)
	if e != nil {
		return e
	}
	defer f.Close()
	h := sha256.New()
	if _, e = io.Copy(h, f); e != nil {
		return e
	}
	if hex.EncodeToString(h.Sum(nil)) != digest {
		return errors.New("engine artifact changed; requalify configured binary")
	}
	return nil
}
