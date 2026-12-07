package privatefs

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
)

var ErrUntrustedDirectory = errors.New("untrusted directory or ancestor")
var ErrUnresolvedDirectory = errors.New("select an absolute resolved directory path")

// TrustedDirectory proves a resolved locally owned directory cannot be
// replaced by an unrelated writer through an untrusted ancestor.
func TrustedDirectory(path string, uid uint32) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return ErrUnresolvedDirectory
	}
	for dir := path; ; dir = filepath.Dir(dir) {
		st, err := os.Lstat(dir)
		if err != nil {
			return err
		}
		owner, ok := st.Sys().(*syscall.Stat_t)
		trustedOwner := ok && (owner.Uid == 0 || owner.Uid == uid)
		ownedLeaf := dir != path || ok && owner.Uid == uid
		protected := st.Mode().Perm()&0022 == 0
		trustedStickyAncestor := dir != path && ok && owner.Uid == 0 && st.Mode()&os.ModeSticky != 0
		if !st.IsDir() || !trustedOwner || !ownedLeaf || !(protected || trustedStickyAncestor) {
			return ErrUntrustedDirectory
		}
		if dir == "/" {
			return nil
		}
	}
}
