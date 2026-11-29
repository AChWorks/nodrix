package engine

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"

	"github.com/AChWorks/nodrix/internal/protocol"
	"golang.org/x/sys/unix"
)

// A separate, root-private record attests the complete owned directory before
// the first deletion. It survives deletion of both original files and the
// directory itself. No credential value is copied into the record.
type backhaulRemoval struct {
	Marker backhaulMarker
	Dev    uint64
	Ino    uint64
}

func removalPath(dir string) string { return dir + ".removing" }

func removalDirectory(dir string, uid uint32) (*syscall.Stat_t, error) {
	if err := ownedDirBy(dir, uid); err != nil {
		return nil, err
	}
	st, err := os.Lstat(dir)
	if err != nil {
		return nil, err
	}
	return st.Sys().(*syscall.Stat_t), nil
}

// uid is always root at the production call site; the filesystem contract
// can also be tested on a private, unprivileged fixture directory.
func beginBackhaulRemoval(dir string, marker []byte, uid uint32) error {
	root := filepath.Dir(dir)
	if err := ownedDirBy(root, uid); err != nil {
		return err
	}
	st, err := removalDirectory(dir, uid)
	if err != nil {
		return err
	}
	r := backhaulRemoval{Dev: st.Dev, Ino: st.Ino}
	if err = json.Unmarshal(marker, &r.Marker); err != nil {
		return err
	}
	// Recheck exact known files before publishing proof.
	if err = checkRemovalFiles(dir, r, uid, true); err != nil {
		return err
	}
	raw, err := json.Marshal(r)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(root, ".remove-stage-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(raw); err != nil {
		f.Close()
		return err
	}
	if err = f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	if err = unix.Renameat2(unix.AT_FDCWD, f.Name(), unix.AT_FDCWD, removalPath(dir), unix.RENAME_NOREPLACE); err != nil {
		return err
	}
	// No deletion is allowed until the proof is durable.
	return syncDir(root)
}

func checkRemovalFiles(dir string, r backhaulRemoval, uid uint32, complete bool) error {
	st, err := removalDirectory(dir, uid)
	if errors.Is(err, os.ErrNotExist) && !complete {
		return nil
	}
	if err != nil {
		return err
	}
	if st.Dev != r.Dev || st.Ino != r.Ino {
		return ErrForeign
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	if complete && len(entries) != 2 {
		return ErrForeign
	}
	for _, entry := range entries {
		path := filepath.Join(dir, entry.Name())
		switch entry.Name() {
		case "config.toml":
			actual, err := regularOwnedBy(path, false, uid)
			if err != nil {
				return err
			}
			if protocol.Digest(actual) != r.Marker.Config {
				return ErrForeign
			}
		case "owner.json":
			actual, err := regularOwnedBy(path, true, uid)
			if err != nil {
				return err
			}
			expected, err := json.Marshal(r.Marker)
			if err != nil {
				return err
			}
			if string(actual) != string(expected) {
				return ErrForeign
			}
		default:
			return fmt.Errorf("%w: unexpected file in Backhaul removal", ErrForeign)
		}
	}
	return nil
}

func readBackhaulRemoval(v protocol.Resource, dir, binary string, uid uint32) (*backhaulRemoval, error) {
	if err := ownedDirBy(filepath.Dir(dir), uid); err != nil {
		return nil, err
	}
	raw, err := regularOwnedBy(removalPath(dir), true, uid)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var r backhaulRemoval
	if err = json.Unmarshal(raw, &r); err != nil {
		return nil, err
	}
	spec, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	if r.Marker.Resource != v.Key() || r.Marker.Spec != protocol.Digest(spec) ||
		r.Marker.Binary != binary || !protocol.ValidDigest(r.Marker.Config) || r.Ino == 0 {
		return nil, ErrForeign
	}
	if err = checkRemovalFiles(dir, r, uid, false); err != nil {
		return nil, err
	}
	return &r, nil
}

func (b Backhaul) removal(v protocol.Resource, dir string) (*backhaulRemoval, error) {
	return readBackhaulRemoval(v, dir, b.Digest, 0)
}

// Visible absence is not sufficient after an interrupted unlink. Confirm
// the instance and its removal proof are both absent across a successful
// synchronization of their parent. Use this same boundary in removal and
// independent readback, so reconciliation cannot commit durable SQLite
// ownership changes based only on unsynchronized filesystem metadata.
func confirmBackhaulAbsence(dir string, uid uint32, syncDirectory func(string) error) error {
	root := filepath.Dir(dir)
	if err := ownedDirBy(root, uid); err != nil {
		return err
	}
	checkAbsent := func() error {
		for _, path := range []string{dir, removalPath(dir)} {
			if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
				if err != nil {
					return err
				}
				return ErrForeign
			}
		}
		return nil
	}
	if err := checkAbsent(); err != nil {
		return err
	}
	if err := syncDirectory(root); err != nil {
		return fmt.Errorf("confirm Backhaul removal absence durability: %w", err)
	}
	return checkAbsent()
}

func finishBackhaulRemoval(v protocol.Resource, dir, binary string, uid uint32, remove, syncDirectory func(string) error) error {
	r, err := readBackhaulRemoval(v, dir, binary, uid)
	if err != nil {
		return err
	}
	if r == nil {
		return errors.New("missing durable Backhaul removal proof")
	}
	// On retry, re-fsync the proof's parent before deleting anything. In
	// particular a previous publish may have returned a sync error.
	root := filepath.Dir(dir)
	if err = syncDirectory(root); err != nil {
		return err
	}
	if _, err = removalDirectory(dir, uid); err == nil {
		for _, name := range []string{"config.toml", "owner.json"} {
			if err = remove(filepath.Join(dir, name)); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
		}
		if err = syncDirectory(dir); err != nil {
			return err
		}
		// Not recursive: never remove an unexpected entry.
		if err = remove(dir); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err = syncDirectory(root); err != nil {
		return err
	}
	if _, err = os.Lstat(dir); !errors.Is(err, os.ErrNotExist) {
		if err != nil {
			return err
		}
		return ErrForeign
	}
	if err = remove(removalPath(dir)); err != nil {
		return err
	}
	return confirmBackhaulAbsence(dir, uid, syncDirectory)
}
