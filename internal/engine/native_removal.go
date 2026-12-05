package engine

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// Root-private, durable evidence attests the exact owned directory and
// file digests before any deletion. The original Backhaul JSON is retained.
type nativeRemoval struct {
	Marker nativeInstanceMarker
	Dev    uint64
	Ino    uint64
}
type backhaulRemoval = nativeRemoval

func removalPath(dir string) string { return dir + ".removing" }

// No file deletion until the proof itself is durably published.
func beginNativeRemoval(dir string, marker []byte, uid uint32, layout nativeFileLayout) error {
	root := filepath.Dir(dir)
	if err := ownedDirBy(root, uid); err != nil {
		return err
	}
	st, err := layout.directory(dir, uid)
	if err != nil {
		return err
	}
	r := nativeRemoval{Dev: st.Dev, Ino: st.Ino}
	if err = json.Unmarshal(marker, &r.Marker); err != nil {
		return err
	}
	if err = checkNativeFiles(dir, r, uid, layout, true); err != nil {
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
	return syncDir(root)
}

func readNativeRemoval(identity nativeInstanceIdentity, dir string, uid uint32, layout nativeFileLayout) (*nativeRemoval, error) {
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
	var r nativeRemoval
	if err = json.Unmarshal(raw, &r); err != nil {
		return nil, err
	}
	if !identity.matches(r.Marker) || r.Ino == 0 {
		return nil, ErrForeign
	}
	if err = checkNativeFiles(dir, r, uid, layout, false); err != nil {
		return nil, err
	}
	return &r, nil
}

func checkNativeVisibleAbsence(dir string, uid uint32) error {
	if err := ownedDirBy(filepath.Dir(dir), uid); err != nil {
		return err
	}
	return checkNativeNamesAbsent(dir)
}
func checkNativeNamesAbsent(dir string) error {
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

// Visible absence is not durable until both names are absent across fsync.
func confirmNativeAbsence(dir string, uid uint32, syncDirectory func(string) error) error {
	if err := checkNativeVisibleAbsence(dir, uid); err != nil {
		return err
	}
	if err := syncDirectory(filepath.Dir(dir)); err != nil {
		return fmt.Errorf("confirm native removal absence durability: %w", err)
	}
	return checkNativeNamesAbsent(dir)
}

func finishNativeRemoval(identity nativeInstanceIdentity, dir string, uid uint32, layout nativeFileLayout, remove, syncDirectory func(string) error) error {
	r, err := readNativeRemoval(identity, dir, uid, layout)
	if err != nil {
		return err
	}
	if r == nil {
		return errors.New("missing durable native removal proof")
	}
	root := filepath.Dir(dir)
	// Retry may follow a failed proof publication fsync; confirm before deletion.
	if err = syncDirectory(root); err != nil {
		return err
	}
	if _, err = layout.directory(dir, uid); err == nil {
		for _, name := range layout.names() {
			if err = remove(filepath.Join(dir, name)); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
		}
		if err = syncDirectory(dir); err != nil {
			return err
		}
		// Nonrecursive: a foreign entry cannot be swept away.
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
	return confirmNativeAbsence(dir, uid, syncDirectory)
}
