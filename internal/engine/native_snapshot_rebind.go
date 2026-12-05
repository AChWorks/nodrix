package engine

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"

	"github.com/AChWorks/nodrix/internal/protocol"
)

// nativeSnapshotRebind describes a transfer of the exact same admitted
// native snapshot between two explicitly selected artifact identities.
// It is private to the local engine lifecycle, not a resource adoption,
// credential refresh, or grant of authority. The caller must own the
// existing resource lock, qualify the selected native services and stop
// the source before committing the change. Keep the exact preparation
// with the enclosing operation so a lost response can be reconciled
// against the two markers, not by accepting an arbitrary new owner.
type nativeSnapshotRebind struct {
	before, after nativeRemoval
}

func prepareNativeSnapshotRebind(from, to nativeInstanceIdentity, dir string, uid uint32, layout nativeFileLayout) (nativeSnapshotRebind, error) {
	var p nativeSnapshotRebind
	if from.Resource == "" || from.Resource != to.Resource || from.Spec != to.Spec ||
		!protocol.ValidDigest(from.Spec) || !protocol.ValidDigest(from.Binary) || !protocol.ValidDigest(to.Binary) {
		return p, errors.New("native snapshot rebind requires the same exact resource intent and selected artifact identities")
	}
	if err := checkNoNativeRemoval(dir, uid); err != nil {
		return p, err
	}
	m, err := readNativeInstance(from, dir, uid, layout)
	if err != nil {
		return p, err
	}
	if m == nil {
		return p, errors.New("owned native snapshot unavailable")
	}
	st, err := layout.directory(dir, uid)
	if err != nil {
		return p, err
	}
	p.before = nativeRemoval{Marker: *m, Dev: st.Dev, Ino: st.Ino}
	p.after = p.before
	p.after.Marker.Binary, p.after.Marker.Unit = to.Binary, to.Unit
	// A second read establishes the exact directory incarnation and file
	// manifest used by the preparation.
	if err := checkNativeFiles(dir, p.before, uid, layout, true); err != nil {
		return nativeSnapshotRebind{}, err
	}
	if err := checkNoNativeRemoval(dir, uid); err != nil {
		return nativeSnapshotRebind{}, err
	}
	return p, nil
}

func checkNoNativeRemoval(dir string, uid uint32) error {
	if err := ownedDirBy(filepath.Dir(dir), uid); err != nil {
		return err
	}
	if _, err := os.Lstat(removalPath(dir)); !errors.Is(err, os.ErrNotExist) {
		if err != nil {
			return err
		}
		return errors.New("native snapshot has an unresolved removal proof")
	}
	return nil
}

// current verifies all retained files and the directory incarnation
// against one of the exact prepared markers. Neither process status nor
// the selected artifact alone establishes snapshot ownership.
func (p nativeSnapshotRebind) current(dir string, uid uint32, layout nativeFileLayout) (bool, error) {
	if err := checkNoNativeRemoval(dir, uid); err != nil {
		return false, err
	}
	raw, err := regularOwnedBy(filepath.Join(dir, "owner.json"), true, uid)
	if err != nil {
		return false, err
	}
	before, err := json.Marshal(p.before.Marker)
	if err != nil {
		return false, err
	}
	after, err := json.Marshal(p.after.Marker)
	if err != nil {
		return false, err
	}
	// Compare exact canonical bytes, not only binary or resource identity.
	switch {
	case bytes.Equal(raw, after):
		return true, checkNativeFiles(dir, p.after, uid, layout, true)
	case bytes.Equal(raw, before):
		return false, checkNativeFiles(dir, p.before, uid, layout, true)
	default:
		return false, ErrForeign
	}
}

// commit atomically changes only owner.json. All configuration and material
// files remain in their existing directory, with the same inodes, bytes,
// permissions and reference paths. A failed fsync is not a no-effect
// result; the same prepared transfer can confirm either exact state.
// No original provisioner material is read.
func (p nativeSnapshotRebind) commit(dir string, uid uint32, layout nativeFileLayout, syncDirectory func(string) error) error {
	if syncDirectory == nil {
		return errors.New("native snapshot rebind requires durability verification")
	}
	done, err := p.current(dir, uid, layout)
	if err != nil {
		return err
	}
	root := filepath.Dir(dir)
	if !done {
		raw, err := json.Marshal(p.after.Marker)
		if err != nil {
			return err
		}
		f, err := os.CreateTemp(root, ".rebind-stage-")
		if err != nil {
			return err
		}
		defer os.Remove(f.Name())
		// The stage is outside the instance: even an interrupted preparation
		// cannot add a foreign entry to its exact file manifest.
		if _, err = f.Write(raw); err != nil {
			_ = f.Close()
			return err
		}
		if err = errors.Join(f.Sync(), f.Close()); err != nil {
			return err
		}
		if staged, err := regularOwnedBy(f.Name(), true, uid); err != nil || !bytes.Equal(staged, raw) {
			return errors.Join(ErrForeign, err)
		}
		done, err = p.current(dir, uid, layout)
		if err != nil {
			return err
		}
		if !done {
			if err = os.Rename(f.Name(), filepath.Join(dir, "owner.json")); err != nil {
				return err
			}
		}
	}
	// Both directories participate in the rename. Verify the target again
	// after durability confirmation, including on an exact replay.
	if err = syncDirectory(dir); err != nil {
		return err
	}
	if err = syncDirectory(root); err != nil {
		return err
	}
	done, err = p.current(dir, uid, layout)
	if err != nil {
		return err
	}
	if !done {
		return ErrForeign
	}
	return nil
}
