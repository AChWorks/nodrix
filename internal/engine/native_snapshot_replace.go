package engine

import (
	"encoding/json"
	"errors"
	"io"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"syscall"

	"github.com/AChWorks/nodrix/internal/protocol"
	"golang.org/x/sys/unix"
)

// nativeSnapshotReplacement is private preparation evidence for an exact
// in-place native configuration/material replacement. The caller must persist it with
// the admitted operation and hold the resource lock before applying it.
// The retained sibling is a rollback source, not a second native instance.
// It never has its own unit or claims.
type nativeSnapshotReplacement struct {
	Before    nativeRemoval
	After     nativeInstanceMarker
	Operation string
}

func prepareNativeSnapshotReplacement(from, to nativeInstanceIdentity, dir string, uid uint32, layout nativeFileLayout, operation string, replacements map[string][]byte) (nativeSnapshotReplacement, error) {
	var p nativeSnapshotReplacement
	if from.Resource == "" || from.Resource != to.Resource || from.Binary != to.Binary || from.Unit != to.Unit ||
		!protocol.ValidDigest(from.Spec) || !protocol.ValidDigest(to.Spec) || from.Spec == to.Spec ||
		!protocol.ValidDigest(from.Binary) || !protocol.ValidDigest(operation) || len(replacements) == 0 {
		return p, errors.New("exact same-instance snapshot replacement required")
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
	p = nativeSnapshotReplacement{Before: nativeRemoval{Marker: *m, Dev: st.Dev, Ino: st.Ino}, After: *m, Operation: operation}
	p.After.Spec = to.Spec
	p.After.Materials = maps.Clone(m.Materials)
	for name, raw := range replacements {
		if len(raw) == 0 {
			return nativeSnapshotReplacement{}, errors.New("replacement must select existing immutable snapshot content")
		}
		switch {
		case name == layout.Config:
			p.After.Config = protocol.Digest(raw)
		case slices.Contains(layout.Materials, name):
			p.After.Materials[name] = protocol.Digest(raw)
		default:
			return nativeSnapshotReplacement{}, errors.New("replacement must select existing immutable snapshot content")
		}
	}
	if err = p.validate(layout); err != nil {
		return nativeSnapshotReplacement{}, err
	}
	if err = checkNativeFiles(dir, p.Before, uid, layout, true); err != nil {
		return nativeSnapshotReplacement{}, err
	}
	if err = checkNoNativeRemoval(dir, uid); err != nil {
		return nativeSnapshotReplacement{}, err
	}
	if _, err = os.Lstat(p.slot(dir)); !errors.Is(err, os.ErrNotExist) {
		return nativeSnapshotReplacement{}, errors.Join(ErrForeign, err)
	}
	return p, nil
}

func (p nativeSnapshotReplacement) validate(layout nativeFileLayout) error {
	b, a := p.Before.Marker, p.After
	if p.Before.Ino == 0 || !protocol.ValidDigest(p.Operation) || b.Resource == "" ||
		b.Resource != a.Resource || b.Binary != a.Binary || b.Unit != a.Unit ||
		!protocol.ValidDigest(b.Binary) || !protocol.ValidDigest(b.Spec) || !protocol.ValidDigest(a.Spec) ||
		b.Spec == a.Spec {
		return ErrForeign
	}
	if _, err := layout.manifest(b); err != nil {
		return err
	}
	if _, err := layout.manifest(a); err != nil {
		return err
	}
	return nil
}

func (p nativeSnapshotReplacement) slot(dir string) string {
	return dir + ".replacement-" + p.Operation
}

func checkReplacementMarker(dir string, m nativeInstanceMarker, uid uint32, layout nativeFileLayout) error {
	st, err := layout.directory(dir, uid)
	if err != nil {
		return err
	}
	return checkNativeFiles(dir, nativeRemoval{Marker: m, Dev: st.Dev, Ino: st.Ino}, uid, layout, true)
}

// current accepts only the original directory incarnation and the exact
// prepared target manifest. A lost rename response never admits a third
// snapshot, even if its owner marker claims the same resource.
func (p nativeSnapshotReplacement) current(dir string, uid uint32, layout nativeFileLayout) (bool, error) {
	if err := p.validate(layout); err != nil {
		return false, err
	}
	slot := p.slot(dir)
	for _, path := range []string{dir, slot} {
		if err := checkNoNativeRemoval(path, uid); err != nil {
			return false, err
		}
	}
	raw, err := regularOwnedBy(filepath.Join(dir, "owner.json"), true, uid)
	if err != nil {
		return false, err
	}
	var m nativeInstanceMarker
	if err = json.Unmarshal(raw, &m); err != nil {
		return false, err
	}
	switch {
	case reflect.DeepEqual(m, p.Before.Marker):
		if err = checkNativeFiles(dir, p.Before, uid, layout, true); err != nil {
			return false, err
		}
		if _, err = os.Lstat(slot); errors.Is(err, os.ErrNotExist) {
			return false, nil
		} else if err != nil {
			return false, err
		}
		return false, checkReplacementMarker(slot, p.After, uid, layout)
	case reflect.DeepEqual(m, p.After):
		if err = checkReplacementMarker(dir, p.After, uid, layout); err != nil {
			return false, err
		}
		return true, checkNativeFiles(slot, p.Before, uid, layout, true)
	default:
		return false, ErrForeign
	}
}

// Usage/log data is not immutable ownership evidence. Copy the actual
// bytes only after the selected native writer is stopped. Never follow a
// symlink or accept an externally substituted mutable file.
func readReplacementMutable(path string, uid uint32, group *uint32) ([]byte, bool, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if errors.Is(err, os.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, false, err
	}
	if err = checkNativeMutableStat(st, uid, group); err != nil {
		return nil, false, err
	}
	raw, err := io.ReadAll(f)
	return raw, true, err
}

// Refresh mutable bytes in the inactive snapshot, including on an
// interrupted replay or an explicit reversal. An absent source must not
// erase the last retained data. Use the same file permissions as native
// publication, with a staged rename outside the exact instance manifest.
func copyReplacementMutable(from, to string, uid, gid int, layout nativeFileLayout) error {
	for _, name := range layout.Mutable {
		raw, found, err := readReplacementMutable(filepath.Join(from, name), uint32(uid), layout.Group)
		if err != nil {
			return err
		}
		if !found {
			continue
		}
		dst := filepath.Join(to, name)
		if err = checkNativeMutableFile(dst, uint32(uid), layout.Group); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		stage, err := os.MkdirTemp(filepath.Dir(to), ".mutable-stage-")
		if err != nil {
			return err
		}
		tmp := filepath.Join(stage, name)
		err = writeNativeFile(tmp, raw, 0660, uid, gid)
		if err == nil {
			err = os.Rename(tmp, dst)
		}
		_ = os.Remove(tmp)
		_ = os.Remove(stage)
		if err != nil {
			return err
		}
		if err = syncDir(to); err != nil {
			return err
		}
		if err = syncDir(filepath.Dir(to)); err != nil {
			return err
		}
	}
	return nil
}

func (p nativeSnapshotReplacement) stage(dir string, uid, ownerGID, engineGID int, layout nativeFileLayout, replacements map[string][]byte) error {
	slot := p.slot(dir)
	if _, err := os.Lstat(slot); err == nil {
		return checkReplacementMarker(slot, p.After, uint32(uid), layout)
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	manifest, err := layout.manifest(p.After)
	if err != nil {
		return err
	}
	files := make(map[string][]byte, len(manifest)+1)
	defer func() {
		for _, raw := range files {
			clear(raw)
		}
	}()
	for name, digest := range manifest {
		if raw, ok := replacements[name]; ok {
			if (name != layout.Config && !slices.Contains(layout.Materials, name)) || protocol.Digest(raw) != digest {
				return ErrForeign
			}
			files[name] = slices.Clone(raw)
		} else {
			raw, err := readNativeOwnedFile(filepath.Join(dir, name), false, uint32(uid), layout.Group)
			if err != nil {
				return err
			}
			if protocol.Digest(raw) != digest {
				return ErrForeign
			}
			files[name] = raw
		}
	}
	raw, err := json.Marshal(p.After)
	if err != nil {
		return err
	}
	files["owner.json"] = raw
	// Mutable data is copied independently before the exchange, after the
	// native service has stopped. A staged directory may therefore be
	// complete without a mutable file, as in ordinary ownership readback.
	return publishNativeInstance(slot, uid, ownerGID, engineGID, files)
}

// exchange changes the entire visible configuration in one atomic rename,
// never mixing old key/new cert/owner marker. The previous exact directory
// remains at the private operation-specific sibling. Both directions use
// the same proof and are idempotent after interruption. The enclosing
// native lifecycle must prove the selected writer stopped before calling
// this method, and verify native activation before publishing a receipt.
func (p nativeSnapshotReplacement) exchange(dir string, uid, ownerGID, engineGID int, layout nativeFileLayout, replacements map[string][]byte, target bool, syncDirectory func(string) error) error {
	if syncDirectory == nil {
		return errors.New("native replacement requires durability verification")
	}
	current, err := p.current(dir, uint32(uid), layout)
	if err != nil {
		return err
	}
	slot := p.slot(dir)
	if current != target {
		if target {
			if err = p.stage(dir, uid, ownerGID, engineGID, layout, replacements); err != nil {
				return err
			}
		}
		if err = copyReplacementMutable(dir, slot, uid, engineGID, layout); err != nil {
			return err
		}
		again, err := p.current(dir, uint32(uid), layout)
		if err != nil || again != current {
			return errors.Join(ErrForeign, err)
		}
		if err = unix.Renameat2(unix.AT_FDCWD, dir, unix.AT_FDCWD, slot, unix.RENAME_EXCHANGE); err != nil {
			return err
		}
	}
	for _, path := range []string{dir, filepath.Dir(dir)} {
		if err = syncDirectory(path); err != nil {
			return err
		}
	}
	again, err := p.current(dir, uint32(uid), layout)
	if err != nil || again != target {
		return errors.Join(ErrForeign, err)
	}
	return nil
}
