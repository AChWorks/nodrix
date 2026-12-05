package engine

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"syscall"

	"github.com/AChWorks/nodrix/internal/protocol"
	"golang.org/x/sys/unix"
)

func regularOwned(path string, private bool) ([]byte, error) {
	return regularOwnedBy(path, private, 0)
}
func regularOwnedBy(path string, private bool, uid uint32) ([]byte, error) {
	return readNativeOwnedFile(path, private, uid, nil)
}
func readNativeOwnedFile(path string, private bool, uid uint32, group *uint32) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	info := st.Sys().(*syscall.Stat_t)
	if !st.Mode().IsRegular() || info.Uid != uid || st.Mode().Perm()&0022 != 0 || private && st.Mode().Perm()&0077 != 0 {
		return nil, errors.New("untrusted protected file")
	}
	if group != nil && (info.Gid != *group || st.Mode().Perm()&0007 != 0 || st.Mode().Perm()&0040 == 0) {
		return nil, errors.New("untrusted native service material permissions")
	}
	return io.ReadAll(f)
}
func ownedDir(path string) error {
	return ownedDirBy(path, 0)
}
func ownedDirBy(path string, uid uint32) error {
	st, e := os.Lstat(path)
	if e != nil {
		return e
	}
	if !st.IsDir() || st.Sys().(*syscall.Stat_t).Uid != uid || st.Mode().Perm()&0022 != 0 {
		return errors.New("untrusted engine directory")
	}
	return nil
}

// Preserve the original Backhaul marker and removal JSON byte representation.
// Only instances with material snapshots populate Materials. These digests
// remain inside root-private records; they are never runtime/API evidence.
type nativeInstanceMarker struct {
	Resource  string
	Spec      string
	Binary    string
	Config    string
	Materials map[string]string `json:",omitempty"`
	// Only independently selected noncanonical unit names need an explicit
	// binding. Canonical historical markers retain their exact bytes.
	Unit string `json:",omitempty"`
}
type backhaulMarker = nativeInstanceMarker

type nativeInstanceIdentity struct{ Resource, Spec, Binary, Unit string }

func (i nativeInstanceIdentity) marker(config []byte, materials map[string][]byte) nativeInstanceMarker {
	m := nativeInstanceMarker{Resource: i.Resource, Spec: i.Spec, Binary: i.Binary, Config: protocol.Digest(config), Unit: i.Unit}
	if len(materials) > 0 {
		m.Materials = make(map[string]string, len(materials))
		for name, data := range materials {
			m.Materials[name] = protocol.Digest(data)
		}
	}
	return m
}
func (i nativeInstanceIdentity) matches(m nativeInstanceMarker) bool {
	return m.Resource == i.Resource && m.Spec == i.Spec && m.Binary == i.Binary && m.Unit == i.Unit && protocol.ValidDigest(m.Config)
}

// The caller chooses the exact known file layout; a private on-disk marker
// cannot introduce arbitrary file names to read or delete. Group is used
// when the service has separate protected material snapshots.
type nativeFileLayout struct {
	Config    string
	Materials []string
	Group     *uint32
}

func validNativeFileName(name string) bool {
	return name != "" && name != "." && name != ".." && filepath.Base(name) == name
}
func (l nativeFileLayout) manifest(m nativeInstanceMarker) (map[string]string, error) {
	if !validNativeFileName(l.Config) || l.Config == "owner.json" || !protocol.ValidDigest(m.Config) || len(m.Materials) != len(l.Materials) {
		return nil, ErrForeign
	}
	out := map[string]string{l.Config: m.Config}
	for _, name := range l.Materials {
		if _, duplicate := out[name]; duplicate || !validNativeFileName(name) || name == "owner.json" || !protocol.ValidDigest(m.Materials[name]) {
			return nil, ErrForeign
		}
		out[name] = m.Materials[name]
	}
	return out, nil
}
func (l nativeFileLayout) names() []string {
	// Stable legacy deletion order: config, optional material files, marker.
	extra := append([]string(nil), l.Materials...)
	sort.Strings(extra)
	return append(append([]string{l.Config}, extra...), "owner.json")
}
func (l nativeFileLayout) directory(dir string, uid uint32) (*syscall.Stat_t, error) {
	st, err := os.Lstat(dir)
	if err != nil {
		return nil, err
	}
	info := st.Sys().(*syscall.Stat_t)
	if !st.IsDir() || info.Uid != uid || st.Mode().Perm()&0022 != 0 {
		return nil, errors.New("untrusted engine directory")
	}
	if l.Group != nil && (info.Gid != *l.Group || st.Mode().Perm()&0007 != 0 || st.Mode().Perm()&0010 == 0) {
		return nil, errors.New("untrusted native service directory permissions")
	}
	return info, nil
}

// Verify exact files at the independently observed directory incarnation.
// A partial directory is admitted ONLY when resuming a durable removal proof.
func checkNativeFiles(dir string, r nativeRemoval, uid uint32, layout nativeFileLayout, complete bool) error {
	manifest, err := layout.manifest(r.Marker)
	if err != nil {
		return err
	}
	st, err := layout.directory(dir, uid)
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
	if complete && len(entries) != len(manifest)+1 {
		return ErrForeign
	}
	for _, entry := range entries {
		name := entry.Name()
		path := filepath.Join(dir, name)
		if name == "owner.json" {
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
			continue
		}
		digest, ok := manifest[name]
		if !ok {
			return fmt.Errorf("%w: unexpected file in native instance", ErrForeign)
		}
		actual, err := readNativeOwnedFile(path, false, uid, layout.Group)
		if err != nil {
			return err
		}
		if protocol.Digest(actual) != digest {
			return ErrForeign
		}
	}
	return nil
}

// Read an exact locally published instance without needing its external
// credential source to still exist. This proves ownership of the snapshot,
// not a later change to the provisioner's credential reference.
func readNativeInstance(identity nativeInstanceIdentity, dir string, uid uint32, layout nativeFileLayout) (*nativeInstanceMarker, error) {
	if err := ownedDirBy(filepath.Dir(dir), uid); err != nil {
		return nil, err
	}
	st, err := layout.directory(dir, uid)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	raw, err := regularOwnedBy(filepath.Join(dir, "owner.json"), true, uid)
	if err != nil {
		return nil, err
	}
	var m nativeInstanceMarker
	if err = json.Unmarshal(raw, &m); err != nil {
		return nil, err
	}
	if !identity.matches(m) {
		return nil, ErrForeign
	}
	if err = checkNativeFiles(dir, nativeRemoval{Marker: m, Dev: st.Dev, Ino: st.Ino}, uid, layout, true); err != nil {
		return nil, err
	}
	return &m, nil
}

func writeNativeFile(path string, data []byte, mode os.FileMode, uid, gid int) (err error) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	if err = f.Chown(uid, gid); err != nil {
		return err
	}
	if err = f.Chmod(mode); err != nil {
		return err
	}
	if _, err = f.Write(data); err != nil {
		return err
	}
	return f.Sync()
}
func syncDir(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}

// Publish complete, fsynced configuration and any credential snapshots at
// once. No-replace and nonrecursive cleanup protect unrelated instances.
// The caller supplies the exact typed file set and private owner marker.
func publishNativeInstance(dir string, ownerUID, ownerGID, engineGID int, files map[string][]byte) error {
	root := filepath.Dir(dir)
	if err := ownedDirBy(root, uint32(ownerUID)); err != nil {
		return err
	}
	if _, ok := files["owner.json"]; !ok {
		return errors.New("missing native instance owner marker")
	}
	names := make([]string, 0, len(files))
	for name := range files {
		if !validNativeFileName(name) {
			return errors.New("invalid native instance file name")
		}
		names = append(names, name)
	}
	sort.Strings(names)
	staged, err := os.MkdirTemp(root, ".stage-")
	if err != nil {
		return err
	}
	defer func() {
		for _, name := range names {
			_ = os.Remove(filepath.Join(staged, name))
		}
		_ = os.Remove(staged)
	}()
	if err = os.Chown(staged, ownerUID, engineGID); err != nil {
		return err
	}
	if err = os.Chmod(staged, 0750); err != nil {
		return err
	}
	for _, name := range names {
		mode, gid := os.FileMode(0640), engineGID
		if name == "owner.json" {
			mode, gid = 0600, ownerGID
		}
		if err = writeNativeFile(filepath.Join(staged, name), files[name], mode, ownerUID, gid); err != nil {
			return err
		}
	}
	if err = syncDir(staged); err != nil {
		return err
	}
	if err = unix.Renameat2(unix.AT_FDCWD, staged, unix.AT_FDCWD, dir, unix.RENAME_NOREPLACE); err != nil {
		return err
	}
	return syncDir(root)
}
