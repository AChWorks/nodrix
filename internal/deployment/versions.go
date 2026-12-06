package deployment

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/AChWorks/nodrix/internal/artifact"
	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/privatefs"
	"github.com/AChWorks/nodrix/internal/protocol"
	"golang.org/x/sys/unix"
)

// A store contains only verified, nonsecret, immutable application binaries.
// Separate selectors can share the very same immutable bytes. Changing one
// selector neither overwrites a binary nor changes another role's selection.
// The Agent and its boot restoration unit deliberately use the same selector.
// A selector is not a service activation or a durable operation receipt.
type Role string

const (
	ControllerRole Role = "controller"
	AgentRole      Role = "agent"
	CLIRole        Role = "cli"
)

func (r Role) valid() bool {
	return r == ControllerRole || r == AgentRole || r == CLIRole
}

const (
	storeMarker       = "owner"
	storeMarkerData   = "nodrix version store\nformat=1\n"
	versionsDirectory = "versions"
	executableMember  = "nodrix"
)

// VersionStore is bound to an explicitly selected owned local directory.
// It does not discover/adopt unrelated installations or grant privilege.
type VersionStore struct{ directory string }

type InstalledVersion struct {
	Identity  artifact.Identity `json:"identity"`
	Path      string            `json:"path"`
	Reused    bool              `json:"reused"`
	Published bool              `json:"published"`
	Durable   bool              `json:"durable"`
}

type VersionSelection struct {
	Role       Role   `json:"role"`
	Previous   string `json:"previous,omitempty"`
	Selected   string `json:"selected"`
	Executable string `json:"executable"`
	Changed    bool   `json:"changed"`
	Durable    bool   `json:"durable"`
}

func installError(stage, detail string) error {
	return diagnostic.Known("deployment."+stage, "integrity", errors.New(detail))
}

func validVersion(v artifact.Identity) bool { return v.Bytes > 0 && protocol.ValidDigest(v.SHA256) }

// TrustedInstallDirectory checks that the selected installation directory\n// and all its ancestors are protected from unrelated
// writers. Root-owned sticky ancestors (e.g. /tmp in a private local fixture)
// do not allow another unprivileged user to replace the owned child entry.
// Require a resolved path so a later service start does not follow a
// separately mutable alias. Root cannot implicitly adopt a user-owned store.
func TrustedInstallDirectory(path string) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return installError("store_path", "select an absolute resolved store path")
	}
	uid := uint32(os.Geteuid())
	for dir := path; ; dir = filepath.Dir(dir) {
		st, err := os.Lstat(dir)
		if err != nil {
			return diagnostic.Wrap("deployment.store_path", err)
		}
		owner, ok := st.Sys().(*syscall.Stat_t)
		trustedOwner := ok && (owner.Uid == 0 || owner.Uid == uid)
		ownedLeaf := dir != path || ok && owner.Uid == uid
		protected := st.Mode().Perm()&0022 == 0
		trustedStickyAncestor := dir != path && ok && owner.Uid == 0 && st.Mode()&os.ModeSticky != 0
		if !st.IsDir() || !trustedOwner || !ownedLeaf || !(protected || trustedStickyAncestor) {
			return installError("store_path", "untrusted installation directory or ancestor")
		}
		if dir == "/" {
			break
		}
	}
	return nil
}

func safeStoreEntry(st os.FileInfo, directory bool) bool {
	owner, ok := st.Sys().(*syscall.Stat_t)
	return ok && owner.Uid == uint32(os.Geteuid()) && st.Mode().Perm()&0022 == 0 &&
		st.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) == 0 &&
		(directory && st.IsDir() || !directory && st.Mode().IsRegular())
}

// CreateVersionStore publishes a new positively identified store. Existing
// directories are never initialized, adopted or overwritten. Open explicitly
// for a previous owned store. Open can inspect a possibly published store;
// it does not retroactively assert a successful parent sync.
func CreateVersionStore(ctx context.Context, path string) (VersionStore, error) {
	var store VersionStore
	if err := ctx.Err(); err != nil {
		return store, err
	}
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" {
		return store, installError("store_path", "explicit absolute store directory required")
	}
	if err := TrustedInstallDirectory(filepath.Dir(path)); err != nil {
		return store, err
	}
	published, err := privatefs.Publish(ctx, path, "deployment.store", ".nodrix-store-", func(root *os.Root, _ string) error {
		if err := privatefs.WriteFile(root, storeMarker, 0600, func(w io.Writer) error { _, err := io.WriteString(w, storeMarkerData); return err }); err != nil {
			return err
		}
		if err := root.Mkdir(versionsDirectory, 0700); err != nil {
			return err
		}
		if err := root.Chmod(versionsDirectory, 0755); err != nil {
			return err
		}
		if err := privatefs.SyncDirectory(root, versionsDirectory); err != nil {
			return err
		}
		return root.Chmod(".", 0755)
	})
	if !published {
		return store, err
	}
	return VersionStore{directory: path}, err
}

func OpenVersionStore(ctx context.Context, path string) (VersionStore, error) {
	s := VersionStore{directory: path}
	root, err := s.open(ctx)
	if err != nil {
		return VersionStore{}, err
	}
	return s, root.Close()
}

func (s VersionStore) open(ctx context.Context) (*os.Root, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := TrustedInstallDirectory(s.directory); err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(s.directory)
	if err != nil {
		return nil, err
	}
	if err = checkStore(root); err != nil {
		root.Close()
		return nil, err
	}
	return root, nil
}

func checkStore(root *os.Root) error {
	st, err := root.Lstat(".")
	if err != nil {
		return err
	}
	if !safeStoreEntry(st, true) {
		return installError("store", "foreign store directory")
	}
	st, err = root.Lstat(versionsDirectory)
	if err != nil {
		return err
	}
	if !safeStoreEntry(st, true) {
		return installError("store", "foreign versions directory")
	}
	marker, err := root.OpenFile(storeMarker, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return diagnostic.Wrap("deployment.store_marker", err)
	}
	defer marker.Close()
	st, err = marker.Stat()
	if err != nil {
		return err
	}
	if !safeStoreEntry(st, false) || st.Mode().Perm()&0077 != 0 || st.Size() != int64(len(storeMarkerData)) {
		return installError("store_marker", "unrecognized store ownership marker")
	}
	raw, err := io.ReadAll(io.LimitReader(marker, int64(len(storeMarkerData))+1))
	if err != nil {
		return err
	}
	if string(raw) != storeMarkerData {
		return installError("store_marker", "unrecognized store ownership marker")
	}
	return nil
}

func (s VersionStore) versionPath(v string) string {
	return filepath.Join(s.directory, versionsDirectory, v, executableMember)
}

// Executable returns the stable per-role path used by the service templates.
// It is a path selection, not a claim that a version is present or activated.
func (s VersionStore) Executable(r Role) (string, error) {
	if !r.valid() || s.directory == "" {
		return "", errors.New("invalid role or unopened store")
	}
	return filepath.Join(s.directory, string(r), executableMember), nil
}

// VerifiedExecutable rechecks the selected immutable bytes before a trusted
// local consumer executes the candidate, independently of the role selector.
func (s VersionStore) VerifiedExecutable(ctx context.Context, v artifact.Identity) (string, error) {
	root, err := s.open(ctx)
	if err != nil {
		return "", err
	}
	defer root.Close()
	if err = inspectVersion(ctx, root, v); err != nil {
		return "", err
	}
	return s.versionPath(v.SHA256), nil
}

func inspectVersion(ctx context.Context, root *os.Root, v artifact.Identity) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !validVersion(v) {
		return errors.New("exact executable identity required")
	}
	name := filepath.Join(versionsDirectory, v.SHA256)
	info, err := root.Lstat(name)
	if err != nil {
		return diagnostic.Wrap("deployment.installed_version", err)
	}
	if !safeStoreEntry(info, true) || info.Mode().Perm()&0055 != 0055 {
		return installError("installed_version", "foreign or unreadable version directory")
	}
	d, err := root.OpenRoot(name)
	if err != nil {
		return err
	}
	defer d.Close()
	opened, err := d.Stat(".")
	if err != nil {
		return err
	}
	if !sameObservation(info, opened) {
		return installError("installed_version", "version directory changed during observation")
	}
	listing, err := d.Open(".")
	if err != nil {
		return err
	}
	entries, err := listing.ReadDir(2)
	if err != nil && !errors.Is(err, io.EOF) {
		listing.Close()
		return err
	}
	if err = listing.Close(); err != nil {
		return err
	}
	if len(entries) != 1 || entries[0].Name() != executableMember {
		return installError("installed_version", "unexpected installed version inventory")
	}
	f, err := d.OpenFile(executableMember, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return err
	}
	if !safeStoreEntry(st, false) || st.Mode().Perm()&0555 != 0555 || st.Mode().Perm()&0222 != 0 || st.Size() != v.Bytes {
		return installError("installed_version", "installed executable mode or length differs")
	}
	observed, err := artifact.Hash(ctx, f)
	if err != nil {
		return err
	}
	if observed != v {
		return installError("installed_version", "installed executable digest differs")
	}
	now, err := d.Lstat(executableMember)
	if err != nil {
		return err
	}
	dirNow, err := root.Lstat(name)
	if err != nil {
		return err
	}
	if !sameObservation(st, now) || !sameObservation(info, dirNow) {
		return installError("installed_version", "installed version changed during observation")
	}
	return ctx.Err()
}

// Install copies only the selected executable, without executing it, into a
// content-addressed no-replace directory. Exact existing verified bytes are
// reused. All role selectors remain unchanged, including on an uncertain
// publication. Shared binaries are never modified or deleted.
func (s VersionStore) Install(ctx context.Context, v artifact.Identity, source string) (out InstalledVersion, err error) {
	if !validVersion(v) || !filepath.IsAbs(source) {
		return out, errors.New("exact executable identity and absolute source path required")
	}
	return s.install(ctx, v, func(stage *os.Root, m Member) error {
		return stageMember(ctx, stage, m, source)
	})
}

// Keep reuse, immutable publication and uncertain-publication handling in
// one implementation for local preparation and release acquisition.
func (s VersionStore) install(ctx context.Context, v artifact.Identity, prepare func(*os.Root, Member) error) (out InstalledVersion, err error) {
	root, err := s.open(ctx)
	if err != nil {
		return out, err
	}
	defer root.Close()
	name := filepath.Join(versionsDirectory, v.SHA256)
	path := s.versionPath(v.SHA256)
	out = InstalledVersion{Identity: v, Path: path}
	if _, err := root.Lstat(name); err == nil {
		if err = inspectVersion(ctx, root, v); err != nil {
			return out, err
		}
		// Reconcile previously published-but-unsynced directory entries too.
		out.Reused, out.Published = true, true
		if err = privatefs.SyncDirectory(root, versionsDirectory); err != nil {
			return out, err
		}
		out.Durable = true
		return out, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return out, err
	}
	published, err := privatefs.Publish(ctx, filepath.Dir(path), "deployment.install", ".nodrix-version-", func(stage *os.Root, _ string) error {
		if err := prepare(stage, Member{Name: executableMember, Identity: v, Executable: true}); err != nil {
			return err
		}
		// Only this verified nonsecret executable becomes readable/executable
		// by the service account. Keep configuration, keys and data elsewhere.
		f, err := stage.OpenFile(executableMember, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
		if err != nil {
			return err
		}
		if err = f.Chmod(0555); err != nil {
			f.Close()
			return err
		}
		if err = errors.Join(f.Sync(), f.Close()); err != nil {
			return err
		}
		return stage.Chmod(".", 0755)
	})
	if !published && errors.Is(err, os.ErrExist) {
		// Another cooperating install may have won the same immutable version.
		// A conflicting directory is not a successful reuse.
		if err = inspectVersion(ctx, root, v); err != nil {
			return out, err
		}
		out.Reused, out.Published = true, true
		if err = privatefs.SyncDirectory(root, versionsDirectory); err != nil {
			return out, err
		}
		out.Durable = true
		return out, nil
	}
	out.Published, out.Durable = published, published && err == nil
	return out, err
}

// readSelection parses exactly one relative target inside this store.
// A foreign symlink, regular file or other entry is not absence.
func readSelection(root *os.Root, r Role) (string, error) {
	if !r.valid() {
		return "", errors.New("unknown executable role")
	}
	name := string(r)
	target, err := root.Readlink(name)
	if errors.Is(err, os.ErrNotExist) {
		if _, err = root.Lstat(name); errors.Is(err, os.ErrNotExist) {
			return "", nil
		}
		if err != nil {
			return "", err
		}
		return "", installError("selection", "selected entry changed during observation")
	}
	if err != nil {
		return "", diagnostic.Wrap("deployment.selection", err)
	}
	prefix := versionsDirectory + "/"
	digest, ok := strings.CutPrefix(target, prefix)
	if !ok || !protocol.ValidDigest(digest) || target != prefix+digest {
		return "", installError("selection", "foreign role selection")
	}
	st, err := root.Lstat(name)
	if err != nil {
		return "", err
	}
	owner, ok := st.Sys().(*syscall.Stat_t)
	if !ok || st.Mode()&os.ModeSymlink == 0 || owner.Uid != uint32(os.Geteuid()) {
		return "", installError("selection", "foreign role selection")
	}
	again, err := root.Readlink(name)
	if err != nil {
		return "", err
	}
	if again != target {
		return "", diagnostic.Known("deployment.selection", "conflict", errors.New("role selection changed during observation"))
	}
	return digest, nil
}

// Selected reports the selected digest, not installed integrity, readiness,
// publisher trust or a running process. An absent selector is explicit.
func (s VersionStore) Selected(ctx context.Context, r Role) (string, error) {
	root, err := s.open(ctx)
	if err != nil {
		return "", err
	}
	defer root.Close()
	selected, err := readSelection(root, r)
	if err != nil {
		return "", err
	}
	return selected, ctx.Err()
}

// Select performs a caller-selected, optimistic compare-and-switch under a
// local cooperative role lock. Empty expected means no previous
// selection. It cannot grant upgrade authority or bypass state compatibility
// checks. Only the role symlink changes; the previous bytes remain usable
// for explicitly admitted rollback. No service is started or stopped.
// As with native local administration, external root writers must coordinate
// with this store, not modify its namespace concurrently.
func (s VersionStore) Select(ctx context.Context, r Role, expected string, v artifact.Identity) (out VersionSelection, err error) {
	if !r.valid() || !validVersion(v) || expected != "" && !protocol.ValidDigest(expected) {
		return out, errors.New("role, expected selection and exact executable identity required")
	}
	root, err := s.open(ctx)
	if err != nil {
		return out, err
	}
	defer root.Close()
	lock, err := lockRole(root, r)
	if err != nil {
		return out, err
	}
	defer lock.Close()
	return s.selectLocked(ctx, root, r, expected, v)
}

// Keep independent roles independent during a potentially lengthy native
// restart. All cooperating selector writers use this same role lock.
func lockRole(root *os.Root, r Role) (*os.File, error) {
	name := ".nodrix-" + string(r) + ".lock"
	f, err := root.OpenFile(name, os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0600)
	if err != nil {
		return nil, diagnostic.Wrap("deployment.selection_lock", err)
	}
	fail := func(err error) (*os.File, error) {
		f.Close()
		return nil, diagnostic.Wrap("deployment.selection_lock", err)
	}
	st, err := f.Stat()
	if err != nil {
		return fail(err)
	}
	if !safeStoreEntry(st, false) || st.Mode().Perm() != 0600 || st.Sys().(*syscall.Stat_t).Nlink != 1 {
		return fail(installError("selection_lock", "foreign role lock file"))
	}
	if err = unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return fail(err)
	}
	again, err := root.Lstat(name)
	if err != nil {
		return fail(err)
	}
	if !sameObservation(st, again) {
		return fail(installError("selection_lock", "role lock changed during acquisition"))
	}
	return f, nil
}

// Caller owns the role lock and the opened protected store.
func (s VersionStore) selectLocked(ctx context.Context, root *os.Root, r Role, expected string, v artifact.Identity) (out VersionSelection, err error) {
	d, err := root.Open(".")
	if err != nil {
		return out, err
	}
	defer d.Close()
	current, err := readSelection(root, r)
	if err != nil {
		return out, err
	}
	executable, _ := s.Executable(r)
	out = VersionSelection{Role: r, Previous: current, Selected: current, Executable: executable}
	if current != expected {
		return out, diagnostic.Known("deployment.selection", "conflict", errors.New("selected predecessor changed; observe before retry"))
	}
	if err = inspectVersion(ctx, root, v); err != nil {
		return out, err
	}
	// A verified previously published version may have had an uncertain
	// parent sync. Make the directory entry durable before selecting it.
	if err = privatefs.SyncDirectory(root, versionsDirectory); err != nil {
		return out, diagnostic.Wrap("deployment.version_sync", err)
	}
	if err = ctx.Err(); err != nil {
		return out, err
	}
	if current == v.SHA256 {
		if err = d.Sync(); err != nil {
			return out, err
		}
		out.Durable = true
		return out, nil
	}
	// Use a fresh temporary symlink in the same directory; publishing by
	// rename is atomic and does not rewrite the target binary.
	name := string(r)
	tmp := ".nodrix-select-" + diagnostic.NewRequestID() + ".partial"
	if err = root.Symlink(versionsDirectory+"/"+v.SHA256, tmp); err != nil {
		return out, err
	}
	defer func() {
		if !out.Changed {
			if cleanup := root.Remove(tmp); cleanup != nil {
				err = errors.Join(err, cleanup)
			}
		}
	}()
	if err = ctx.Err(); err != nil {
		return out, err
	}
	again, err := readSelection(root, r)
	if err != nil {
		return out, err
	}
	if again != expected {
		return out, diagnostic.Known("deployment.selection", "conflict", errors.New("selected predecessor changed; observe before retry"))
	}
	if current == "" {
		err = unix.Renameat2(int(d.Fd()), tmp, int(d.Fd()), name, unix.RENAME_NOREPLACE)
	} else {
		err = root.Rename(tmp, name)
	}
	if err != nil {
		return out, diagnostic.Wrap("deployment.selection_publish", err)
	}
	out.Changed, out.Selected = true, v.SHA256
	if err = d.Sync(); err != nil {
		return out, diagnostic.WithDetail("deployment.selection_sync", "publication_uncertain", "role selector published; durability unconfirmed; inspect before retry", err)
	}
	observed, readErr := readSelection(root, r)
	if readErr != nil || observed != v.SHA256 {
		out.Selected = observed
		return out, diagnostic.WithDetail("deployment.selection_readback", "publication_uncertain", "role selector changed; exact selection unconfirmed; inspect before retry", errors.Join(readErr, errors.New("unexpected selection readback")))
	}
	out.Durable = true
	return out, nil
}
