package deployment

import (
	"bytes"
	"context"
	"encoding/json"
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

// UnitFragment identifies a selected native service file independently of
// executable versions, runtime config and service-manager state. This is a
// local administrator's explicit selection, not discovered ownership.
type UnitFragment struct {
	Role     Role              `json:"role,omitempty"`
	Path     string            `json:"path"`
	Identity artifact.Identity `json:"identity"`
}

type UnitOwnership struct {
	Fragment   UnitFragment `json:"fragment"`
	Origin     string       `json:"origin"` // installed or adopted
	Generation string       `json:"generation"`
}

const unitOwnerFile = "identity.json"
const unitBytesFile = "fragment"
const unitRemovalFile = "removing"

func (u UnitFragment) validate() error {
	if u.Role != "" && u.Role != ControllerRole && u.Role != AgentRole {
		return unitError("role", "validation", "invalid selected application role")
	}
	if !filepath.IsAbs(u.Path) || filepath.Clean(u.Path) != u.Path || !exactServiceName(filepath.Base(u.Path)) || !validVersion(u.Identity) {
		return activationError("unit_fragment", "validation", "select an exact native unit path and byte identity")
	}
	return nil
}

func unitOwnerName(u UnitFragment) string {
	return ".nodrix-unit-" + protocol.Digest([]byte(u.Path))
}

func unitError(stage, class, detail string) error {
	return diagnostic.Known("deployment.unit_"+stage, class, errors.New(detail))
}

// Native fragments are normally root-owned public-readable data, not
// credential stores. Do not follow a mask, alias, symlink or foreign entry.
func readUnitFile(ctx context.Context, root *os.Root, name string, private bool) ([]byte, os.FileInfo, error) {
	f, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, nil, err
	}
	if !safeStoreEntry(st, false) || (private && (st.Sys().(*syscall.Stat_t).Nlink != 1 || st.Mode().Perm() != 0600)) {
		return nil, nil, unitError("file", "integrity", "selected unit file is not a protected owned regular file")
	}
	raw, err := io.ReadAll(f)
	if err != nil {
		return nil, nil, err
	}
	again, err := root.Lstat(name)
	if err != nil || !sameObservation(st, again) {
		return nil, nil, unitError("file", "conflict", "selected unit file changed during observation")
	}
	return raw, st, ctx.Err()
}

func verifyUnitBytes(ctx context.Context, data []byte, expected artifact.Identity) error {
	id, err := artifact.Hash(ctx, bytes.NewReader(data))
	if err != nil {
		return err
	}
	if id != expected {
		return unitError("identity", "integrity", "native fragment differs from selected bytes")
	}
	return nil
}

func readUnitOwner(ctx context.Context, root *os.Root, u UnitFragment) (UnitOwnership, []byte, error) {
	var owner UnitOwnership
	dir := unitOwnerName(u)
	st, err := root.Lstat(dir)
	if err != nil {
		return owner, nil, err
	}
	if !safeStoreEntry(st, true) || st.Mode().Perm() != 0700 {
		return owner, nil, unitError("owner", "integrity", "unrecognized unit ownership directory")
	}
	if err := checkUnitOwnerMembers(ctx, root, u); err != nil {
		return owner, nil, err
	}
	raw, _, err := readUnitFile(ctx, root, filepath.Join(dir, unitOwnerFile), true)
	if err != nil {
		return owner, nil, err
	}
	if err = json.Unmarshal(raw, &owner); err != nil {
		return owner, nil, err
	}
	if owner.Fragment != u || !protocol.ValidID(owner.Generation) || (owner.Origin != "installed" && owner.Origin != "adopted") {
		return owner, nil, unitError("owner", "conflict", "native fragment selection differs from retained ownership")
	}
	data, _, err := readUnitFile(ctx, root, filepath.Join(dir, unitBytesFile), true)
	if err != nil {
		return owner, nil, err
	}
	return owner, data, verifyUnitBytes(ctx, data, u.Identity)
}

// The same protected store owns exact local admission evidence. Reuse the
// role-lock primitive with a path-derived identity, so independent units do
// not contend. A trusted administrator must coordinate external edits.
func (s VersionStore) withUnit(ctx context.Context, u UnitFragment, fn func(*os.Root, *os.Root, string) error) error {
	if err := u.validate(); err != nil {
		return err
	}
	root, err := s.open(ctx)
	if err != nil {
		return err
	}
	defer root.Close()
	lock, err := lockRole(root, Role("unit-"+protocol.Digest([]byte(u.Path))))
	if err != nil {
		return err
	}
	defer lock.Close()
	if err = TrustedInstallDirectory(filepath.Dir(u.Path)); err != nil {
		return err
	}
	parent, err := os.OpenRoot(filepath.Dir(u.Path))
	if err != nil {
		return err
	}
	defer parent.Close()
	return fn(root, parent, filepath.Base(u.Path))
}

func checkUnitOwnerMembers(ctx context.Context, root *os.Root, u UnitFragment) error {
	pending, err := pendingUnitRemoval(ctx, root, u)
	if err != nil {
		return err
	}
	expected := map[string]bool{unitOwnerFile: true, unitBytesFile: true}
	if pending {
		expected[unitRemovalFile] = true
	}
	d, err := root.Open(unitOwnerName(u))
	if err != nil {
		return err
	}
	defer d.Close()
	entries, err := d.ReadDir(-1)
	if err != nil {
		return err
	}
	if len(entries) != len(expected) {
		return unitError("owner", "conflict", "unexpected ownership directory members")
	}
	for _, entry := range entries {
		if !expected[entry.Name()] {
			return unitError("owner", "conflict", "unexpected ownership directory member")
		}
	}
	return nil
}

func pendingUnitRemoval(ctx context.Context, root *os.Root, u UnitFragment) (bool, error) {
	name := filepath.Join(unitOwnerName(u), unitRemovalFile)
	raw, _, err := readUnitFile(ctx, root, name, true)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if len(raw) != 0 {
		return false, unitError("remove", "integrity", "unrecognized removal intent")
	}
	return true, nil
}

func markUnitRemoval(ctx context.Context, root *os.Root, u UnitFragment) error {
	dir := unitOwnerName(u)
	pending, err := pendingUnitRemoval(ctx, root, u)
	if err != nil {
		return err
	}
	if !pending {
		if err = privatefs.WriteFile(root, filepath.Join(dir, unitRemovalFile), 0600, func(io.Writer) error { return nil }); err != nil {
			return err
		}
	}
	return privatefs.SyncDirectory(root, dir)
}

func (s VersionStore) publishUnitOwner(ctx context.Context, u UnitFragment, origin string, raw []byte) error {
	owner := UnitOwnership{Fragment: u, Origin: origin, Generation: diagnostic.NewRequestID()}
	_, err := privatefs.Publish(ctx, filepath.Join(s.directory, unitOwnerName(u)), "deployment.unit_owner", ".nodrix-unit-owner-", func(root *os.Root, _ string) error {
		if e := privatefs.WriteFile(root, unitOwnerFile, 0600, func(w io.Writer) error { return json.NewEncoder(w).Encode(owner) }); e != nil {
			return e
		}
		return privatefs.WriteFile(root, unitBytesFile, 0600, func(w io.Writer) error { _, e := w.Write(raw); return e })
	})
	return err
}

// publishUnit installs exact independently verified unit bytes without
// replacing an existing file. An interrupted publication is recoverable
// from the retained admission + bytes, even if the acquisition source
// disappears. Explicit adoption is distinct and never changes the file.
func (s VersionStore) publishUnit(ctx context.Context, u UnitFragment, source []byte, adopt bool) (UnitOwnership, error) {
	var owner UnitOwnership
	err := s.withUnit(ctx, u, func(root, parent *os.Root, name string) error {
		existing, _, fileErr := readUnitFile(ctx, parent, name, false)
		if fileErr != nil && !errors.Is(fileErr, os.ErrNotExist) {
			return fileErr
		}
		saved, raw, err := readUnitOwner(ctx, root, u)
		if errors.Is(err, os.ErrNotExist) {
			// A partial/foreign record is not an absent admission.
			if _, e := root.Lstat(unitOwnerName(u)); !errors.Is(e, os.ErrNotExist) {
				return unitError("owner", "conflict", "unit ownership record incomplete; inspect before retry")
			}
			if adopt {
				if fileErr != nil {
					return fileErr
				}
				raw = existing
			} else {
				if fileErr == nil {
					return unitError("install", "conflict", "native unit already exists; explicitly adopt or select another installation")
				}
				raw = source
			}
			if err = verifyUnitBytes(ctx, raw, u.Identity); err != nil {
				return err
			}
			origin := "installed"
			if adopt {
				origin = "adopted"
			}
			if err = s.publishUnitOwner(ctx, u, origin, raw); err != nil {
				return err
			}
			saved, raw, err = readUnitOwner(ctx, root, u)
		}
		if err != nil {
			return err
		}
		owner = saved
		if pending, err := pendingUnitRemoval(ctx, root, u); err != nil {
			return err
		} else if pending {
			return unitError("install", "conflict", "unit removal pending; reconcile before reinstalling")
		}
		if (owner.Origin == "adopted") != adopt {
			return unitError("owner", "conflict", "unit belongs to a different installation/adoption selection")
		}
		if err = privatefs.SyncDirectory(root, "."); err != nil {
			return err
		}
		if fileErr == nil {
			if err = verifyUnitBytes(ctx, existing, u.Identity); err != nil {
				return err
			}
			return privatefs.SyncDirectory(parent, ".")
		}
		if adopt {
			return unitError("adopt", "conflict", "selected adopted unit is absent; no recreation implied")
		}
		// Stage with exclusive creation and no-replace rename. The bytes
		// saved in the admission are the only source used for recovery.
		tmp := ".nodrix-unit-" + diagnostic.NewRequestID() + ".partial"
		if err = privatefs.WriteFile(parent, tmp, 0600, func(w io.Writer) error { _, e := w.Write(raw); return e }); err != nil {
			if !errors.Is(err, os.ErrExist) {
				_ = parent.Remove(tmp)
			}
			return err
		}
		defer parent.Remove(tmp)
		f, err := parent.OpenFile(tmp, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
		if err != nil {
			return err
		}
		err = errors.Join(f.Chmod(0644), f.Sync(), f.Close())
		if err != nil {
			return err
		}
		if err = ctx.Err(); err != nil {
			return err
		}
		dir, err := parent.Open(".")
		if err != nil {
			return err
		}
		defer dir.Close()
		if err = unix.Renameat2(int(dir.Fd()), tmp, int(dir.Fd()), name, unix.RENAME_NOREPLACE); err != nil {
			return err
		}
		if err = dir.Sync(); err != nil {
			return diagnostic.WithDetail("deployment.unit_publish", "publication_uncertain", "unit fragment published; inspect before retry", err)
		}
		observed, _, err := readUnitFile(ctx, parent, name, false)
		if err != nil {
			return err
		}
		return verifyUnitBytes(ctx, observed, u.Identity)
	})
	return owner, err
}

// observeUnit checks both retained local admission and the current exact
// fragment. Absence or a changed file is not a managed installation.
func (s VersionStore) observeUnit(ctx context.Context, u UnitFragment) (UnitOwnership, error) {
	var owner UnitOwnership
	err := s.withUnit(ctx, u, func(root, parent *os.Root, name string) error {
		var err error
		owner, _, err = readUnitOwner(ctx, root, u)
		if err != nil {
			return err
		}
		if pending, err := pendingUnitRemoval(ctx, root, u); err != nil {
			return err
		} else if pending {
			return unitError("observe", "conflict", "unit removal pending")
		}
		raw, _, err := readUnitFile(ctx, parent, name, false)
		if err != nil {
			return err
		}
		return verifyUnitBytes(ctx, raw, u.Identity)
	})
	return owner, err
}

// releaseUnit is only used by an explicitly selected native lifecycle.
// Detach leaves the file unchanged. Uninstall is called after the
// selected supervisor has independently verified no consumers; remove
// only the exact file, never config, native instance data, accounts,
// packages, drop-ins, version-store artifacts or sibling services.
func (s VersionStore) releaseUnit(ctx context.Context, u UnitFragment, remove bool, preflight func() error, finish func() error) error {
	return s.withUnit(ctx, u, func(root, parent *os.Root, name string) error {
		_, _, err := readUnitOwner(ctx, root, u)
		if err != nil {
			return err
		}
		pending, err := pendingUnitRemoval(ctx, root, u)
		if err != nil {
			return err
		}
		if pending && !remove {
			return unitError("detach", "conflict", "unit removal pending; reconcile first")
		}
		if remove {
			raw, st, fileErr := readUnitFile(ctx, parent, name, false)
			if fileErr != nil && !errors.Is(fileErr, os.ErrNotExist) {
				return fileErr
			}
			if fileErr == nil {
				if err = verifyUnitBytes(ctx, raw, u.Identity); err != nil {
					return err
				}
				if preflight == nil {
					return unitError("remove", "validation", "native supervisor preflight required")
				}
				if err = preflight(); err != nil {
					return err
				}
				if err = markUnitRemoval(ctx, root, u); err != nil {
					return err
				}
				pending = true
				again, err := parent.Lstat(name)
				if err != nil || !sameObservation(st, again) {
					return unitError("remove", "conflict", "unit changed after supervisor inspection")
				}
				if err = parent.Remove(name); err != nil {
					return err
				}
			}
			if !pending {
				return unitError("remove", "conflict", "unit missing before removal; observe or explicitly detach")
			}
			if err = privatefs.SyncDirectory(parent, "."); err != nil {
				return err
			}
			if finish == nil {
				return unitError("remove", "validation", "native supervisor readback required")
			}
			if err = finish(); err != nil {
				return err
			}
		}

		// Remove only our exact private files using a single atomic rename of
		// the ownership directory. Preserve unrelated entries; never recurse
		// through an unexpected namespace.
		dir := unitOwnerName(u)
		if err = checkUnitOwnerMembers(ctx, root, u); err != nil {
			return err
		}
		expected := map[string]bool{unitOwnerFile: true, unitBytesFile: true}
		if pending {
			expected[unitRemovalFile] = true
		}

		tomb := dir + "-released-" + diagnostic.NewRequestID()
		if err = root.Rename(dir, tomb); err != nil {
			return err
		}
		if err = privatefs.SyncDirectory(root, "."); err != nil {
			return err
		}
		// A crash after the rename leaves only an inert, private receipt.
		var cleanup error
		for name := range expected {
			cleanup = errors.Join(cleanup, root.Remove(filepath.Join(tomb, name)))
		}
		return errors.Join(cleanup, root.Remove(tomb), privatefs.SyncDirectory(root, "."))
	})
}

func templateUnit(name string) bool { return strings.HasSuffix(name, "@.service") }
