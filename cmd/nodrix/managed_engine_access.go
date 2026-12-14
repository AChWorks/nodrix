package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"syscall"

	"github.com/AChWorks/nodrix/internal/deployment"
)

const managedNativeStateRoot = "/var/lib/nodrix-engines"

func managedNativeAccount(component string) string {
	switch component {
	case "backhaul":
		return "nodrix-backhaul"
	case "frps":
		return "nodrix-frp-server"
	case "frpc":
		return "nodrix-frp-client"
	default:
		return ""
	}
}

type managedAccessDirectory struct {
	file    *os.File
	info    *syscall.Stat_t
	mode    os.FileMode
	created bool
}

func openManagedAccessDirectory(path string, gid uint32, create bool) (*managedAccessDirectory, error) {
	// Only the exact selected managed directories are eligible. Never
	// follow links, adopt foreign ownership or alter writable ancestors.
	if err := deployment.TrustedInstallDirectory(filepath.Dir(path)); err != nil {
		return nil, err
	}
	created := false
	if create {
		err := os.Mkdir(path, 0700)
		if err == nil {
			created = true
		} else if !errors.Is(err, os.ErrExist) {
			return nil, err
		}
	}
	if err := deployment.TrustedInstallDirectory(path); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	st, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	owner, ok := st.Sys().(*syscall.Stat_t)
	if !ok || !st.IsDir() || owner.Uid != 0 || (!created && owner.Gid != 0 && owner.Gid != gid) ||
		st.Mode().Perm()&0022 != 0 || (!created && st.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0) {
		f.Close()
		return nil, fmt.Errorf("managed native directory %s has unexpected ownership or permissions; inspect local ownership", path)
	}
	return &managedAccessDirectory{file: f, info: owner, mode: st.Mode(), created: created}, nil
}

func (d *managedAccessDirectory) apply(gid uint32, mode os.FileMode) error {
	if d.info.Gid != gid {
		if err := d.file.Chown(0, int(gid)); err != nil {
			return err
		}
	}
	if d.mode.Perm() != mode || d.mode&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
		if err := d.file.Chmod(mode); err != nil {
			return err
		}
	}
	st, err := d.file.Stat()
	if err != nil {
		return err
	}
	owner := st.Sys().(*syscall.Stat_t)
	if owner.Uid != 0 || owner.Gid != gid || st.Mode().Perm() != mode {
		return errors.New("managed native directory access readback differs")
	}
	if err = d.file.Sync(); err != nil {
		return err
	}
	if d.created {
		parent, err := os.Open(filepath.Dir(d.file.Name()))
		if err != nil {
			return err
		}
		return errors.Join(parent.Sync(), parent.Close())
	}
	return nil
}

// All three non-root native roles share a root-owned traversal boundary,
// then each role gets its own service-group boundary. No unrelated service
// account can traverse a role directory; instance and secret file modes
// are left to the existing typed native file lifecycle. The shared parent
// need not expose directory listings. Creation under umask 0077 and
// repair of legacy root:root 0700 directories use exactly the same path.
func ensureManagedNativeAccess(base, component string, gid uint32, create bool) error {
	if os.Geteuid() != 0 || managedNativeAccount(component) == "" || gid == 0 {
		return errors.New("managed native directory setup requires root and the selected unprivileged service group")
	}
	if !filepath.IsAbs(base) || filepath.Clean(base) != base || base == "/" {
		return errors.New("select an absolute managed native state root")
	}
	parent, err := openManagedAccessDirectory(base, 0, create)
	if err != nil {
		return fmt.Errorf("managed native shared root %s: %w", base, err)
	}
	defer parent.file.Close()
	root, err := openManagedAccessDirectory(filepath.Join(base, component), gid, create)
	if err != nil {
		return fmt.Errorf("managed native %s access: %w", component, err)
	}
	defer root.file.Close()
	// Validate both ownership boundaries before changing existing modes.
	if err = root.apply(gid, 0710); err != nil {
		return fmt.Errorf("managed native %s role access: %w", component, err)
	}
	if err = parent.apply(0, 0711); err != nil {
		return fmt.Errorf("managed native shared root access: %w", err)
	}
	return nil
}

// Retained selections bypass first-use provisioning. Repair the exact
// locally provisioned directories when the real Agent/restore service
// starts under the Journal lock. The read-only registry and deployment
// observations remain side-effect free. Explicitly configured or imported
// noncanonical role layouts are never changed implicitly.
func (m *managedEngineRuntime) repairRetainedNativeAccess() error {
	if m == nil {
		return nil
	}
	var result error
	for _, component := range []string{"backhaul", "frps", "frpc"} {
		if nativeRoleProfile(m.base, component) != nil {
			continue
		}
		p, ok, err := m.read(component)
		if err != nil {
			result = errors.Join(result, fmt.Errorf("%s retained profile: %w", component, err))
			continue
		}
		if !ok {
			continue
		}
		var profile nativeServiceConfig
		if p.Selection == nil || p.Selection.Component != component {
			result = errors.Join(result, fmt.Errorf("%s retained native selection is invalid", component))
			continue
		}
		if err = decodeConfig(bytes.NewReader(p.Selection.InitialProfile), &profile); err != nil {
			result = errors.Join(result, fmt.Errorf("%s retained native profile: %w", component, err))
			continue
		}
		root := filepath.Join(managedNativeStateRoot, component)
		name := managedNativeAccount(component)
		if profile.Root != root || p.Selection.Selection.Template != filepath.Join("/etc/systemd/system", name+"@.service") {
			continue
		}
		account, err := user.Lookup(name)
		if err == nil {
			var uid, gid uint32
			uid, gid, err = verifyManagedServiceAccount(account, root, component)
			if err == nil {
				if profile.EngineUID != int(uid) || profile.EngineGID != int(gid) {
					err = errors.New("retained service identity differs from the current owned account")
				} else {
					err = ensureManagedNativeAccess(managedNativeStateRoot, component, gid, false)
				}
			}
		}
		if err != nil {
			result = errors.Join(result, fmt.Errorf("%s retained native access: %w", component, err))
		}
	}
	return result
}
