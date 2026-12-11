package engine

import (
	"bytes"
	"errors"
	"golang.org/x/sys/unix"
	"os"
	"path/filepath"

	"github.com/AChWorks/nodrix/internal/privatefs"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// NativeMaterialProvisioner uses the engine's existing protected source
// directory. Native instances continue to own their immutable snapshots.
type NativeMaterialProvisioner interface {
	ProvisionCreationMaterial(protocol.Command, protocol.MaterialBundle) error
}

func (b Backhaul) ProvisionCreationMaterial(c protocol.Command, bundle protocol.MaterialBundle) error {
	if c.Resource.Engine != "backhaul" {
		return errors.New("Backhaul material selection required")
	}
	return publishCreationMaterial(b.Credentials, c, bundle)
}

func (b FRP) ProvisionCreationMaterial(c protocol.Command, bundle protocol.MaterialBundle) error {
	if c.Resource.Engine != "frp" || c.Resource.FRP == nil {
		return errors.New("FRP material selection required")
	}
	r := b.Client
	if c.Resource.FRP.Server != nil {
		r = b.Server
	}
	if r == nil {
		return errors.New("selected FRP role not configured")
	}
	return publishCreationMaterial(r.Credentials, c, bundle)
}

func publishCreationMaterial(dir string, c protocol.Command, bundle protocol.MaterialBundle) error {
	if c.CreationMaterial == nil {
		return errors.New("generated material selection required")
	}
	if err := c.ValidateMaterialBundle(bundle); err != nil {
		return err
	}
	uid := uint32(os.Geteuid())
	if err := privatefs.TrustedDirectory(dir, uid); err != nil {
		return err
	}
	// A source can be shared by multiple native instances. Never replace
	// or delete it on another instance's admission/removal. Each file is
	// atomically published without replacement; exact retry is harmless.
	for ref, data := range bundle {
		if err := publishCreationMaterialFile(dir, ref, data, uid); err != nil {
			return err
		}
	}
	return nil
}

func publishCreationMaterialFile(dir, ref string, data []byte, uid uint32) error {
	if !protocol.ValidID(ref) {
		return errors.New("invalid generated material reference")
	}
	dest := filepath.Join(dir, ref)
	check := func() error {
		old, err := regularOwnedBy(dest, true, uid)
		if err != nil {
			return err
		}
		defer clear(old)
		if !bytes.Equal(old, data) {
			return errors.New("selected local material differs from retained generated source")
		}
		return nil
	}
	if _, err := os.Lstat(dest); err == nil {
		return check()
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	f, err := os.CreateTemp(dir, ".material-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err = f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	if err = unix.Renameat2(unix.AT_FDCWD, f.Name(), unix.AT_FDCWD, dest, unix.RENAME_NOREPLACE); errors.Is(err, os.ErrExist) {
		return check()
	} else if err != nil {
		return err
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
