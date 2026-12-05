package engine

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"

	"github.com/AChWorks/nodrix/internal/protocol"
)

// Internal input to the FRP native codec/supervisor. The public Resource,
// server reservation policy and remote proxy association remain separate
// decisions. Neither arbitrary paths nor credential bytes belong to a
// managed resource specification.
type frpMaterialRefs struct {
	Token, Certificate, Key, TrustedCA string
}
type frpNativeDefinition struct {
	Server    *frpServerConfig
	Client    *frpClientConfig
	Materials frpMaterialRefs
}

func (d frpNativeDefinition) role() (string, error) {
	if (d.Server == nil) == (d.Client == nil) {
		return "", errors.New("exactly one FRP native role required")
	}
	if d.Server != nil {
		return "server", nil
	}
	return "client", nil
}

// Render only typed, nonsecret native configuration. Credentials are
// individually snapshotted into the protected instance, never interpolated
// into configuration, resource JSON or diagnostic output.
func (d frpNativeDefinition) render(dir string) ([]byte, map[string]string, error) {
	role, err := d.role()
	if err != nil {
		return nil, nil, err
	}
	if !filepath.IsAbs(dir) {
		return nil, nil, errors.New("FRP instance path must be absolute")
	}
	refs := map[string]string{"token": d.Materials.Token}
	if d.Materials.Token == "" {
		return nil, nil, errors.New("local FRP token reference required")
	}
	if (d.Materials.Certificate == "") != (d.Materials.Key == "") {
		return nil, nil, errors.New("FRP TLS certificate and key must be supplied together")
	}
	tls := frpTLSFiles{}
	if d.Materials.Certificate != "" {
		refs["tls.crt"] = d.Materials.Certificate
		refs["tls.key"] = d.Materials.Key
		tls.CertFile = filepath.Join(dir, "tls.crt")
		tls.KeyFile = filepath.Join(dir, "tls.key")
	}
	if d.Materials.TrustedCA != "" {
		refs["ca.crt"] = d.Materials.TrustedCA
		tls.TrustedCAFile = filepath.Join(dir, "ca.crt")
	}
	for _, ref := range refs {
		if !protocol.ValidID(ref) {
			return nil, nil, errors.New("invalid local FRP material reference")
		}
	}
	auth := frpFileAuth(filepath.Join(dir, "token"))
	var raw []byte
	if role == "server" {
		c := *d.Server
		if c.Auth != (frpAuth{}) || c.Transport.TLS.frpTLSFiles != (frpTLSFiles{}) {
			return nil, nil, errors.New("FRP material paths are derived from protected references")
		}
		c.Auth = auth
		c.Transport.TLS.frpTLSFiles = tls
		raw, err = renderFRPServer(c)
	} else {
		c := *d.Client
		if c.Auth != (frpAuth{}) || c.Transport.TLS.frpTLSFiles != (frpTLSFiles{}) {
			return nil, nil, errors.New("FRP material paths are derived from protected references")
		}
		c.Auth = auth
		c.Transport.TLS.frpTLSFiles = tls
		raw, err = renderFRPClient(c)
	}
	return raw, refs, err
}

func frpLayout(refs map[string]string, group uint32) nativeFileLayout {
	names := make([]string, 0, len(refs))
	for name := range refs {
		names = append(names, name)
	}
	sort.Strings(names)
	return nativeFileLayout{Config: "config.json", Materials: names, Group: &group}
}

// This reads only the fixed typed material references below the configured
// protected local credential root. Public cert/CA files need not be
// secret; token and private key sources must be private. All per-instance
// copies have the dedicated service group's read access only.
func frpInstanceFiles(identity nativeInstanceIdentity, config []byte, refs map[string]string, credentials string, uid uint32) (map[string][]byte, error) {
	if err := ownedDirBy(credentials, uid); err != nil {
		return nil, err
	}
	material := make(map[string][]byte, len(refs))
	for name, ref := range refs {
		if !protocol.ValidID(ref) {
			return nil, errors.New("invalid local FRP material reference")
		}
		switch name {
		case "token", "tls.key", "tls.crt", "ca.crt":
		default:
			return nil, errors.New("unexpected FRP material type")
		}
		b, err := regularOwnedBy(filepath.Join(credentials, ref), name == "token" || name == "tls.key", uid)
		if err != nil {
			return nil, errors.New("local FRP material unavailable or untrusted")
		}
		if len(bytes.TrimSpace(b)) == 0 {
			return nil, errors.New("empty local FRP material")
		}
		material[name] = b
	}
	m := identity.marker(config, material)
	mark, err := json.Marshal(m)
	if err != nil {
		return nil, err
	}
	files := make(map[string][]byte, len(material)+2)
	for name, b := range material {
		files[name] = b
	}
	files["config.json"] = config
	files["owner.json"] = mark
	return files, nil
}

func inspectFRPFiles(identity nativeInstanceIdentity, config []byte, dir string, uid uint32, layout nativeFileLayout) (*nativeInstanceMarker, error) {
	m, err := readNativeInstance(identity, dir, uid, layout)
	if err != nil || m == nil {
		return m, err
	}
	if m.Config != protocol.Digest(config) {
		return nil, ErrForeign
	}
	return m, nil
}

// Test and production publication use the same protected snapshot and
// durable ownership logic. UID/GID vary only for disposable test fixtures.
func publishFRPFiles(identity nativeInstanceIdentity, config []byte, refs map[string]string, credentials, dir string, uid, gid, engineGID int) error {
	files, err := frpInstanceFiles(identity, config, refs, credentials, uint32(uid))
	if err != nil {
		return err
	}
	return publishNativeInstance(dir, uid, gid, engineGID, files)
}

func beginFRPRemoval(m nativeInstanceMarker, dir string, uid uint32, layout nativeFileLayout) error {
	raw, err := json.Marshal(m)
	if err != nil {
		return err
	}
	return beginNativeRemoval(dir, raw, uid, layout)
}

func finishFRPRemoval(identity nativeInstanceIdentity, dir string, uid uint32, layout nativeFileLayout) error {
	return finishNativeRemoval(identity, dir, uid, layout, os.Remove, syncDir)
}
