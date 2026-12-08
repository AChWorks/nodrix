package engine

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/AChWorks/nodrix/internal/certificates"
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
	Server                 *frpServerConfig
	Client                 *frpClientConfig
	Materials              frpMaterialRefs
	RegistrationCredential string
}

// A reference consumed into native config rather than copied into a second
// file. Never a path on the published instance layout.
const frpRegistrationCredentialRef = "web_credentials"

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
// individually snapshotted into the protected instance. Only native FRP's
// required admin authentication fields are filled in the private publication
// step; the public projection and diagnostics never contain credentials.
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
	if d.RegistrationCredential != "" {
		if d.Server == nil || d.Server.WebServer == nil || d.Server.WebServer.User != "" || d.Server.WebServer.Password != "" {
			return nil, nil, errors.New("FRP registration credentials require an explicit native listener")
		}
		refs[frpRegistrationCredentialRef] = d.RegistrationCredential
	} else if d.Server != nil && d.Server.WebServer != nil {
		return nil, nil, errors.New("FRP native registration listener requires protected credentials")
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
		if name != frpRegistrationCredentialRef {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	return nativeFileLayout{Config: "config.json", Materials: names, Group: &group}
}

// This reads only the fixed typed material references below the configured
// protected local credential root. Public cert/CA files need not be
// secret; token and private key sources must be private. All per-instance
// copies have the dedicated service group's read access only.
func frpInstanceFiles(identity nativeInstanceIdentity, config []byte, refs map[string]string, credentials string, uid uint32, certificateStore string) (map[string][]byte, error) {
	if err := ownedDirBy(credentials, uid); err != nil {
		return nil, err
	}
	material := make(map[string][]byte, len(refs))
	shared := certificates.Selected(certificateStore, refs["tls.crt"], refs["tls.key"])
	if shared {
		cert, key, _, err := certificates.Load(certificateStore, refs["tls.crt"], uid)
		if err != nil {
			return nil, errors.New("selected shared FRP TLS generation unavailable: " + err.Error())
		}
		material["tls.crt"], material["tls.key"] = cert, key
	}
	for name, ref := range refs {
		if shared && (name == "tls.crt" || name == "tls.key") {
			continue
		}
		if !protocol.ValidID(ref) {
			return nil, errors.New("invalid local FRP material reference")
		}
		switch name {
		case "token", "tls.key", "tls.crt", "ca.crt", frpRegistrationCredentialRef:
		default:
			return nil, errors.New("unexpected FRP material type")
		}
		b, err := regularOwnedBy(filepath.Join(credentials, ref), name == "token" || name == "tls.key" || name == frpRegistrationCredentialRef, uid)
		if err != nil {
			return nil, errors.New("local FRP material unavailable or untrusted")
		}
		if len(bytes.TrimSpace(b)) == 0 {
			return nil, errors.New("empty local FRP material")
		}
		if name == frpRegistrationCredentialRef {
			config, err = materializeFRPRegistration(config, b)
			if err != nil {
				return nil, err
			}
			continue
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
	var expected struct {
		WebServer *frpWebServerConfig `json:"webServer"`
	}
	if json.Unmarshal(config, &expected) != nil {
		return nil, ErrForeign
	}
	if expected.WebServer != nil {
		if _, err := readFRPRegistrationConfig(*m, config, dir, uid, layout); err != nil {
			return nil, err
		}
	} else if m.Config != protocol.Digest(config) && !matchesRetainedFRPClientDefault(config, m.Config) {
		return nil, ErrForeign
	}
	return m, nil
}

// Earlier FRP rendering materialized false for an omitted client setting.
// The existing marker already binds the exact Resource, binary, unit and
// every owned file. Accept only that single historical byte projection of
// the SAME canonical omitted intent. Do not rewrite the snapshot, broaden
// explicit choices, accept arbitrary JSON, or fall back for a new instance.
// This also preserves the original bytes through artifact rebind and
// certificate-only replacement, whose marker transitions retain Config.
func matchesRetainedFRPClientDefault(expected []byte, digest string) bool {
	var c frpClientConfig
	if json.Unmarshal(expected, &c) != nil || c.LoginFailExit != nil {
		return false
	}
	canonical, err := renderFRPClient(c)
	if err != nil || !bytes.Equal(canonical, expected) {
		return false
	}
	retry := false
	c.LoginFailExit = &retry
	legacy, err := renderFRPClient(c)
	return err == nil && protocol.Digest(legacy) == digest
}

type frpWebCredentials struct {
	User     string `json:"user"`
	Password string `json:"password"`
}

func (c frpWebCredentials) valid() bool {
	return c.User != "" && c.Password != "" && !strings.Contains(c.User, ":") && utf8.ValidString(c.User) && utf8.ValidString(c.Password)
}

func materializeFRPRegistration(raw, credentials []byte) ([]byte, error) {
	var cfg frpServerConfig
	var c frpWebCredentials
	if json.Unmarshal(raw, &cfg) != nil || cfg.WebServer == nil || cfg.WebServer.User != "" || cfg.WebServer.Password != "" ||
		json.Unmarshal(credentials, &c) != nil || !c.valid() {
		return nil, errors.New("invalid protected FRP registration material")
	}
	cfg.WebServer.User, cfg.WebServer.Password = c.User, c.Password
	return renderFRPServer(cfg)
}

// The original provisioner material may be gone. Verify the native config
// against the exact owned snapshot digest AND the canonical nonsecret
// resource projection. Never use a supplied credential to inspect old state.
func readFRPRegistrationConfig(m nativeInstanceMarker, expected []byte, dir string, uid uint32, layout nativeFileLayout) (frpWebServerConfig, error) {
	var empty frpWebServerConfig
	raw, err := readNativeOwnedFile(filepath.Join(dir, layout.Config), false, uid, layout.Group)
	if err != nil || protocol.Digest(raw) != m.Config {
		return empty, ErrForeign
	}
	var cfg frpServerConfig
	if json.Unmarshal(raw, &cfg) != nil || cfg.WebServer == nil {
		return empty, ErrForeign
	}
	actual := *cfg.WebServer
	if !(frpWebCredentials{actual.User, actual.Password}).valid() {
		return empty, ErrForeign
	}
	// Exact native bytes are independently bound by the marker; ensure no
	// additional unknown configuration survives canonical comparison.
	canonical, err := renderFRPServer(cfg)
	if err != nil || !bytes.Equal(canonical, raw) {
		return empty, ErrForeign
	}
	cfg.WebServer.User, cfg.WebServer.Password = "", ""
	projection, err := renderFRPServer(cfg)
	if err != nil || !bytes.Equal(projection, expected) {
		return empty, ErrForeign
	}
	return actual, nil
}

// Test and production publication use the same protected snapshot and
// durable ownership logic. UID/GID vary only for disposable test fixtures.
func publishFRPFiles(identity nativeInstanceIdentity, config []byte, refs map[string]string, credentials, dir string, uid, gid, engineGID int, certificateStore string) error {
	files, err := frpInstanceFiles(identity, config, refs, credentials, uint32(uid), certificateStore)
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
