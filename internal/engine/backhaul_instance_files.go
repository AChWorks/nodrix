package engine

import (
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/AChWorks/nodrix/internal/certificates"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// Legacy TCP and other non-TLS instances keep their exact file layout.
// The TLS server has an immutable owned snapshot, like native FRP.
const backhaulUsageName = "backhaul.json"

func backhaulLayout(v protocol.Resource, group uint32) nativeFileLayout {
	layout := backhaulFileLayout
	if v.Backhaul == nil {
		return layout
	}
	if v.Backhaul.TLS != nil {
		layout.Materials = []string{"tls.crt", "tls.key"}
		layout.Group = &group
	}
	if v.Backhaul.HasUsageFile() {
		layout.Mutable = []string{backhaulUsageName}
		layout.Group = &group
	}
	return layout
}

func (b Backhaul) layout(v protocol.Resource) nativeFileLayout {
	return backhaulLayout(v, uint32(b.EngineGID))
}

// Resolve protected references at publication time only. Readback, repair,
// rebind and removal use the exact owned native snapshot, never a later
// credential source or arbitrary path contained in the public resource.
func backhaulInstanceFiles(identity nativeInstanceIdentity, v protocol.Resource, credentials, dir string, uid uint32, certificateStore string) (map[string][]byte, error) {
	if err := v.Validate(); err != nil {
		return nil, err
	}
	if v.Backhaul == nil || v.Engine != "backhaul" {
		return nil, errors.New("Backhaul resource required")
	}
	if err := ownedDirBy(credentials, uid); err != nil {
		return nil, err
	}
	secret, err := regularOwnedBy(filepath.Join(credentials, v.Backhaul.Credential), true, uid)
	if err != nil {
		return nil, fmt.Errorf("local Backhaul credential unavailable: %w", err)
	}
	data, err := renderBackhaul(v, strings.TrimSpace(string(secret)), dir)
	if err != nil {
		return nil, err
	}
	material := map[string][]byte{}
	if tls := v.Backhaul.TLS; tls != nil {
		if certificates.Selected(certificateStore, tls.Certificate, tls.Key) {
			cert, key, _, err := certificates.Load(certificateStore, tls.Certificate, uid)
			if err != nil {
				return nil, fmt.Errorf("selected shared TLS generation unavailable: %w", err)
			}
			material["tls.crt"], material["tls.key"] = cert, key
		} else {
			for name, ref := range map[string]string{"tls.crt": tls.Certificate, "tls.key": tls.Key} {
				raw, e := regularOwnedBy(filepath.Join(credentials, ref), name == "tls.key", uid)
				if e != nil {
					return nil, fmt.Errorf("local Backhaul %s material unavailable or untrusted: %w", name, e)
				}
				material[name] = raw
			}
		}
	}
	mark, err := json.Marshal(identity.marker(data, material))
	if err != nil {
		return nil, err
	}
	files := make(map[string][]byte, len(material)+2)
	for name, raw := range material {
		files[name] = raw
	}
	files["config.toml"], files["owner.json"] = data, mark
	if v.Backhaul.HasUsageFile() {
		// Backhaul updates this existing file in place. Keep it outside
		// the immutable material digests; the root-owned parent prevents
		// the engine from replacing it with another file or symlink.
		files[backhaulUsageName] = []byte("[]")
	}
	return files, nil
}
