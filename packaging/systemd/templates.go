// Package systemd contains the same native service definitions shipped in
// the release bundle and consumed by local engine preparation.
package systemd

import (
	"embed"
	"errors"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
)

//go:embed nodrix-backhaul@.service nodrix-frp-client@.service nodrix-frp-server@.service
var templates embed.FS

// systemdWord quotes one literal unit-file argument. Percent specifiers
// are escaped by the caller; the sole generated %i is intentional.
// Native systemd, not a shell, interprets the resulting command.
func systemdWord(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, c := range []byte(s) {
		switch {
		case c == '\\' || c == '"':
			b.WriteByte('\\')
			b.WriteByte(c)
		case c < 32 || c == 127:
			fmt.Fprintf(&b, "\\x%02x", c)
		default:
			b.WriteByte(c)
		}
	}
	b.WriteByte('"')
	return b.String()
}

func literalSpecifier(s string) string { return strings.ReplaceAll(s, "%", "%%") }

// NativeEngineTemplate derives a selected role-specific unit from the
// canonical shipped template, changing only its executable, instance
// root and existing unprivileged service account. It never selects a
// version, creates an account or starts an instance.
func NativeEngineTemplate(component, binary, root string, uid, gid int) ([]byte, error) {
	if !filepath.IsAbs(binary) || !filepath.IsAbs(root) ||
		strings.ContainsRune(binary, 0) || strings.ContainsRune(root, 0) || uid <= 0 || gid <= 0 {
		return nil, errors.New("select absolute native executable, instance root and unprivileged service identity")
	}
	var file, config, canonicalRoot, canonicalBinary, account string
	switch component {
	case "backhaul":
		file, config, canonicalRoot, canonicalBinary, account = "nodrix-backhaul@.service", "config.toml", "/var/lib/nodrix/backhaul", "/usr/local/bin/backhaul", "nodrix-backhaul"
	case "frps":
		file, config, canonicalRoot, canonicalBinary, account = "nodrix-frp-server@.service", "config.json", "/var/lib/nodrix/frp/server", "/usr/local/bin/frps", "nodrix-frp-server"
	case "frpc":
		file, config, canonicalRoot, canonicalBinary, account = "nodrix-frp-client@.service", "config.json", "/var/lib/nodrix/frp/client", "/usr/local/bin/frpc", "nodrix-frp-client"
	default:
		return nil, errors.New("selected component has no native service template")
	}
	raw, err := templates.ReadFile(file)
	if err != nil {
		return nil, err
	}
	text := string(raw)
	instance := literalSpecifier(filepath.Clean(root))
	if instance != "/" {
		instance += "/"
	}
	instance += "%i/"
	// ':' disables environment expansion, including literal dollars in
	// configured paths. Unit specifier expansion remains enabled.
	changes := [][2]string{
		{"User=" + account + "\n", "User=" + strconv.Itoa(uid) + "\n"},
		{"Group=" + account + "\n", "Group=" + strconv.Itoa(gid) + "\n"},
		{"ExecStart=" + canonicalBinary + " -c " + canonicalRoot + "/%i/" + config + "\n",
			"ExecStart=" + systemdWord(":"+literalSpecifier(binary)) + " -c " + systemdWord(instance+config) + "\n"},
	}
	if component == "backhaul" {
		changes = append(changes, [2]string{
			"ReadWritePaths=-" + canonicalRoot + "/%i/backhaul.json\n",
			"ReadWritePaths=" + systemdWord("-"+instance+"backhaul.json") + "\n",
		})
	}
	for _, change := range changes {
		if strings.Count(text, change[0]) != 1 {
			return nil, errors.New("canonical native template changed; reconcile its typed invocation binding")
		}
		text = strings.Replace(text, change[0], change[1], 1)
	}
	return []byte(text), nil
}
