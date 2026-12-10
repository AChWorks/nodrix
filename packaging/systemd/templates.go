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

//go:embed nodrix-controller.service nodrix-agent.service nodrix-backhaul@.service nodrix-frp-client@.service nodrix-frp-server@.service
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

// DefaultAgentIdentityDirectory is separate from the systemd-owned journal
// and socket directories. It can be prepared before the first service start.
const DefaultAgentIdentityDirectory = "/var/lib/nodrix-agent-identity"

// DefaultAgentBootstrapTemplate derives the ordinary fresh, root-operated
// Agent service from the shipped unit. No separate local-operator group is
// needed for a root-only installation; existing selected custom profiles
// keep their own native accounts, grants and unit definitions.
func DefaultAgentBootstrapTemplate() ([]byte, error) {
	raw, err := templates.ReadFile("nodrix-agent.service")
	if err != nil {
		return nil, err
	}
	text := string(raw)
	changes := [][2]string{
		{"Group=nodrix-local\n", "Group=0\n"},
		{"RuntimeDirectoryMode=0750\n", "RuntimeDirectoryMode=0750\nStateDirectory=nodrix-agent\nStateDirectoryMode=0700\n"},
		{" -config /etc/nodrix/agent.json\n", " -config " + DefaultAgentIdentityDirectory + "/agent.json\n"},
	}
	for _, change := range changes {
		if strings.Count(text, change[0]) != 1 {
			return nil, errors.New("canonical Agent unit changed; reconcile the bootstrap binding")
		}
		text = strings.Replace(text, change[0], change[1], 1)
	}
	return []byte(text), nil
}

// AgentBootstrapTemplate uses the same ordinary native bootstrap unit for
// locally selected configurations. The default selection keeps exactly the
// bytes used by SSH-assisted installation.
func AgentBootstrapTemplate(config string) ([]byte, error) {
	if !filepath.IsAbs(config) || strings.ContainsRune(config, 0) {
		return nil, errors.New("select an absolute Agent configuration")
	}
	raw, err := DefaultAgentBootstrapTemplate()
	if err != nil || config == filepath.Join(DefaultAgentIdentityDirectory, "agent.json") {
		return raw, err
	}
	old := "ExecStart=/usr/local/libexec/nodrix/agent/nodrix agent -config " + DefaultAgentIdentityDirectory + "/agent.json\n"
	text := string(raw)
	if strings.Count(text, old) != 1 {
		return nil, errors.New("canonical Agent unit changed; reconcile the bootstrap binding")
	}
	args := []string{":/usr/local/libexec/nodrix/agent/nodrix", "agent", "-config", literalSpecifier(config)}
	for i := range args {
		args[i] = systemdWord(args[i])
	}
	return []byte(strings.Replace(text, old, "ExecStart="+strings.Join(args, " ")+"\n", 1)), nil
}

// ControllerBootstrapTemplate binds the shipped Controller unit to the
// selected standard local instance, account and panel configuration.
// The same native lifecycle admits and activates the resulting bytes.
func ControllerBootstrapTemplate(instance, store string, uid, gid uint32, bindLowPort bool) ([]byte, error) {
	if instance == "" || filepath.Base(instance) != instance || strings.ContainsAny(instance, " \t\r\n/%\\$") || !filepath.IsAbs(store) || uid == 0 || gid == 0 {
		return nil, errors.New("select ordinary Controller instance, store and unprivileged account")
	}
	raw, err := templates.ReadFile("nodrix-controller.service")
	if err != nil {
		return nil, err
	}
	text := string(raw)
	state := filepath.Join("/var/lib", instance)
	args := []string{":" + literalSpecifier(filepath.Join(store, "controller", "nodrix")), "controller", "-config", literalSpecifier(filepath.Join(state, "configuration", "controller.json")), "-panel-config", literalSpecifier(filepath.Join(state, "panel.json"))}
	for i := range args {
		args[i] = systemdWord(args[i])
	}
	changes := [][2]string{
		{"User=nodrix-controller\n", "User=" + strconv.FormatUint(uint64(uid), 10) + "\n"},
		{"Group=nodrix-controller\n", "Group=" + strconv.FormatUint(uint64(gid), 10) + "\n"},
		{"RuntimeDirectory=nodrix-controller\n", "RuntimeDirectory=" + instance + "\n"},
		{"StateDirectory=nodrix-controller\n", "StateDirectory=" + instance + "\n"},
		{"ExecStart=/usr/local/libexec/nodrix/controller/nodrix controller -config /etc/nodrix/controller.json\n", "ExecStart=" + strings.Join(args, " ") + "\n"},
	}
	if bindLowPort {
		// Grant only the native capability required for the selected
		// privileged native listener bind, not root service execution.
		changes = append(changes, [2]string{"NoNewPrivileges=true\n", "NoNewPrivileges=true\nCapabilityBoundingSet=CAP_NET_BIND_SERVICE\nAmbientCapabilities=CAP_NET_BIND_SERVICE\n"})
	}
	for _, change := range changes {
		if strings.Count(text, change[0]) != 1 {
			return nil, errors.New("canonical Controller unit changed; reconcile the bootstrap binding")
		}
		text = strings.Replace(text, change[0], change[1], 1)
	}
	return []byte(text), nil
}
