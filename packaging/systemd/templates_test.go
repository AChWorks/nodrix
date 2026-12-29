package systemd

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestNativeEngineTemplateUsesShippedRoleDefinition(t *testing.T) {
	for _, c := range []struct{ component, file, config, oldPath, oldAccount string }{
		{"backhaul", "nodrix-backhaul@.service", "config.toml", "/var/lib/nodrix/backhaul", "nodrix-backhaul"},
		{"frps", "nodrix-frp-server@.service", "config.json", "/var/lib/nodrix/frp/server", "nodrix-frp-server"},
		{"frpc", "nodrix-frp-client@.service", "config.json", "/var/lib/nodrix/frp/client", "nodrix-frp-client"},
	} {
		t.Run(c.component, func(t *testing.T) {
			raw, err := NativeEngineTemplate(c.component, "/opt/version dir/$version%a/engine", "/var/lib/instance dir/$literal%N", 65534, 65534)
			if err != nil {
				t.Fatal(err)
			}
			text := string(raw)
			if strings.Count(text, "\nIPAccounting=yes\n") != 1 {
				t.Fatalf("missing per-service IP traffic accounting in %s", c.component)
			}
			want := "ExecStart=\":/opt/version dir/$version%%a/engine\" -c \"/var/lib/instance dir/$literal%%N/%i/" + c.config + "\"\n"
			if !strings.Contains(text, want) || !strings.Contains(text, "User=65534\nGroup=65534\n") {
				t.Fatal(text)
			}
			if strings.Contains(text, "User="+c.oldAccount+"\n") || strings.Contains(text, c.oldPath+"/%i/") {
				t.Fatal("unselected default path/account retained", text)
			}
			base, err := templates.ReadFile(c.file)
			if err != nil {
				t.Fatal(err)
			}
			// No change to the shipped native service behavior outside
			// executable, selected root/account and optional usage file.
			filter := func(b []byte) string {
				var result []string
				for _, line := range strings.Split(string(b), "\n") {
					if strings.HasPrefix(line, "User=") || strings.HasPrefix(line, "Group=") || strings.HasPrefix(line, "ExecStart=") || strings.HasPrefix(line, "ReadWritePaths=") {
						continue
					}
					result = append(result, line)
				}
				return strings.Join(result, "\n")
			}
			if filter(raw) != filter(base) {
				t.Fatal("unexpected change to native service semantics")
			}
			if c.component == "backhaul" && !bytes.Contains(raw, []byte("ReadWritePaths=\"-/var/lib/instance dir/$literal%%N/%i/backhaul.json\"")) {
				t.Fatal(text)
			}
		})
	}
}

func TestNativeEngineTemplateValidationAndQuoting(t *testing.T) {
	for _, c := range []struct {
		component, binary, root string
		uid, gid                int
	}{
		{"stl", "/bin/stl", "/data", 1, 1},
		{"frpc", "engine", "/data", 1, 1},
		{"frps", "/engine", "data", 1, 1},
		{"backhaul", "/engine", "/data", 0, 1},
		{"backhaul", "/engine", "/data", 1, 0},
		{"backhaul", "/a\x00b", "/data", 1, 1},
	} {
		if _, err := NativeEngineTemplate(c.component, c.binary, c.root, c.uid, c.gid); err == nil {
			t.Fatal("accepted invalid native template selection", c)
		}
	}
	raw, err := NativeEngineTemplate("frpc", "/opt/eng\\ine", "/var/lib/a\"b\nExecStart=/bin/false", 123, 456)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(string(raw), "\nExecStart=") != 1 || !strings.Contains(string(raw), `a\"b\x0aExecStart=/bin/false`) || !strings.Contains(string(raw), `eng\\ine`) {
		t.Fatal(string(raw))
	}
}

// Run the real native parser when it is available in the validation
// environment, without contacting a running manager or starting a unit.
func TestNativeEngineTemplateSystemdSyntax(t *testing.T) {
	analyzer, err := exec.LookPath("systemd-analyze")
	if err != nil {
		t.Skip("native systemd analyzer unavailable")
	}
	binary, err := exec.LookPath("true")
	if err != nil {
		t.Skip("native executable fixture unavailable")
	}
	binary, err = filepath.EvalSymlinks(binary)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	for _, component := range []string{"backhaul", "frps", "frpc"} {
		raw, err := NativeEngineTemplate(component, binary, "/var/lib/instance dir/$literal%N", 65534, 65534)
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, "fixture-"+component+"@.service")
		if err := os.WriteFile(path, raw, 0600); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(analyzer, "verify", path)
		output, err := cmd.CombinedOutput()
		if err != nil || bytes.Contains(bytes.ToLower(output), []byte("failed to parse")) || bytes.Contains(bytes.ToLower(output), []byte("invalid")) {
			t.Fatalf("native template parse failed: %v %s", err, output)
		}
	}
}

func TestDefaultAgentBootstrapTemplateSystemdSyntax(t *testing.T) {
	analyzer, err := exec.LookPath("systemd-analyze")
	if err != nil {
		t.Skip("native systemd analyzer unavailable")
	}
	binary, err := exec.LookPath("true")
	if err != nil {
		t.Skip("native executable fixture unavailable")
	}
	binary, err = filepath.EvalSymlinks(binary)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := DefaultAgentBootstrapTemplate()
	if err != nil {
		t.Fatal(err)
	}
	raw = bytes.ReplaceAll(raw, []byte("/usr/local/libexec/nodrix/agent/nodrix"), []byte(binary))
	path := filepath.Join(t.TempDir(), "nodrix-agent.service")
	if err = os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	if output, err := exec.Command(analyzer, "verify", path).CombinedOutput(); err != nil || bytes.Contains(bytes.ToLower(output), []byte("failed to parse")) || bytes.Contains(bytes.ToLower(output), []byte("invalid")) {
		t.Fatalf("native template parse failed: %v %s", err, output)
	}
}

func TestControllerBootstrapTemplateUsesNativeDefinition(t *testing.T) {
	raw, err := ControllerBootstrapTemplate("nodrix-test", "/usr/local/libexec/nodrix-test", 123, 456, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"User=123\n", "Group=456\n", "RuntimeDirectory=nodrix-test\n", "StateDirectory=nodrix-test\n", "ProtectSystem=strict\n", "ProtectHome=true\n", "\"-panel-config\" \"/var/lib/nodrix-test/panel.json\"", "\"-config\" \"/var/lib/nodrix-test/configuration/controller.json\""} {
		if !strings.Contains(string(raw), want) {
			t.Fatalf("missing %q", want)
		}
	}
	if strings.Contains(string(raw), "AmbientCapabilities=") {
		t.Fatal("ordinary high-port install acquired an unnecessary capability")
	}
	low, err := ControllerBootstrapTemplate("nodrix-test", "/usr/local/libexec/nodrix-test", 123, 456, true)
	if err != nil || !strings.Contains(string(low), "AmbientCapabilities=CAP_NET_BIND_SERVICE\n") ||
		!strings.Contains(string(low), "CapabilityBoundingSet=CAP_NET_BIND_SERVICE\n") ||
		!strings.Contains(string(low), "User=123\n") {
		t.Fatalf("selected low-port template: %v %s", err, low)
	}
	if _, err := ControllerBootstrapTemplate("../other", "/opt/nodrix", 123, 456, false); err == nil {
		t.Fatal("invalid native instance accepted")
	}
}

func TestControllerBootstrapTemplateSystemdSyntax(t *testing.T) {
	analyzer, err := exec.LookPath("systemd-analyze")
	if err != nil {
		t.Skip("native systemd analyzer unavailable")
	}
	binary, err := exec.LookPath("true")
	if err != nil {
		t.Skip("native executable fixture unavailable")
	}
	binary, err = filepath.EvalSymlinks(binary)
	if err != nil {
		t.Fatal(err)
	}
	for _, bind := range []bool{false, true} {
		raw, err := ControllerBootstrapTemplate("nodrix-test", "/usr/local/libexec/nodrix-test", 123, 456, bind)
		if err != nil {
			t.Fatal(err)
		}
		raw = bytes.ReplaceAll(raw, []byte("/usr/local/libexec/nodrix-test/controller/nodrix"), []byte(binary))
		path := filepath.Join(t.TempDir(), "nodrix-test.service")
		if err = os.WriteFile(path, raw, 0600); err != nil {
			t.Fatal(err)
		}
		if output, err := exec.Command(analyzer, "verify", path).CombinedOutput(); err != nil || bytes.Contains(bytes.ToLower(output), []byte("failed to parse")) || bytes.Contains(bytes.ToLower(output), []byte("invalid")) {
			t.Fatalf("native template parse (bind=%v): %v %s", bind, err, output)
		}
	}
}

func TestAgentBootstrapTemplateSelectedConfiguration(t *testing.T) {
	config := "/var/lib/selected config/$literal%N/agent.json"
	raw, err := AgentBootstrapTemplate(config)
	if err != nil {
		t.Fatal(err)
	}
	want := `ExecStart=":/usr/local/libexec/nodrix/agent/nodrix" "agent" "-config" "/var/lib/selected config/$literal%%N/agent.json"`
	if !strings.Contains(string(raw), want) || strings.Contains(string(raw), DefaultAgentIdentityDirectory+"/agent.json") {
		t.Fatal("selected configuration was not bound literally")
	}
	if _, err := AgentBootstrapTemplate("relative"); err == nil {
		t.Fatal("relative configuration accepted")
	}
	analyzer, err := exec.LookPath("systemd-analyze")
	if err != nil {
		t.Skip("native systemd analyzer unavailable")
	}
	binary, err := exec.LookPath("true")
	if err != nil {
		t.Skip("native executable fixture unavailable")
	}
	binary, err = filepath.EvalSymlinks(binary)
	if err != nil {
		t.Fatal(err)
	}
	raw = bytes.ReplaceAll(raw, []byte("/usr/local/libexec/nodrix/agent/nodrix"), []byte(binary))
	path := filepath.Join(t.TempDir(), "nodrix-agent.service")
	if err = os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	if output, err := exec.Command(analyzer, "verify", path).CombinedOutput(); err != nil || bytes.Contains(bytes.ToLower(output), []byte("failed to parse")) || bytes.Contains(bytes.ToLower(output), []byte("invalid")) {
		t.Fatalf("native template parse failed: %v %s", err, output)
	}
}
