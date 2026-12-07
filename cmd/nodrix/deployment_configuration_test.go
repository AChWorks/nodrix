package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/deployment"
)

func TestConfigurationPreparation(t *testing.T) {
	f := newInstallFixture(t)
	dir := filepath.Join(f.dir, "configuration")
	ctx := context.Background()
	result, err := prepareLocalConfiguration(ctx, deployment.AgentRole, "local-only", f.rawConfig, dir)
	if err != nil || result.State != "configuration_published" || result.Identity != installIdentity(f.rawConfig) || result.Prerequisites == nil {
		t.Fatal("local configuration preparation failed", err)
	}
	info, err := os.Stat(result.Path)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("configuration is not private", err)
	}
	data, err := os.ReadFile(result.Path)
	if err != nil || !bytes.Equal(data, f.rawConfig) {
		t.Fatal("configuration changed", err)
	}
	if findInstallCheck(t, result.Prerequisites.Checks, "journal").State != "not_initialized" || len(result.Prerequisites.Adapters) != 0 {
		t.Fatal("unexpected prerequisites")
	}
	if _, err = prepareLocalConfiguration(ctx, deployment.AgentRole, "local-only", f.rawConfig, dir); err == nil {
		t.Fatal("existing config overwritten")
	}
	for _, bad := range []struct {
		mode string
		raw  []byte
	}{
		{"enrolled", f.rawConfig}, {"identity-template", f.rawConfig}, {"local-only", []byte("null")}, {"local-only", append(bytes.Clone(f.rawConfig), []byte("{}")...)},
	} {
		dest := filepath.Join(f.dir, "invalid")
		if _, err = prepareLocalConfiguration(ctx, deployment.AgentRole, bad.mode, bad.raw, dest); err == nil {
			t.Fatal("invalid selection accepted", bad.mode)
		}
		f.absent(dest)
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	dest := filepath.Join(f.dir, "canceled")
	if _, err = prepareLocalConfiguration(canceled, deployment.AgentRole, "local-only", f.rawConfig, dest); err == nil {
		t.Fatal("canceled publication accepted")
	}
	f.absent(dest, filepath.Join(f.dir, "journal"), filepath.Join(f.dir, "agent.sock"), f.input.Store)
}

func TestOperatorConfigurationGuide(t *testing.T) {
	for _, lang := range []string{"en", "fa"} {
		dir := t.TempDir()
		destination := filepath.Join(dir, "new")
		socket := filepath.Join(dir, "agent.sock")
		journal := filepath.Join(dir, "journal")
		// invalid mode and request budget re-prompt; cancellation creates no state.
		prefix := strings.Join([]string{"agent", "bad-mode", "local-only", "fixture-epoch", socket, "0", "1048576", "fixture-node", journal, "", "1s", "no", "", destination}, "\n") + "\n"
		var out bytes.Buffer
		c := operatorConsole{ctx: context.Background(), in: bufio.NewReader(strings.NewReader(prefix + "no\n")), out: &out, lang: lang}
		if err := c.createConfiguration(); !errors.Is(err, errConsoleBack) {
			t.Fatal("cancel failed", err)
		}
		if _, err := os.Lstat(destination); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("canceled config published")
		}
		out.Reset()
		c.in = bufio.NewReader(strings.NewReader(prefix + "yes\n"))
		if err := c.createConfiguration(); err != nil {
			t.Fatal("guide failed", err)
		}
		raw, err := os.ReadFile(filepath.Join(destination, "agent.json"))
		var a agentConfig
		if err != nil || decodeConfig(bytes.NewReader(raw), &a) != nil || a.Node != "fixture-node" || a.ControllerURL != "" || a.Journal != journal || a.Socket != socket {
			t.Fatal("wrong prepared configuration", err)
		}
		if !strings.Contains(out.String(), "configuration_published") {
			t.Fatal("publication not reported")
		}
	}
	fields := map[string]any{"dsn": "private"}
	if err := mergeConfigurationSections(fields, []byte(`{"DSN":"replacement"}`)); err == nil {
		t.Fatal("case-insensitive override accepted")
	}
	if err := mergeConfigurationSections(fields, []byte(`{"telemetry_retention":null}`)); err != nil {
		t.Fatal(err)
	}
}

func TestConfigurationIdentityTemplate(t *testing.T) {
	dir := t.TempDir()
	raw := []byte(fmt.Sprintf(`{"node":"fixture-node","epoch":"fixture-epoch","socket":%q,"journal":%q,"controller_url":"https://controller.example.invalid:7443","tls":{"ca":%q},"request_bytes":10000,"request_timeout":"1s","effect_timeout":"1s","poll_interval":"1s","parallelism":1}`, filepath.Join(dir, "agent.sock"), filepath.Join(dir, "journal"), filepath.Join(dir, "ca.pem")))
	result, err := prepareLocalConfiguration(context.Background(), deployment.AgentRole, "identity-template", raw, filepath.Join(dir, "prepared"))
	if err != nil || result.State != "identity_template_published" || result.Prerequisites != nil || filepath.Base(result.Path) != "agent-template.json" {
		t.Fatal("template preparation", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "prepared", "node.key")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("template generated identity unexpectedly")
	}
}

func TestNativePreparedAgentRuntime(t *testing.T) {
	root, bin := os.Getenv("NODRIX_OPS_FIXTURE"), os.Getenv("NODRIX_OPS_BIN")
	if root == "" || bin == "" {
		t.Skip("requires private runtime fixture and selected executable")
	}
	if !filepath.IsAbs(root) || !strings.HasPrefix(filepath.Base(root), "nodrix-ops-") || bin != filepath.Join(root, "nodrix") {
		t.Fatal("select private fixture")
	}
	dir := filepath.Join(root, "prepared-agent")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	socket, journal := filepath.Join(dir, "agent.sock"), filepath.Join(dir, "journal")
	raw := []byte(fmt.Sprintf(`{"node":"fixture-node","epoch":"fixture-epoch","socket":%q,"journal":%q,"effect_timeout":"1s","request_bytes":1048576}`, socket, journal))
	source, plan := filepath.Join(dir, "source.json"), filepath.Join(dir, "plan.json")
	if err := os.WriteFile(source, raw, 0600); err != nil {
		t.Fatal(err)
	}
	p := localConfigurationPlan{Role: deployment.AgentRole, Mode: "local-only", Source: source, Directory: filepath.Join(dir, "configuration")}
	data, _ := json.Marshal(p)
	if err := os.WriteFile(plan, data, 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, bin, "deployment-local", "-plan", plan, "-action", "configuration-prepare").Output()
	var result localConfigurationResult
	if err != nil || json.Unmarshal(out, &result) != nil || result.State != "configuration_published" {
		t.Fatal("candidate preparation failed", err)
	}
	if _, err = os.Stat(journal); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("preparation initialized journal")
	}
	run := exec.CommandContext(ctx, bin, "agent", "-config", result.Path)
	log, err := os.Create(filepath.Join(dir, "runtime.log"))
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	run.Stdout, run.Stderr = log, log
	if err = run.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = run.Process.Signal(os.Interrupt); _ = run.Wait() }()
	for ctx.Err() == nil {
		conn, e := net.DialTimeout("unix", socket, 100*time.Millisecond)
		if e == nil {
			conn.Close()
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	if ctx.Err() != nil {
		t.Fatal("Agent socket not ready")
	}
	b, err := os.ReadFile(filepath.Join(dir, "runtime.log"))
	if err != nil || !bytes.Contains(b, []byte("local-only operation configured")) {
		t.Fatal("local-only readiness not observed")
	}
	if _, err = os.Stat(journal); err != nil {
		t.Fatal("Agent did not initialize journal", err)
	}
	t.Log("PREPARED_AGENT_RUNTIME_PASS actual candidate private configuration publication and local-only Agent startup, no remote enrollment")
}
