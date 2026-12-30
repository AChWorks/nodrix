package main

import (
	"bytes"
	"context"
	"io"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/artifact"
	"github.com/AChWorks/nodrix/internal/deployment"
	native "github.com/AChWorks/nodrix/packaging/systemd"
)

func TestAgentHostPlan(t *testing.T) {
	t.Setenv("NODRIX_SETUP_READINESS_TIMEOUT", "")
	config := filepath.Join(native.DefaultAgentIdentityDirectory, nodeIdentityConfig)
	raw := []byte(`{"node":"agent-test","epoch":"controller-test","journal":"/var/lib/nodrix-agent/journal.db","socket":"/run/nodrix-agent/api.sock","request_bytes":1048576,"effect_timeout":"60s"}`)
	id := bundleIdentity([]byte("selected release"))
	p, result, unit, err := agentHostPlan(config, "/tmp/source-a", "/tmp/unit-a", raw, id)
	if err != nil {
		t.Fatal(err)
	}
	if p.Activation.Preparation.ReadinessTimeout != 30*time.Second {
		t.Fatal("readiness default")
	}
	t.Setenv("NODRIX_SETUP_READINESS_TIMEOUT", "75s")
	tuned, _, _, e := agentHostPlan(config, "/tmp/source-a", "/tmp/unit-a", raw, id)
	if e != nil || tuned.Activation.Preparation.ReadinessTimeout != 75*time.Second {
		t.Fatal("custom readiness", e)
	}
	for _, invalid := range []string{"never", "-30s", "0s"} {
		t.Setenv("NODRIX_SETUP_READINESS_TIMEOUT", invalid)
		if _, e = setupReadinessTimeout(); e == nil {
			t.Fatal(invalid)
		}
	}
	t.Setenv("NODRIX_SETUP_READINESS_TIMEOUT", "")
	want, err := native.DefaultAgentBootstrapTemplate()
	if err != nil || !bytes.Equal(unit, want) {
		t.Fatal("local and SSH bootstrap default unit diverged")
	}
	if result.State != "not_prepared" || result.Node != "agent-test" || result.Management != "local_only" {
		t.Fatalf("unexpected result: %+v", result)
	}
	if p.Activation.Binding.Role != deployment.AgentRole || p.Activation.Binding.Config != config || p.Artifact != id || p.ExpectedConfiguration != bundleIdentity(raw) || !p.EnableOnBoot || p.Unit.Fragment.Identity != bundleIdentity(unit) {
		t.Fatalf("local plan differs from selected native contracts: %+v", p)
	}
	again, _, _, err := agentHostPlan(config, "/tmp/source-b", "/tmp/unit-b", raw, id)
	if err != nil || again.Activation.Operation != p.Activation.Operation {
		t.Fatal("scratch path changed retry identity")
	}
	remote := bytes.Replace(raw, []byte(`"journal":`), []byte(`"controller_url":"https://controller.example.test:7790","journal":`), 1)
	other, r, _, err := agentHostPlan(config, "/tmp/source-a", "/tmp/unit-a", remote, id)
	if err != nil || r.Management != "controller_contact_unverified" || other.Activation.Operation == p.Activation.Operation {
		t.Fatalf("remote selection or changed intent not distinguished: %+v %v", r, err)
	}
	other, _, _, err = agentHostPlan(config, "/tmp/source-a", "/tmp/unit-a", raw, bundleIdentity([]byte("different release")))
	if err != nil || other.Activation.Operation == p.Activation.Operation {
		t.Fatal("changed release reused operation")
	}
}

func TestAgentHostPlanValidationAndHelp(t *testing.T) {
	id := artifact.Identity{Bytes: 1, SHA256: strings.Repeat("a", 64)}
	for _, raw := range []string{"{}", `{"node":"bad/node","epoch":"epoch","journal":"/journal","socket":"/socket","request_bytes":1,"effect_timeout":"1s"}`, `{"node":"node","epoch":"epoch","journal":"relative","socket":"/socket","request_bytes":1,"effect_timeout":"1s"}`} {
		if _, _, _, err := agentHostPlan("/config", "/binary", "/unit", []byte(raw), id); err == nil {
			t.Fatal("invalid Agent configuration accepted")
		}
	}
	var help bytes.Buffer
	if err := setupCommand(context.Background(), []string{"agent", "-help"}, io.Discard, &help); err != nil || !strings.Contains(help.String(), "-config") || !strings.Contains(help.String(), "-sha256") {
		t.Fatalf("Agent help unavailable: %v %s", err, help.String())
	}
}
