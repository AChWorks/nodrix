package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/AChWorks/nodrix/internal/artifact"
	"github.com/AChWorks/nodrix/internal/deployment"
	"github.com/AChWorks/nodrix/internal/protocol"
)

func TestScheduledDeploymentPlanBindsExactBytesAndConfiguration(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	storePath := filepath.Join(dir, "store")
	if _, err := deployment.CreateVersionStore(ctx, storePath); err != nil {
		t.Fatal(err)
	}
	config := filepath.Join(dir, "agent.json")
	writeConfig := func(node string) {
		t.Helper()
		raw, err := json.Marshal(map[string]string{"node": node, "epoch": "epoch-a", "socket": filepath.Join(dir, "socket"), "journal": filepath.Join(dir, "journal"), "effect_timeout": "1s"})
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(config, raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	writeConfig("node-a")
	p := localDeploymentPlan{Store: storePath, Operation: "schedule-fixture", Binding: deployment.SystemdBinding{
		Role: deployment.AgentRole, Unit: "fixture.service", Config: config, EffectiveUnit: artifact.Identity{Bytes: 7, SHA256: protocol.Digest([]byte("fixture"))},
		UID: uint32(os.Getuid()), GID: uint32(os.Getgid()), Systemctl: "/fixture/systemctl", Busctl: "/fixture/busctl",
	}, Target: artifact.Identity{Bytes: 6, SHA256: protocol.Digest([]byte("target"))}}
	_, _, request, err := bindLocalDeployment(ctx, p)
	if err != nil {
		t.Fatal(err)
	}
	p.ExpectedRequest = &request
	raw, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "plan.json")
	if err = os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	digest := protocol.Digest(raw)
	selected, err := readLocalDeploymentPlan(path, digest)
	if err != nil || selected.ExpectedRequest == nil || *selected.ExpectedRequest != request {
		t.Fatal("scheduled bytes not retained", err)
	}
	if _, _, _, err = bindLocalDeployment(ctx, selected); err != nil {
		t.Fatal(err)
	}
	writeConfig("node-changed")
	if _, _, _, err = bindLocalDeployment(ctx, selected); err == nil {
		t.Fatal("changed config rebound scheduled plan")
	}
	if err = os.WriteFile(path, append(raw, '\n'), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = readLocalDeploymentPlan(path, digest); err == nil {
		t.Fatal("changed scheduled bytes accepted")
	}
}
