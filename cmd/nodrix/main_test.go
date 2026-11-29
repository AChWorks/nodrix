package main

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestManagementOnlyAgentStarts(t *testing.T) {
	dir := t.TempDir()
	socket := filepath.Join(dir, "control.sock")
	path := filepath.Join(dir, "agent.json")
	raw, err := json.Marshal(map[string]any{
		"node": "management-only", "epoch": "test-epoch", "journal": filepath.Join(dir, "journal.db"),
		"socket": socket, "request_bytes": 65536, "effect_timeout": "1s",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- runAgent(ctx, path) }()
	deadline := time.NewTimer(5 * time.Second)
	defer deadline.Stop()
	for {
		conn, err := net.DialTimeout("unix", socket, 50*time.Millisecond)
		if err == nil {
			conn.Close()
			break
		}
		select {
		case err = <-done:
			t.Fatalf("agent stopped before serving: %v", err)
		case <-deadline.C:
			t.Fatal("management-only agent did not start")
		case <-time.After(10 * time.Millisecond):
		}
	}
	cancel()
	select {
	case err = <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-deadline.C:
		t.Fatal("management-only agent did not stop")
	}
}

func TestRegistryOnlyRequiresActualDependencies(t *testing.T) {
	r, err := agentRegistry(agentConfig{})
	if err != nil || len(r.Configured()) != 0 || r.Configured() == nil {
		t.Fatal("empty registry should be available", r, err)
	}
	r, err = agentRegistry(agentConfig{LogicalAddressIP: "/opt/installed/bin/ip"})
	if err != nil || len(r.Configured()) != 1 || r.Configured()[0] != "address" {
		t.Fatal("operator-selected executable path was not retained", r, err)
	}
	if _, err = agentRegistry(agentConfig{RouteBindings: true}); err == nil {
		t.Fatal("route adapter has a real STL dependency")
	}
}
