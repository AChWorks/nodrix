package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestManagementOnlyAgentStarts(t *testing.T) {
	for _, name := range []string{"disabled", "enabled", "retry"} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			socket := filepath.Join(dir, "s")
			journal := filepath.Join(dir, "journal.db")
			spoolPath := journal + ".telemetry"
			path := filepath.Join(dir, "agent.json")
			conf := map[string]any{
				"node": "management-only", "epoch": "test-epoch", "journal": journal,
				"socket": socket, "request_bytes": 65536, "effect_timeout": "1s",
			}
			if name != "disabled" {
				conf["telemetry"] = map[string]any{"sample_delay": "20ms", "sample_timeout": "1s", "buffer_bytes": 4096}
			}
			if name == "retry" {
				// A foreign path blocks telemetry initialization only.
				if err := os.Mkdir(spoolPath, 0700); err != nil {
					t.Fatal(err)
				}
			}
			raw, err := json.Marshal(conf)
			if err != nil {
				t.Fatal(err)
			}
			if err = os.WriteFile(path, raw, 0600); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan error, 1)
			go func(result chan<- error) { result <- runAgent(ctx, path) }(done)
			// Always join the worker before its fixture directory is removed.
			defer func() {
				cancel()
				if done == nil {
					return
				}
				select {
				case err := <-done:
					if err != nil {
						t.Error(err)
					}
				case <-time.After(5 * time.Second):
					t.Error("agent did not stop")
				}
			}()
			deadline := time.NewTimer(5 * time.Second)
			defer deadline.Stop()
			for {
				conn, err := net.DialTimeout("unix", socket, 50*time.Millisecond)
				if err == nil {
					conn.Close()
					break
				}
				select {
				case err := <-done:
					done = nil
					t.Fatalf("agent stopped before serving: %v", err)
				case <-deadline.C:
					t.Fatal("management-only agent did not start")
				case <-time.After(10 * time.Millisecond):
				}
			}
			if name == "disabled" {
				if _, err = os.Stat(spoolPath); !os.IsNotExist(err) {
					t.Fatalf("omitted telemetry created spool: %v", err)
				}
				return
			}
			if name == "retry" {
				// Remove only the test-owned empty directory, leaving Agent running.
				if err = os.Remove(spoolPath); err != nil {
					t.Fatal(err)
				}
			}
			u := url.URL{Scheme: "file", Path: spoolPath, RawQuery: "mode=ro"}
			for {
				db, err := sql.Open("sqlite", u.String())
				var node, epoch, stream string
				if err == nil {
					err = db.QueryRow("SELECT node,epoch,stream FROM telemetry_identity").Scan(&node, &epoch, &stream)
					db.Close()
				}
				if err == nil && node == "management-only" && epoch == "test-epoch" && stream != "" {
					break
				}
				select {
				case <-deadline.C:
					t.Fatal("telemetry worker did not recover/init", err)
				case <-time.After(10 * time.Millisecond):
				}
			}
		})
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
