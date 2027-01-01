package agent

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/AChWorks/nodrix/internal/artifact"
	"github.com/AChWorks/nodrix/internal/protocol"
)

func TestRuntimeReportNegotiationAndSingleObservation(t *testing.T) {
	ctx := context.Background()
	calls := 0
	s := &Syncer{j: &Journal{node: "test"}, c: SyncConfig{ObserveRuntime: func(context.Context) (protocol.AgentRuntimeIdentity, error) {
		calls++
		if calls == 1 {
			return protocol.AgentRuntimeIdentity{}, errors.New("fixture unavailable")
		}
		return protocol.AgentRuntimeIdentity{Artifact: artifact.Identity{Bytes: 42, SHA256: protocol.Digest([]byte("artifact"))}, OS: "linux", Arch: "amd64", PID: 5, BootID: "test-boot", StartTicks: "1"}, nil
	}}}
	if s.runtimeReport(ctx) != nil || calls != 0 {
		t.Fatal("unadvertised peer received observation")
	}
	s.peerAgentRuntime = true
	if s.runtimeReport(ctx) != nil || calls != 1 {
		t.Fatal("unknown observation not isolated")
	}
	got := s.runtimeReport(ctx)
	if got == nil || calls != 2 {
		t.Fatal(got, calls)
	}
	if got.IPerf3Available != nil {
		t.Fatal("unnegotiated tool report")
	}
	// Check every contact, independently of the cached executable hash.
	s.peerPathToolReport = true
	dir := t.TempDir()
	t.Setenv("PATH", dir)
	check := func(want bool) {
		t.Helper()
		r := s.runtimeReport(ctx)
		if r == nil || r.IPerf3Available == nil || *r.IPerf3Available != want || calls != 2 {
			t.Fatalf("wrong executable status, want %t", want)
		}
	}
	check(false)
	path := filepath.Join(dir, "iperf3")
	marker := filepath.Join(dir, "invoked")
	if err := os.WriteFile(path, []byte("#!/bin/sh\n: > \"$NODRIX_FIXTURE_MARKER\"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("NODRIX_FIXTURE_MARKER", marker)
	check(false)
	if err := os.Chmod(path, 0700); err != nil {
		t.Fatal(err)
	}
	check(true)
	s.c.PathRunner.IPerf = filepath.Join(dir, "missing")
	check(false)
	s.c.PathRunner.IPerf = "iperf3"
	check(false)
	s.c.PathRunner.IPerf = path
	check(true)
	if _, err := os.Stat(marker); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("tool was invoked", err)
	}
	s.peerPathToolReport = false
	if s.runtimeReport(ctx).IPerf3Available != nil {
		t.Fatal("tool report survived negotiation change")
	}
	s.activeRoute.Store(2)
	s.managementPaths = protocol.ManagementPathSelection{Node: "test", Epoch: "fixture", ControllerURL: "https://controller.example:8443/", Primary: "relay.example:8443", Alternates: []string{"alternate.example:9443", "[::1]:8443"}}
	s.peerManagementPaths = true
	if r := s.runtimeReport(ctx); r == nil || r.Identity != got.Identity || r.ManagementPath != 2 || r.ManagementPaths == nil || r.ManagementPaths.Fingerprint() != s.managementPaths.Fingerprint() || calls != 2 {
		t.Fatal("hash repeated or route stale", r, calls)
	}
	s.peerManagementPaths = false
	if r := s.runtimeReport(ctx); r == nil || r.ManagementPaths != nil || r.ManagementPath != 2 {
		t.Fatal("unnegotiated selection reported", r)
	}
	s.peerAgentRuntime = false
	if s.runtimeReport(ctx) != nil || calls != 2 {
		t.Fatal("legacy peer received report")
	}
}
