package agent

import (
	"context"
	"errors"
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
