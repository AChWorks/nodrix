package evidence

import (
	"encoding/json"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/protocol"
)

func serviceFixture() BackhaulServiceIntent {
	return BackhaulServiceIntent{ID: "service", Revision: 1,
		Server: BackhaulServiceEnd{Node: NodeRef{"a", "epoch"}, Fence: 4, Resource: protocol.Resource{Engine: "backhaul", Instance: "server", Backhaul: &protocol.Backhaul{Role: "server", Transport: "tcp", Tunnel: "192.0.2.1:19000", Entry: "192.0.2.1:19001", Backend: "127.0.0.1:19002", Credential: "fixture"}}},
		Client: BackhaulServiceEnd{Node: NodeRef{"b", "epoch"}, Fence: 5, Resource: protocol.Resource{Engine: "backhaul", Instance: "client", Backhaul: &protocol.Backhaul{Role: "client", Transport: "tcp", Tunnel: "192.0.2.1:19000", Credential: "fixture"}}}}
}
func peerSample(e RuntimeExpectation, socket engine.PeerSocket) ManagedBackhaulEvidence {
	pid := 123
	now := time.Now()
	return ManagedBackhaulEvidence{Node: e.Node, Epoch: e.Epoch, Resource: e.Resource, Fence: &e.Fence, SpecSHA256: e.SpecSHA256, StartedAt: now, ObservedAt: now,
		PeerState: "unmeasured", ServiceState: "unmeasured", Reading: &engine.BackhaulRuntimeReading{Role: e.BackhaulRole, ConfigurationState: "verified", ProcessState: "verified", MainPID: &pid,
			Peers: &engine.BackhaulPeerReading{Source: engine.BackhaulPeerSocketSource, Complete: true, Sockets: []engine.PeerSocket{socket}}}}
}
func TestBackhaulPeerAssessment(t *testing.T) {
	i := serviceFixture()
	scope, err := i.Scope()
	if err != nil {
		t.Fatal(err)
	}
	sock := engine.PeerSocket{Local: netip.MustParseAddrPort("192.0.2.1:19000"), Remote: netip.MustParseAddrPort("192.0.2.2:32100")}
	server := func() ManagedBackhaulEvidence { return peerSample(scope.Server, sock) }
	client := func() ManagedBackhaulEvidence {
		return peerSample(scope.Client, engine.PeerSocket{Local: sock.Remote, Remote: sock.Local})
	}
	for _, tc := range []struct {
		name, state string
		mutate      func(*ManagedBackhaulEvidence, *ManagedBackhaulEvidence)
		matches     int
	}{
		{"reciprocal", "matching_tcp_observations", func(s, c *ManagedBackhaulEvidence) {}, 1},
		{"duplicate", "matching_tcp_observations", func(s, c *ManagedBackhaulEvidence) { s.Reading.Peers.Sockets = append(s.Reading.Peers.Sockets, sock) }, 1},
		{"partial", "matching_tcp_observations", func(s, c *ManagedBackhaulEvidence) { c.Reading.Peers.Complete = false }, 1},
		{"foreign_endpoint", "unknown", func(s, c *ManagedBackhaulEvidence) {
			c.Reading.Peers.Sockets[0].Remote = netip.MustParseAddrPort("192.0.2.9:19000")
		}, 0},
		{"different_socket", "no_matching_tcp_observations", func(s, c *ManagedBackhaulEvidence) {
			c.Reading.Peers.Sockets[0].Local = netip.MustParseAddrPort("192.0.2.2:32101")
		}, 0},
		{"legacy", "unknown", func(s, c *ManagedBackhaulEvidence) { c.Reading.Peers = nil }, 0},
		{"stale_intent", "unknown", func(s, c *ManagedBackhaulEvidence) { c.SpecSHA256 = protocol.Digest([]byte("other")) }, 0},
		{"pending", "unknown", func(s, c *ManagedBackhaulEvidence) { s.Reason = "effect_in_progress" }, 0},
		{"partial_absence", "unknown", func(s, c *ManagedBackhaulEvidence) { c.Reading.Peers.Sockets = nil; c.Reading.Peers.Complete = false }, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, c := server(), client()
			tc.mutate(&s, &c)
			r, err := i.AssessPeers(&s, &c)
			if err != nil || r.State != tc.state || len(r.Matches) != tc.matches || r.HandshakeState != "unmeasured" || r.ContinuityState != "unmeasured" {
				t.Fatal(r, err)
			}
		})
	}
}
func pairedFixture(t *testing.T, i BackhaulServiceIntent) PairedServiceCapture {
	t.Helper()
	scope, err := i.Scope()
	if err != nil {
		t.Fatal(err)
	}
	// Two independently timed endpoint streams, no common wall clock.
	hash := protocol.Digest([]byte("fixture"))
	rec := func(dir string, elapsed int) map[string]any {
		return map[string]any{"type": "receiver", "run": "run-one", "direction": dir, "bytes": 100, "sha256": hash, "elapsed_ns": elapsed}
	}
	stream := func(dir, role string, start, end, elapsed int) map[string]any {
		return map[string]any{"event": "stream_complete", "run": "run-one", "direction": dir, "local_role": role, "local_start_ns": start, "local_end_ns": end, "receiver": rec(dir, elapsed)}
	}
	profile := map[string]any{"bytes": 100, "rate_bps": 800}
	marshal := func(v any) []byte {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	client := marshal(map[string]any{"event": "pair_complete", "run": "run-one", "endpoint": []any{"192.0.2.1", 19001}, "profile": profile, "local_overlap_ns": 80, "streams": []any{stream("forward", "sender", 10, 100, 200), stream("reverse", "receiver", 20, 120, 100)}})
	backend := strings.Join([]string{"systemd lifecycle", string(marshal(map[string]any{"event": "listening", "endpoint": []any{"127.0.0.1", 19002}, "profile": profile})),
		string(marshal(stream("forward", "receiver", 1000, 1200, 200))), string(marshal(stream("reverse", "sender", 1010, 1190, 100)))}, "\n")
	return PairedServiceCapture{Origin: i.Server.Node, BackendNode: i.Client.Node, Scope: scope, AttemptID: "run-one", Entry: netip.MustParseAddrPort("192.0.2.1:19001"), Backend: netip.MustParseAddrPort("127.0.0.1:19002"), CapturedAt: time.Now(), ExitKnown: true, ClientJSON: client, BackendLog: []byte(backend)}
}
func TestPairedServiceAssessment(t *testing.T) {
	i := serviceFixture()
	for _, tc := range []struct {
		name, state string
		mutate      func(*PairedServiceCapture)
	}{
		{"positive", "verified_workload", func(c *PairedServiceCapture) {}},
		{"backend_absent", "failed_attempt", func(c *PairedServiceCapture) {
			c.ExitCode = 1
			c.ClientJSON = []byte(`{"event":"pair_failed","error":"peer closed before complete record/payload"}`)
			c.BackendLog = nil
		}},
		{"failed_without_exit", "unknown", func(c *PairedServiceCapture) { c.ExitKnown = false }},
		{"missing_independent_backend", "unknown", func(c *PairedServiceCapture) { c.BackendLog = nil }},
		{"foreign_origin", "unknown", func(c *PairedServiceCapture) { c.Origin.Node = "other" }},
		{"foreign_scope", "unknown", func(c *PairedServiceCapture) { c.Scope.Revision++ }},
		{"wrong_endpoint", "unknown", func(c *PairedServiceCapture) { c.Entry = netip.MustParseAddrPort("192.0.2.1:19003") }},
		{"duplicate_receiver", "unknown", func(c *PairedServiceCapture) {
			lines := strings.Split(string(c.BackendLog), "\n")
			c.BackendLog = append(c.BackendLog, []byte("\n"+lines[len(lines)-1])...)
		}},
		{"separate_backend_generations", "unknown", func(c *PairedServiceCapture) {
			lines := strings.Split(string(c.BackendLog), "\n")
			c.BackendLog = []byte(strings.Join([]string{lines[0], lines[1], lines[2], lines[1], lines[3]}, "\n"))
		}},
		{"wrong_receiver_digest", "unknown", func(c *PairedServiceCapture) {
			c.BackendLog = []byte(strings.Replace(string(c.BackendLog), protocol.Digest([]byte("fixture")), protocol.Digest([]byte("other")), 1))
		}},
		{"missing_rate", "unknown", func(c *PairedServiceCapture) {
			c.ClientJSON = []byte(strings.Replace(string(c.ClientJSON), `,"rate_bps":800`, "", 1))
		}},
		{"missing_start", "unknown", func(c *PairedServiceCapture) {
			c.ClientJSON = []byte(strings.Replace(string(c.ClientJSON), `,"local_start_ns":10`, "", 1))
		}},
		{"wrong_overlap", "unknown", func(c *PairedServiceCapture) {
			c.ClientJSON = []byte(strings.Replace(string(c.ClientJSON), `"local_overlap_ns":80`, `"local_overlap_ns":81`, 1))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := pairedFixture(t, i)
			tc.mutate(&c)
			r, err := i.AssessPairedService(&c)
			if err != nil || r.State != tc.state || r.ContinuityState != "unmeasured" {
				t.Fatal(r, err)
			}
			if r.State == "verified_workload" {
				if r.Forward == nil || r.Reverse == nil || r.Forward.Bytes != 100 || r.Forward.Receiver != i.Client.Node || r.Reverse.Receiver != i.Server.Node ||
					r.Forward.ReceiverElapsed != 200 || r.Reverse.ReceiverElapsed != 100 || r.Forward.GoodputBPS != 4e9 || r.Reverse.GoodputBPS != 8e9 ||
					r.ClientOverlap != 80 || r.BackendOverlap != 180 || r.OfferedBPS != 800 {
					t.Fatal(r)
				}
			} else if r.Forward != nil || r.Reverse != nil {
				t.Fatal("unverified goodput", r)
			}
		})
	}
}

// Numeric intent equivalence must not turn into equivalence of the managed
// specification digest or acceptance of noncanonical retained tuples.
func TestMappedBackhaulPeerIntent(t *testing.T) {
	i := serviceFixture()
	original, err := i.Scope()
	if err != nil {
		t.Fatal(err)
	}
	i.Client.Resource.Backhaul.Tunnel = "[::ffff:192.0.2.1]:19000"
	scope, err := i.Scope()
	if err != nil || scope.Client.SpecSHA256 == original.Client.SpecSHA256 || scope.Server != original.Server {
		t.Fatal("mapped intent lost exact revision identity", scope, err)
	}
	sock := engine.PeerSocket{Local: netip.MustParseAddrPort("192.0.2.1:19000"), Remote: netip.MustParseAddrPort("192.0.2.2:32100")}
	s := peerSample(scope.Server, sock)
	c := peerSample(scope.Client, engine.PeerSocket{Local: sock.Remote, Remote: sock.Local})
	r, err := i.AssessPeers(&s, &c)
	if err != nil || r.State != "matching_tcp_observations" || len(r.Matches) != 1 || r.Matches[0] != sock {
		t.Fatalf("mapped intent did not match canonical native evidence: %+v %v", r, err)
	}
	c.SpecSHA256 = original.Client.SpecSHA256
	r, err = i.AssessPeers(&s, &c)
	if err != nil || r.State != "unknown" || len(r.Matches) != 0 {
		t.Fatal("equivalent spelling substituted an older exact intent", r, err)
	}
	c.SpecSHA256 = scope.Client.SpecSHA256
	c.Reading.Peers.Sockets[0].Remote = netip.MustParseAddrPort("[::ffff:192.0.2.1]:19000")
	r, err = i.AssessPeers(&s, &c)
	if err != nil || r.State != "unknown" || len(r.Matches) != 0 || r.ClientComplete {
		t.Fatal("noncanonical retained tuple admitted", r, err)
	}
	i.Client.Resource.Backhaul.Tunnel = "[::ffff:192.0.2.9]:19000"
	scope, err = i.Scope()
	if err != nil {
		t.Fatal(err)
	}
	c = peerSample(scope.Client, engine.PeerSocket{Local: sock.Remote, Remote: sock.Local})
	r, err = i.AssessPeers(&s, &c)
	if err != nil || r.State != "unknown" || r.Reason != "control_endpoint_binding_unqualified" || len(r.Matches) != 0 {
		t.Fatal("different mapped destination matched", r, err)
	}
}

func TestMappedBackhaulBackendIntent(t *testing.T) {
	i := serviceFixture()
	old := pairedFixture(t, i)
	i.Server.Resource.Backhaul.Backend = "[::ffff:127.0.0.1]:19002"
	capture := pairedFixture(t, i)
	if capture.Scope.Server.SpecSHA256 == old.Scope.Server.SpecSHA256 || capture.Scope.Client != old.Scope.Client {
		t.Fatal("mapped backend lost exact specification identity")
	}
	r, err := i.AssessPairedService(&capture)
	if err != nil || r.State != "verified_workload" || r.Forward == nil || r.Reverse == nil || r.Forward.Bytes != 100 || r.Reverse.Bytes != 100 {
		t.Fatalf("mapped backend did not match IPv4 receiver capture: %+v %v", r, err)
	}
	r, err = i.AssessPairedService(&old)
	if err != nil || r.State != "unknown" || r.Forward != nil || r.Reverse != nil {
		t.Fatal("old capture substituted for mapped exact scope", r, err)
	}
	for _, target := range []string{"[::ffff:127.0.0.2]:19002", "[::ffff:127.0.0.1]:19003", "[2001:db8::1]:19002", "backend.example:19002"} {
		i.Server.Resource.Backhaul.Backend = target
		c := pairedFixture(t, i)
		r, err := i.AssessPairedService(&c)
		if err != nil || r.State != "unknown" || r.Forward != nil || r.Reverse != nil {
			t.Fatal("different or unresolved backend accepted", target, r, err)
		}
	}
}
