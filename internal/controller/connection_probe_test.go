package controller

import (
	"encoding/json"
	"testing"

	"github.com/AChWorks/nodrix/internal/protocol"
)

func TestConnectionProbeTargets(t *testing.T) {
	disabled := false
	p := ConnectionProbePlan{Nodes: []string{"a", "b"}, Dependencies: []protocol.ProbeDependency{{Node: "a"}, {Node: "b"}, {Node: "a"}}}
	p.targets([]protocol.Resource{
		{FRP: &protocol.FRP{Server: &protocol.FRPServer{Control: "10.2.3.4:7000"}}},
		{FRP: &protocol.FRP{Client: &protocol.FRPClient{Proxies: []protocol.FRPProxy{{Protocol: "tcp", RemotePort: 6300, Options: protocol.FRPProxyOptions{Enabled: &disabled}}, {Protocol: "udp", RemotePort: 6200}, {Protocol: "tcp"}}}}},
		{Link: &protocol.Link{Peer: "10.2.3.5/31"}},
	})
	if len(p.Targets) != 3 || p.Targets[0].Node != "a" || p.Targets[0].Method != "udp_echo" || p.Targets[0].Port != 6200 || p.Targets[0].Address != "10.2.3.4" || p.Targets[1].Port != 0 || p.Targets[2].Address != "10.2.3.5" || p.Targets[2].Method != "icmp" {
		t.Fatal(p.Targets)
	}
	p.Targets = nil
	p.targets([]protocol.Resource{{}, {Backhaul: &protocol.Backhaul{Role: "server", Entry: "0.0.0.0:9300", UDP: true, Transport: "tcp"}}})
	if len(p.Targets) != 2 || p.Targets[0].Address != "" || p.Targets[0].Node != "b" || p.Targets[0].Port != 9300 || p.Targets[0].Method != "tcp" || p.Targets[1].Method != "udp_echo" {
		t.Fatal(p.Targets)
	}
}

func TestConnectionProbePausedRequiresCurrentCatalog(t *testing.T) {
	v := ConfiguredProbeHealth{Configuration: &protocol.ProbeConfiguration{State: "managed", Effective: &protocol.ProbeDefinition{Paused: true}}, ConfigurationState: "unknown"}
	if c := projectCheck(v, nil); c.State != "delivery_unknown" || c.Editable {
		t.Fatal(c)
	}
	v.ConfigurationState = "paused"
	if c := projectCheck(v, nil); c.State != "monitor_paused" || !c.Editable {
		t.Fatal(c)
	}
}

func TestFRPSharedProbe(t *testing.T) {
	p := ConnectionProbePlan{Dependencies: []protocol.ProbeDependency{{Node: "a"}, {Node: "b"}}}
	p.targets([]protocol.Resource{
		{FRP: &protocol.FRP{Server: &protocol.FRPServer{Control: "10.2.3.4:7000", Options: protocol.FRPServerOptions{VhostHTTPPort: 7000, VhostHTTPSPort: 7000}}}},
		{FRP: &protocol.FRP{Client: &protocol.FRPClient{Proxies: []protocol.FRPProxy{{Protocol: "http"}, {Protocol: "https"}, {Protocol: "tcpmux"}}}}},
	})
	if len(p.Targets) != 1 || p.Targets[0].Port != 7000 || p.Targets[0].Method != "tcp" {
		t.Fatal(p.Targets)
	}
}

func TestConnectionProbeAuthorityDigest(t *testing.T) {
	data := []byte(`{"fence":2,"present":true,"operation_id":"test","spec":{"instance":"test", "engine":"stl","link":{"peer":"10.0.0.2/31"}}}`)
	snapshot, err := authoritySnapshot(data, 2)
	if err != nil {
		t.Fatal(err)
	}
	spec := snapshot["spec"].(protocol.Resource)
	raw, err := json.Marshal(spec)
	if err != nil || snapshot["spec_sha256"] != protocol.Digest(raw) || spec.Link == nil || spec.Link.Peer != "10.0.0.2/31" || snapshot["current_fence"] != true {
		t.Fatal(snapshot, err)
	}
}
