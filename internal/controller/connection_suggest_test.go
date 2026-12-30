package controller

import (
	"net/netip"
	"slices"
	"strconv"
	"testing"

	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/protocol"
)

func plannerNode(id, prefix string) connectionPlanningNode {
	a := engine.ConnectionAddress{Interface: "eth0", Prefix: prefix, Candidate: true}
	return connectionPlanningNode{view: ConnectionSuggestionNode{Node: id, State: "observed", Addresses: []engine.ConnectionAddress{a}},
		network:  &engine.ConnectionNetwork{AddressState: "observed", Addresses: []engine.ConnectionAddress{a}, RouteState: "observed", Routes: []string{}, BindState: "observed", Binds: []string{}},
		prefixes: []netip.Prefix{netip.MustParsePrefix(prefix).Masked()}, managedComplete: true}
}

func TestConnectionPrivatePairAllocation(t *testing.T) {
	all := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("172.16.0.0/12"), netip.MustParsePrefix("192.168.0.0/16")}
	if a, b := suggestPrivatePair("seed", all, protocol.Link{}); a != "" || b != "" {
		t.Fatal("occupied pools proposed", a, b)
	}
	if a, b := suggestPrivatePair("seed", []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}, protocol.Link{}); a != "" || b != "" {
		t.Fatal("explicit default route claims ignored")
	}
	for _, hostOnly := range []bool{false, true} {
		link := protocol.Link{}
		if hostOnly {
			link.Backend = protocol.STLModeMASQUE
		}
		a, b := suggestPrivatePair("seed", all[:2], link)
		a2, b2 := suggestPrivatePair("seed", all[:2], link)
		x, y := netip.MustParsePrefix(a), netip.MustParsePrefix(b)
		if a != a2 || b != b2 || x.Addr() == y.Addr() || !all[2].Contains(x.Addr()) || !all[2].Contains(y.Addr()) {
			t.Fatal("nondeterministic or occupied proposal")
		}
		if hostOnly && (x.Bits() != 32 || y.Bits() != 32) || !hostOnly && (x.Bits() != 30 || x.Masked() != y.Masked()) {
			t.Fatal("invalid complementary prefix")
		}
	}
}

func TestConnectionPortAllocation(t *testing.T) {
	block := []string{"tcp-range:192.0.2.5:49152-65534", "udp:0.0.0.0:65535"}
	if p := suggestPort("seed", block, []string{"tcp"}); p != "65535" {
		t.Fatal("wrong TCP suggestion", p)
	}
	if p := suggestPort("seed", block, []string{"tcp", "udp"}); p != "" {
		t.Fatal("overlapping reservation", p)
	}
	if p := suggestPort("seed", append(block, "tcp:0.0.0.0:65535"), []string{"tcp"}); p != "" {
		t.Fatal("full range proposed", p)
	}
	p := suggestPort("seed", block, []string{"udp"})
	if p == "" || engine.BindClaimsOverlap("udp:0.0.0.0:"+p, block[1]) {
		t.Fatal("invalid UDP suggestion", p)
	}
}

func TestConnectionSuggestionsCoherentDraft(t *testing.T) {
	nodes := [2]connectionPlanningNode{plannerNode("a", "192.0.2.10/24"), plannerNode("b", "192.0.2.20/24")}
	nodes[0].prefixes = append(nodes[0].prefixes, netip.MustParsePrefix("10.0.0.0/8"))
	nodes[1].binds = []string{"tcp-range:0.0.0.0:49152-65530"}
	v := ConnectionSuggestionSelection{WorkflowID: "test", Pair: CreationPair{"a", "b"}, Connectivity: "new", Mode: protocol.STLModeWireGuard, Transfer: "backhaul:tcp", UDPPortA: "0"}
	x := proposeConnection(v, nodes)
	if x.Values["underlay_a"] != "192.0.2.10" || x.Values["underlay_b"] != "192.0.2.20" || x.Values["udp_port_a"] != "" || x.Values["udp_port_b"] == "" || x.Values["control_port"] == "" || x.PrefixState != "suggested" || x.PortState != "suggested" {
		t.Fatal(x)
	}
	p, _ := strconv.Atoi(x.Values["control_port"])
	if p <= 65530 || x.Values["udp_port_b"] == x.Values["control_port"] || nodes[0].prefixes[1].Contains(netip.MustParsePrefix(x.Values["prefix_a"]).Addr()) {
		t.Fatal("conflicting draft", x)
	}
	v.PrefixA = "10.1.0.1/30"
	v.UnderlayA = "198.51.100.2"
	v.ControlPort = "19941"
	x = proposeConnection(v, nodes)
	if x.Values["prefix_a"] != "" || x.Values["prefix_b"] != "" || x.Values["underlay_a"] != "" || x.Values["control_port"] != "" {
		t.Fatal("overwrote manual selection", x)
	}
	// Missing evidence must not be converted into an empty known inventory.
	nodes[1].network = nil
	v.PrefixA = ""
	v.ControlPort = ""
	x = proposeConnection(v, nodes)
	if x.PrefixState != "unavailable" || x.PortState != "unavailable" || x.Values["prefix_a"] != "" || x.Values["control_port"] != "" || x.Values["underlay_b"] != "" {
		t.Fatal("inferred absent evidence", x)
	}
	// Multiple addresses are explicit options, not silently picked.
	nodes[0].view.Addresses = append(nodes[0].view.Addresses, engine.ConnectionAddress{Interface: "eth1", Prefix: "192.0.2.10/24", Candidate: true})
	v.UnderlayA = ""
	x = proposeConnection(v, nodes)
	if x.Values["underlay_a"] != "" {
		t.Fatal("ambiguous address silently selected")
	}
	v.Connectivity = "direct"
	v.Transfer = "none"
	if y := proposeConnection(v, nodes); len(y.Values) != 0 {
		t.Fatal("metadata-only creation proposed effects", y)
	}
	// Native reservations are reused, including retained configuration.
	r := protocol.Resource{Engine: "stl", Instance: "link", Link: &protocol.Link{Backend: "gre", UnderlayLocal: "192.0.2.10", UnderlayPeer: "192.0.2.20", Local: "10.33.0.1/30", Peer: "10.33.0.2/30"}}
	if err := nodes[0].addCommand(protocol.Command{Resource: r, Node: "a"}); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(nodes[0].prefixes, netip.MustParsePrefix("10.33.0.0/30")) {
		t.Fatal("recorded link prefix not considered")
	}
}

func TestNativePairDefaults(t *testing.T) {
	nodes := [2]connectionPlanningNode{plannerNode("a", "192.0.2.10/24"), plannerNode("b", "192.0.2.20/24")}
	for _, mode := range []string{"gre-fou", "gre-gue", "ipip-fou", "ipip-gue"} {
		v := ConnectionSuggestionSelection{WorkflowID: "test", Pair: CreationPair{"a", "b"}, Connectivity: "new", Mode: mode}
		x := proposeConnection(v, nodes)
		if x.Values["udp_port_a"] == "" || x.Values["udp_port_a"] != x.Values["udp_port_b"] {
			t.Fatal(mode, x)
		}
		v.UDPPortB = "23001"
		if proposeConnection(v, nodes).Values["udp_port_a"] != "23001" {
			t.Fatal(mode)
		}
		nodes[0].binds = []string{"udp:0.0.0.0:23001"}
		if x := proposeConnection(v, nodes); x.Values["udp_port_a"] != "" || x.PortState != "no_candidate" {
			t.Fatal(x)
		}
		nodes[0].binds = nil
		v.UDPPortA = "23002"
		if x := proposeConnection(v, nodes); x.Values["udp_port_a"] != "" || x.Values["udp_port_b"] != "" {
			t.Fatal(x)
		}
	}
	for _, mode := range []string{"ipsec-esp", "ipsec-nat-t"} {
		a, b := suggestPrivatePair("seed", nil, protocol.Link{Backend: mode})
		p, q := netip.MustParsePrefix(a), netip.MustParsePrefix(b)
		if p.Bits() != 31 || q.Bits() != 31 || p.Addr().Next() != q.Addr() || !p.Contains(q.Addr()) {
			t.Fatal(a, b)
		}
	}
}

func TestFRPSharedPortSuggestion(t *testing.T) {
	nodes := [2]connectionPlanningNode{plannerNode("a", "192.0.2.10/24"), plannerNode("b", "192.0.2.20/24")}
	nodes[0].binds = []string{"udp-range:0.0.0.0:49152-65535"}
	v := ConnectionSuggestionSelection{WorkflowID: "quic", Pair: CreationPair{"a", "b"}, Connectivity: "direct", Transfer: "frp"}
	for _, m := range protocol.NativeFRPTransports() {
		v.FRPProtocol = m
		if proposed := proposeConnection(v, nodes).Values["control_port"]; (proposed == "") != (m == "quic" || m == "kcp") {
			t.Error(m, proposed)
		}
	}
}
