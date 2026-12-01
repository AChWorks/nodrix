package engine

import (
	"encoding/json"
	"net/netip"
	"testing"

	"github.com/AChWorks/nodrix/internal/protocol"
)

func TestBackhaulPeerSocketEvidence(t *testing.T) {
	s := backhaulRuntimeSpec()
	c := protocol.Resource{Engine: "backhaul", Instance: "client", Backhaul: &protocol.Backhaul{
		Role: protocol.BackhaulClient, Transport: protocol.BackhaulTCP, Tunnel: "127.0.0.1:19000", Credential: "fixture",
	}}
	serverRow := "0 0 127.0.0.1:19000 127.0.0.2:20000 users:((\"backhaul\",pid=123,fd=3))\n"
	clientRow := "0 0 127.0.0.2:20000 127.0.0.1:19000 users:((\"backhaul\",pid=456,fd=4))\n"
	wrong := "0 0 127.0.0.1:19001 127.0.0.2:20000 users:((\"backhaul\",pid=123,fd=3))\n"
	foreign := "0 0 127.0.0.1:19000 127.0.0.2:20001 users:((\"foreign\",pid=999,fd=3))\n"
	mapped := "0 0 [::ffff:127.0.0.1]:19000 [::ffff:127.0.0.2]:20000 users:((\"backhaul\",pid=123,fd=3))\n"
	for _, tc := range []struct {
		name, raw string
		spec      protocol.Resource
		pid       int
		complete  bool
		count     int
	}{
		{"empty", "", s, 123, true, 0},
		{"exact", serverRow + wrong, s, 123, true, 1},
		{"dedup_normalized", serverRow + mapped, s, 123, true, 1},
		{"foreign", serverRow + foreign, s, 123, false, 1},
		{"malformed", serverRow + "bad row\n", s, 123, false, 1},
		{"unobservable_owner", "0 0 127.0.0.1:19000 127.0.0.2:20000\n", s, 123, false, 0},
		{"client", clientRow, c, 456, true, 1},
		{"client_wrong_port", serverRow, c, 456, true, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := readBackhaulPeers(tc.raw, tc.spec, tc.pid)
			if r.Source != BackhaulPeerSocketSource || r.Complete != tc.complete || len(r.Sockets) != tc.count ||
				(r.Reason == "") != tc.complete {
				t.Fatal(r)
			}
			if len(r.Sockets) > 0 && tc.spec.Backhaul.Role == protocol.BackhaulServer &&
				r.Sockets[0] != (PeerSocket{netip.MustParseAddrPort("127.0.0.1:19000"), netip.MustParseAddrPort("127.0.0.2:20000")}) {
				t.Fatal(r)
			}
		})
	}
	c.Backhaul.Tunnel = "localhost:19000"
	if r := readBackhaulPeers(clientRow, c, 456); r.Complete || len(r.Sockets) != 0 || r.Reason != "numeric_control_endpoint_unavailable" {
		t.Fatal("hostname guessed a peer", r)
	}
	for _, raw := range []string{`{"role":"server","peers":"new representation"}`, `{"role":"server","peers":{"source":"linux_ss_established_tcp","complete":true,"sockets":[{"local":"bad"}]}}`} {
		var r BackhaulRuntimeReading
		if err := json.Unmarshal([]byte(raw), &r); err != nil || r.Role != "server" || r.Peers == nil || r.Peers.Complete || len(r.Peers.Sockets) != 0 {
			t.Fatal("optional evidence broke legacy runtime", r, err)
		}
	}
}

func TestBackhaulPeerMappedAndInvalidEndpoints(t *testing.T) {
	c := protocol.Resource{Engine: "backhaul", Instance: "client", Backhaul: &protocol.Backhaul{Role: protocol.BackhaulClient, Transport: protocol.BackhaulTCP, Tunnel: "[::ffff:127.0.0.1]:19000", Credential: "fixture"}}
	good := "0 0 127.0.0.2:20000 127.0.0.1:19000 users:((\"backhaul\",pid=456,fd=4))\n"
	r := readBackhaulPeers(good, c, 456)
	want := PeerSocket{Local: netip.MustParseAddrPort("127.0.0.2:20000"), Remote: netip.MustParseAddrPort("127.0.0.1:19000")}
	if c.Validate() != nil || !r.Complete || len(r.Sockets) != 1 || r.Sockets[0] != want {
		t.Fatal("mapped client", r)
	}
	for _, bad := range []string{"[::ffff:0.0.0.0]:20000", "[::ffff:224.0.0.1]:20000", "[::ffff:127.0.0.2%eth0]:20000", "[fe80::1%eth0]:20000", "0.0.0.0:20000", "[::]:20000", "224.0.0.1:20000", "127.0.0.2:0", "invalid"} {
		t.Run(bad, func(t *testing.T) {
			raw := "0 0 " + bad + " 127.0.0.1:19000 users:((\"backhaul\",pid=456,fd=5))\n"
			r := readBackhaulPeers(raw, c, 456)
			if r.Complete || len(r.Sockets) != 0 {
				t.Fatal("invalid socket admitted", r)
			}
		})
	}
}
