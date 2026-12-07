package engine

import (
	"context"
	"encoding/json"
	"net/netip"
	"testing"

	"github.com/AChWorks/nodrix/internal/protocol"
)

func TestGREFouInterfaceAndReceiveReadback(t *testing.T) {
	status, k, v := nativeEvidenceFixture(t, "gre", "")
	v.Link.Backend = protocol.STLModeGREFou
	v.Link.UDPPort = 55347
	status.Link.Encapsulation = "fou"
	status.Gre.Encapsulation = json.RawMessage(`"fou"`)
	k.Info.Data.Encap = &kernelTunnelEncapsulation{Type: "fou", Sport: 55347, Dport: 55347}
	if o := nativeLinkObservation(status, &k, v, "digest"); !o.Exact || !o.Owned || o.PassiveLink == nil {
		t.Fatal(o)
	}
	for _, e := range []*kernelTunnelEncapsulation{nil, {Type: "gue", Sport: 55347, Dport: 55347}, {Type: "fou", Sport: 0, Dport: 55347}, {Type: "fou", Sport: 55348, Dport: 55348}} {
		k.Info.Data.Encap = e
		if o := nativeLinkObservation(status, &k, v, "digest"); o.Exact || o.Owned || o.PassiveLink != nil {
			t.Fatal("incorrect native encapsulation admitted", o)
		}
	}
	local, peer := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")
	good := `{"port":55347,"ipproto":47,"local":"192.0.2.1","peer":"192.0.2.2","peer_port":55347,"dev":"eth0"}`
	for _, tc := range []struct {
		name, raw                 string
		present, conflict, failed bool
	}{
		{"exact", "[" + good + "]", true, false, false},
		{"missing", "[]", false, false, false},
		{"duplicate", "[" + good + "," + good + "]", true, true, false},
		{"foreign", `[{"port":55347,"ipproto":47,"local":"192.0.2.3","peer":"192.0.2.2","peer_port":55347,"dev":"eth0"}]`, false, true, false},
		{"other-port", `[{"port":1234,"gue":true}]`, false, false, false},
		{"wildcard", `[{"port":55347,"ipproto":47}]`, false, true, false},
		{"invalid", "null", false, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, c, e := inspectFOUReceiver([]byte(tc.raw), local, peer, 55347, "eth0")
			if p != tc.present || c != tc.conflict || (e != nil) != tc.failed {
				t.Fatal(p, c, e)
			}
		})
	}
	calls := 0
	p, c, e := verifyFOUReceiver(context.Background(), func(_ context.Context, args ...string) ([]byte, error) {
		calls++
		if calls == 1 {
			return []byte(`[{"from":"192.0.2.9","dev":"eth0"}]`), nil
		}
		t.Fatal("mapping read after wrong bound source")
		return nil, nil
	}, local.String(), peer.String(), 55347)
	if e == nil || p || c {
		t.Fatal(p, c, e)
	}
}
