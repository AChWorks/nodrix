package engine

import (
	"encoding/json"
	"net/netip"
	"testing"

	"github.com/AChWorks/nodrix/internal/protocol"
)

func TestNativeSTLPlainCodecAndWitness(t *testing.T) {
	for _, mode := range protocol.STLPlainModes() {
		t.Run(mode, func(t *testing.T) {
			_, _, v := nativeEvidenceFixture(t, "gre", "")
			l := v.Link
			l.Backend = mode
			b, e := l.STLNativeMode()
			l.Native = &protocol.STLPlainConfig{MTU: &protocol.STLMTUPolicy{Mode: "manual", Bytes: 1380}}
			if b == "gre" {
				key := uint32(0)
				l.Key = &key
				l.Native.GRE = &protocol.STLGREOptions{TTL: 42, TOS: 16, Checksum: true, Sequence: true}
				if e != "native" {
					l.UDPPort = 4500
				}
			}
			if b == "ipip" && e == "fou" {
				l.UDPPort = 50000
			}
			raw, err := marshalPlainSTLEnsure(v)
			if err != nil {
				t.Fatal(err)
			}
			var req struct {
				Schema int `json:"schema_version"`
				Link   struct {
					Backend       string                `json:"backend"`
					Encapsulation string                `json:"encapsulation"`
					MTU           protocol.STLMTUPolicy `json:"mtu"`
					GRE           stlSavedGRE           `json:"gre"`
					IPIP          struct {
						UDPPort uint16 `json:"udp_port"`
					} `json:"ipip"`
				} `json:"link"`
			}
			if json.Unmarshal(raw, &req) != nil || req.Schema != l.PlainEnsureSchema() || req.Link.Backend != b || req.Link.Encapsulation != e || req.Link.MTU != *l.Native.MTU {
				t.Fatal("codec", string(raw))
			}
			saved := stlSavedIntent{ID: v.Instance, State: "committed", Link: &stlSavedLink{stlLink: stlLink{ID: v.Instance, Backend: b, Encapsulation: e, Local: l.Local, Peer: l.Peer}, UnderlayLocal: l.UnderlayLocal, UnderlayPeer: l.UnderlayPeer, MTU: l.Native.MTU}}
			if b == "gre" {
				if !req.Link.GRE.KeyEnabled || req.Link.GRE.Key != 0 || req.Link.GRE.Options() != *l.Native.GRE || req.Link.GRE.UDPPort != l.UDPPort {
					t.Fatal("GRE codec changed native options", string(raw))
				}
				saved.Link.GRE = &req.Link.GRE
			}
			if b == "ipip" {
				if req.Link.IPIP.UDPPort != l.UDPPort {
					t.Fatal("IPIP explicit port lost")
				}
				saved.Link.IPIP = &struct {
					Configured uint16 `json:"configured_udp_port"`
					Planned    uint16 `json:"planned_udp_port"`
				}{l.UDPPort, l.EffectiveUDPPort(v.Instance)}
			}
			if !exactPlainSTLSpec(v, saved) {
				t.Fatal("saved exact public intent not matched")
			}
			changed := *saved.Link.MTU
			changed.Bytes++
			saved.Link.MTU = &changed
			if exactPlainSTLSpec(v, saved) {
				t.Fatal("different saved policy accepted")
			}
			claims := (STL{}).Claims(v)
			if (len(claims) == 1) != (e == "fou" || e == "gue") {
				t.Fatal("native receive claims differ", claims)
			}
		})
	}
}

func TestNativeSTLUDPReceiverProfile(t *testing.T) {
	l, p := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")
	for _, tc := range []struct {
		backend, encap, field string
		exact                 bool
	}{
		{"gre", "fou", `"ipproto":47`, true},
		{"ipip", "fou", `"ipproto":4`, true},
		{"gre", "gue", `"gue":true`, true},
		{"ipip", "gue", `"gue":true`, true},
		{"ipip", "fou", `"ipproto":47`, false},
		{"gre", "gue", `"ipproto":47`, false},
		{"gre", "fou", `"gue":true`, false},
	} {
		raw := []byte(`[{"port":4500,"local":"192.0.2.1","peer":"192.0.2.2","peer_port":4500,"dev":"eth0",` + tc.field + `}]`)
		present, conflict, err := inspectSTLUDPReceiver(raw, l, p, 4500, "eth0", tc.backend, tc.encap)
		if err != nil || present != tc.exact || conflict == tc.exact {
			t.Fatal(tc, present, conflict, err)
		}
	}
}

// Real iproute2 L2TPv3 readback can omit linkinfo entirely. Require the
// independently matched native provider observation and never substitute
// an arbitrary Ethernet interface or a foreign ifindex.
func TestNativeSTLL2TPKernelReadback(t *testing.T) {
	status, k, v := nativeEvidenceFixture(t, "gre", "")
	v.Link.Backend = protocol.STLModeL2TPv3
	status.Link.Backend = "l2tpv3"
	status.Link.Encapsulation = "native"
	status.L2TP = status.Gre
	status.L2TP.Encapsulation = json.RawMessage(`"native"`)
	k.Info.Kind = ""
	k.LinkType = "ether"
	digest := protocol.Digest([]byte("fixture"))
	if o := nativeLinkObservation(status, &k, v, digest); !o.Exact || o.PassiveLink == nil {
		t.Fatal("actual L2TP Ethernet readback unavailable", o)
	}
	k.Info.Kind = "veth"
	if o := nativeLinkObservation(status, &k, v, digest); o.Exact {
		t.Fatal("foreign explicit kernel kind accepted")
	}
	k.Info.Kind = ""
	k.LinkType = "loopback"
	if o := nativeLinkObservation(status, &k, v, digest); o.Exact {
		t.Fatal("foreign link type accepted")
	}
	k.LinkType = "ether"
	k.Index = json.RawMessage("999")
	if o := nativeLinkObservation(status, &k, v, digest); o.Exact {
		t.Fatal("different native ifindex accepted")
	}
}
