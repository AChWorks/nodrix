package protocol

import (
	"encoding/json"
	"slices"
	"testing"
)

func TestCarrierResourceCodec(t *testing.T) {
	f := false
	for _, mode := range []string{STLModeWSS, STLModeQUIC, STLModeMASQUE} {
		v := Resource{Engine: "stl", Instance: "lnk_11111111111111111111111111111111", Link: &Link{Backend: mode, UnderlayLocal: "192.0.2.1", UnderlayPeer: "192.0.2.2", Local: "10.1.0.1/32", Peer: "10.1.0.2/32", Carrier: &STLCarrierLink{ProviderIncarnation: "i1:11111111111111111111111111111111", Interface: "stl-test"}}}
		switch mode {
		case STLModeMASQUE:
			v.Link.UnderlayLocal = "2001:db8::1"
			v.Link.UnderlayPeer = "2001:db8::2"
			v.Link.Carrier.MASQUE = &STLMASQUEConfig{Role: "listen", TCPPort: 443, Transport: "h2", PublicTLS: &f}
		case STLModeWSS:
			v.Link.Carrier.WSS = &STLWSSConfig{Role: "dial", TCPPort: 443, ForwardUDPPort: 51900, PublicTLS: &f}
		case STLModeQUIC:
			v.Link.Carrier.QUIC = &STLQUICConfig{Role: "listen", UDPPort: 443, PublicHTTP3: &f}
		}
		if mode != STLModeMASQUE {
			v.Link.WireGuard = &WireGuardLink{LocalPublicKey: "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=", PeerPublicKey: "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=", ListenPort: 51820, PeerPort: 51821}
		}
		c := Command{ID: "inspect", Node: "node-a", Epoch: "epoch-a", Actor: "actor", Action: "inspect", Resource: v, InstanceLifecycle: &InstanceLifecycleSelection{}}
		c.Version = c.WireVersion()
		if err := c.Validate(); err != nil || c.Version != CommandSTLProtectedVersion {
			t.Fatal(mode, err)
		}
		raw, _ := json.Marshal(c)
		var out Command
		if json.Unmarshal(raw, &out) != nil || out.Fingerprint() != c.Fingerprint() {
			t.Fatal("round trip")
		}
		for _, feature := range []string{ResourceFeatureSTLCarrier, ResourceFeatureSTLProtected, ResourceFeatureInstanceLifecycle} {
			missing := slices.DeleteFunc(ResourceFeatures(), func(s string) bool { return s == feature })
			if c.ResourceFeatureSupported(missing) {
				t.Fatal("missing feature admitted", feature)
			}
		}
		if !c.ResourceFeatureSupported(ResourceFeatures()) {
			t.Fatal("complete features rejected")
		}
		c.Version = Version
		if c.Validate() == nil {
			t.Fatal("old wire version accepted")
		}
		v.Link.Carrier.ProviderIncarnation = ""
		if v.Validate() == nil {
			t.Fatal("missing provider lifetime accepted")
		}
	}
}
