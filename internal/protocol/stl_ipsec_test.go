package protocol

import (
	"encoding/json"
	"slices"
	"testing"
)

func TestIPsecPublicResource(t *testing.T) {
	for _, mode := range []string{STLModeIPsecESP, STLModeIPsecNATT} {
		v := Resource{Engine: "stl", Instance: "lnk_11111111111111111111111111111111", Link: &Link{Backend: mode, UnderlayLocal: "192.0.2.1", UnderlayPeer: "192.0.2.2", Local: "10.1.0.0/31", Peer: "10.1.0.1/31", IPsec: &STLIPsecLink{ProviderIncarnation: "i1:11111111111111111111111111111111"}}}
		if err := v.Validate(); err != nil {
			t.Fatal(err)
		}
		c := Command{Resource: v, Action: "inspect"}
		c.Version = c.WireVersion()
		if c.Version != CommandSTLProtectedVersion || !c.ResourceFeatureSupported(ResourceFeatures()) || c.ResourceFeatureSupported(slices.DeleteFunc(ResourceFeatures(), func(f string) bool { return f == ResourceFeatureSTLProtected })) {
			t.Fatal("protected version negotiation")
		}
		raw, _ := json.Marshal(v)
		var out Resource
		if err := json.Unmarshal(raw, &out); err != nil || out.Validate() != nil || out.Link.IPsec.ProviderIncarnation != v.Link.IPsec.ProviderIncarnation {
			t.Fatal("protected public resource roundtrip", err)
		}
		for _, edit := range []func(*Link){
			func(l *Link) { l.IPsec = nil }, func(l *Link) { l.Local = "10.1.0.0/30" }, func(l *Link) { l.Peer = "10.1.0.3/31" }, func(l *Link) { l.UDPPort = 4500 }, func(l *Link) { l.Backend = "gre" },
		} {
			copy := *v.Link
			edit(&copy)
			if (Resource{Engine: "stl", Instance: v.Instance, Link: &copy}).Validate() == nil {
				t.Fatal("contradictory protected resource accepted")
			}
		}
	}
}
