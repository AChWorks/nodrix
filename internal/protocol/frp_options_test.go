package protocol

import (
	"bytes"
	"encoding/json"
	"slices"
	"testing"
)

func TestFRPOptionsBoundary(t *testing.T) {
	disabled := false
	client := &FRPClient{Server: "example.org:7000", Proxies: []FRPProxy{{Name: "web", Protocol: "tcp", Backend: "127.0.0.1:8080"}}}
	c := Command{Version: Version, ID: "op", Node: "node", Epoch: "epoch", Actor: "local-uid:0", Action: "ensure", Resource: Resource{Engine: "frp", Instance: "client", FRP: &FRP{Credential: "token", Client: client}}}
	before, _ := json.Marshal(c)
	if bytes.Contains(before, []byte(`"options"`)) || c.WireVersion() != Version || c.Validate() != nil {
		t.Fatal("empty options changed existing intent")
	}
	client.Proxies[0].Options.Enabled = &disabled
	c.Version = c.WireVersion()
	legacy := slices.DeleteFunc(ResourceFeatures(), func(s string) bool { return s == ResourceFeatureFRPOptions })
	if c.Version != CommandFRPOptionsVersion || c.Validate() != nil || c.ResourceFeatureSupported(legacy) || !c.ResourceFeatureSupported(ResourceFeatures()) {
		t.Fatal("optional false lost or admitted to old peer")
	}
	raw, _ := json.Marshal(c)
	var decoded Command
	if json.Unmarshal(raw, &decoded) != nil || decoded.Fingerprint() != c.Fingerprint() || decoded.Resource.FRP.Client.Proxies[0].IsEnabled() {
		t.Fatal("codec")
	}
	decoded.Resource.FRP.Client.Proxies[0].Options = FRPProxyOptions{}
	if decoded.Validate() == nil || decoded.ResourceFeatureSupported(ResourceFeatures()) {
		t.Fatal("lossy downgrade accepted")
	}
	decoded.ConfigurationApplication = &NativeConfigurationApplication{Target: c.Resource}
	if decoded.WireVersion() != CommandFRPOptionsVersion || decoded.ResourceFeatureSupported(legacy) || decoded.ResourceFeatureSupported([]string{ResourceFeatureFRP, ResourceFeatureFRPOptions}) || !decoded.ResourceFeatureSupported(ResourceFeatures()) {
		t.Fatal("configuration target feature negotiation")
	}
	client.User = "test"
	if c.ResourceFeatureSupported([]string{ResourceFeatureFRP, ResourceFeatureFRPOptions}) {
		t.Fatal("registration not negotiated")
	}
	client.Options.Protocol = "bad"
	if c.Validate() == nil {
		t.Fatal("unknown control transport")
	}
}

func TestFRPControlPorts(t *testing.T) {
	s := FRPServer{Control: "[::]:7000", Options: FRPServerOptions{KCPBindPort: 7100, QUICBindPort: 7200}}
	for transport, want := range map[string]uint16{"": 7000, "tcp": 7000, "websocket": 7000, "wss": 7000, "quic": 7200, "kcp": 7100} {
		if got := s.ControlPort(transport); got != want {
			t.Errorf("%s: %d", transport, got)
		}
	}
}

func TestFRPControlOverlap(t *testing.T) {
	s := &FRPServer{Control: "0.0.0.0:7000", Options: FRPServerOptions{KCPBindPort: 7000, QUICBindPort: 7000}}
	f := FRP{Credential: "fixture", Server: s}
	if f.Validate() == nil {
		t.Fatal("conflicting UDP listeners")
	}
	s.Options.QUICBindPort = 7001
	if err := f.Validate(); err != nil {
		t.Fatal("separate UDP listeners can reuse TCP port", err)
	}
}
