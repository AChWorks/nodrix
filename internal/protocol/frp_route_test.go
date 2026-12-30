package protocol

import (
	"encoding/json"
	"slices"
	"testing"
)

func TestFRPRouteBoundary(t *testing.T) {
	client := &FRPClient{Server: "example.org:7000", Proxies: []FRPProxy{{Name: "site", Protocol: "http", Backend: "127.0.0.1:8080", Route: &FRPRoute{CustomDomains: []string{"one.example.org"}, Locations: []string{"/app"}, HostHeaderRewrite: "app.example.org"}}}}
	c := Command{ID: "op", Node: "node", Epoch: "epoch", Actor: "local-uid:0", Action: "ensure", Resource: Resource{Engine: "frp", Instance: "client", FRP: &FRP{Credential: "token", Client: client}}}
	c.Version = c.WireVersion()
	legacy := slices.DeleteFunc(ResourceFeatures(), func(s string) bool { return s == ResourceFeatureFRPRouting })
	if c.Version != CommandFRPRoutingVersion || c.Validate() != nil || c.ResourceFeatureSupported(legacy) || !c.ResourceFeatureSupported(ResourceFeatures()) {
		t.Fatal("route negotiation", c.Validate())
	}
	raw, _ := json.Marshal(c)
	var copy Command
	if json.Unmarshal(raw, &copy) != nil || copy.Fingerprint() != c.Fingerprint() {
		t.Fatal("lossy routing codec")
	}
	p := &copy.Resource.FRP.Client.Proxies[0]
	p.Protocol = "https"
	if copy.Validate() == nil {
		t.Fatal("HTTPS path accepted")
	}
	p.Route = &FRPRoute{Subdomain: "api"}
	if err := copy.Validate(); err != nil {
		t.Fatal(err)
	}
	p.RemotePort = 8080
	if copy.Validate() == nil {
		t.Fatal("dedicated port accepted")
	}
	p.RemotePort = 0
	p.Protocol = "tcp"
	if copy.Validate() == nil {
		t.Fatal("TCP route accepted")
	}
	p.Route = nil
	if copy.Validate() == nil || copy.ResourceFeatureSupported(ResourceFeatures()) {
		t.Fatal("stripped route")
	}
	copy.ConfigurationApplication = &NativeConfigurationApplication{Target: c.Resource}
	if copy.WireVersion() != CommandFRPRoutingVersion || copy.ResourceFeatureSupported(legacy) {
		t.Fatal("unguarded replacement")
	}
}
func TestFRPSharedListeners(t *testing.T) {
	s := &FRPServer{Control: "127.0.0.1:7000", Options: FRPServerOptions{VhostHTTPPort: 7000, VhostHTTPSPort: 7000, TCPMuxHTTPConnectPort: 7001}}
	f := FRP{Server: s, Credential: "token"}
	if err := f.Validate(); err != nil {
		t.Fatal(err)
	}
	s.Options.TCPMuxHTTPConnectPort = 7000
	if f.Validate() == nil {
		t.Fatal("overlapping CONNECT")
	}
	s.Options.TCPMuxHTTPConnectPort = 0
	s.Options.VhostHTTPPort = 8000
	s.Options.VhostHTTPSPort = 8000
	if f.Validate() == nil {
		t.Fatal("shared non-control sockets")
	}
	s.Options.VhostHTTPSPort = 0
	s.Registration = &FRPRegistrationConfig{Bind: "127.0.0.1:8000", Credential: "admin"}
	if f.Validate() == nil {
		t.Fatal("overlap with observation")
	}
}
