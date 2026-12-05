package protocol

import (
	"encoding/json"
	"testing"
)

func TestFRPResourceCodec(t *testing.T) {
	server := Resource{Engine: "frp", Instance: "server", FRP: &FRP{Credential: "local-token", Server: &FRPServer{Control: "10.8.1.1:7000", ForceTLS: true, AllowPorts: []FRPPortRange{{1, 65535}}, TLS: FRPMaterial{Certificate: "cert", Key: "key"}}}}
	client := Resource{Engine: "frp", Instance: "client", FRP: &FRP{Credential: "local-token", Client: &FRPClient{Server: "frp.example:7000", Source: "10.8.1.2", EnableTLS: true, UseSystemCA: true, Proxies: []FRPProxy{{Name: "literal-{{fixture}}", Protocol: "tcp", Backend: "[2001:db8::1]:80", RemotePort: 0}, {Name: "udp", Protocol: "udp", Backend: "backend:53", RemotePort: 65535}}}}}
	for _, v := range []Resource{server, client} {
		c := Command{Version: Version, Node: "node", Epoch: "epoch", ID: "op", Actor: "local-uid:0", Action: "ensure", Resource: v}
		if err := c.Validate(); err != nil {
			t.Fatal(err)
		}
		if c.RequiredResourceFeature() != ResourceFeatureFRP || !c.RequiresExtendedStorage() || c.ResourceFeatureSupported([]string{ResourceFeatureGREFou}) || !c.ResourceFeatureSupported(ResourceFeatures()) {
			t.Fatal("FRP feature discrimination lost")
		}
		raw, _ := json.Marshal(c)
		var copy Command
		if err := json.Unmarshal(raw, &copy); err != nil || copy.Validate() != nil || copy.Fingerprint() != c.Fingerprint() {
			t.Fatal("exact wire intent not retained", err)
		}
		copy.Resource.FRP = nil
		if copy.Validate() == nil || copy.ResourceFeatureSupported(nil) || copy.Fingerprint() == c.Fingerprint() {
			t.Fatal("lossy old FRP decoder admitted")
		}
	}
	if server.FRP.Server.EffectiveProxyBind() != "10.8.1.1" {
		t.Fatal("omitted native proxy bind not inherited")
	}
	for _, change := range []string{"role", "mixed", "bad-reference", "range-zero", "range-inverted", "bad-bind", "bad-tls", "unimplemented", "duplicate", "bad-backend"} {
		t.Run(change, func(t *testing.T) {
			raw, _ := json.Marshal(client)
			var v Resource
			if err := json.Unmarshal(raw, &v); err != nil {
				t.Fatal(err)
			}
			switch change {
			case "role":
				v.FRP.Server = server.FRP.Server
			case "mixed":
				v.Link = &Link{}
			case "bad-reference":
				v.FRP.Credential = "../secret"
			case "range-zero", "range-inverted", "bad-bind":
				raw, _ := json.Marshal(server)
				if err := json.Unmarshal(raw, &v); err != nil {
					t.Fatal(err)
				}
				v.FRP.Client = nil
				if change == "range-zero" {
					v.FRP.Server.AllowPorts[0].Start = 0
				} else if change == "range-inverted" {
					v.FRP.Server.AllowPorts[0] = FRPPortRange{10, 9}
				} else {
					v.FRP.Server.ProxyBind = "example.invalid"
				}
			case "bad-tls":
				v.FRP.Client.TLS.Key = "key"
			case "unimplemented":
				v.FRP.Client.Proxies[0].Protocol = "http"
			case "duplicate":
				v.FRP.Client.Proxies[1].Name = v.FRP.Client.Proxies[0].Name
			case "bad-backend":
				v.FRP.Client.Proxies[0].Backend = "backend:0"
			}
			if v.Validate() == nil {
				t.Fatal("invalid FRP intent accepted")
			}
		})
	}
	// Legacy resources cannot carry FRP-only fields, and the omitempty
	// extension preserves existing wire identities.
	legacy := Resource{Engine: "address", Instance: "addr", Address: &LogicalAddress{IP: "10.8.1.1"}}
	raw, _ := json.Marshal(legacy)
	if string(raw) != `{"engine":"address","instance":"addr","address":{"ip":"10.8.1.1"}}` {
		t.Fatal("legacy wire changed", string(raw))
	}
	legacy.FRP = server.FRP
	if legacy.Validate() == nil {
		t.Fatal("foreign payload accepted")
	}
}
