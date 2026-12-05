package protocol

import (
	"encoding/json"
	"testing"
)

func TestFRPRegistrationVersionBoundary(t *testing.T) {
	for _, v := range []Resource{
		{Engine: "frp", Instance: "server", FRP: &FRP{Credential: "token", Server: &FRPServer{Control: "127.0.0.1:7000", Registration: &FRPRegistrationConfig{Bind: "127.0.0.1:7500", Credential: "observer"}}}},
		{Engine: "frp", Instance: "client", FRP: &FRP{Credential: "token", Client: &FRPClient{Server: "127.0.0.1:7000", ClientID: "stable", User: "a", Proxies: []FRPProxy{{Name: "test", Protocol: "tcp", Backend: "127.0.0.1:8000"}}}}},
	} {
		c := Command{Version: CommandFRPRegistrationVersion, ID: "op", Node: "node", Epoch: "epoch", Actor: "local-uid:0", Action: "ensure", Resource: v}
		if c.Validate() != nil || !c.ResourceFeatureSupported(ResourceFeatures()) || c.ResourceFeatureSupported([]string{ResourceFeatureFRP}) || c.ResourceFeatureSupported([]string{ResourceFeatureFRPRegistration}) {
			t.Fatal("feature negotiation")
		}
		raw, _ := json.Marshal(c)
		var copied Command
		if json.Unmarshal(raw, &copied) != nil || copied.Fingerprint() != c.Fingerprint() {
			t.Fatal("codec")
		}
		copied.Version = Version
		if copied.Validate() == nil {
			t.Fatal("v1 admitted extended effect")
		}
		copied.Version = CommandFRPRegistrationVersion
		if copied.Resource.FRP.Server != nil {
			copied.Resource.FRP.Server.Registration = nil
		} else {
			copied.Resource.FRP.Client.User = ""
			copied.Resource.FRP.Client.ClientID = ""
		}
		if copied.Validate() == nil || copied.ResourceFeatureSupported(ResourceFeatures()) {
			t.Fatal("lossy predecessor projection admitted")
		}
		copied.Version = Version
		if copied.Validate() != nil || !copied.ResourceFeatureSupported([]string{ResourceFeatureFRP}) {
			t.Fatal("ordinary intent no longer compatible")
		}
	}
	for _, bind := range []string{"0.0.0.0:7500", "127.0.0.1:7000", "example.net:7500", "127.0.0.1:0"} {
		if (FRPRegistrationConfig{Bind: bind, Credential: "observer"}).Validate("127.0.0.1:7000") == nil {
			t.Fatal("invalid new observation endpoint", bind)
		}
	}
	raw := json.RawMessage(`{"resource":"frp:server","reading":{"registration":{"state":"unavailable"}}}`)
	if _, f := ObservationCompatibility(raw); f != ResourceFeatureFRPRegistration {
		t.Fatal("observation discriminator", f)
	}
	raw = json.RawMessage(`{"resource":"frp:server","reading":{}}`)
	if _, f := ObservationCompatibility(raw); f != ResourceFeatureFRP {
		t.Fatal("legacy observation discriminator", f)
	}
}
