package controller

import (
	"reflect"
	"testing"

	"github.com/AChWorks/nodrix/internal/protocol"
)

func TestPairAutomaticMaterialSelection(t *testing.T) {
	pair := CreationPair{"a", "b"}
	bh := []PairEndpoint{
		{Node: "a", Resource: protocol.Resource{Engine: "backhaul", Instance: "native", Backhaul: &protocol.Backhaul{Role: "server", Transport: "wss", Tunnel: "192.0.2.1:19000", Native: &protocol.BackhaulNativeConfig{}}}},
		{Node: "b", Resource: protocol.Resource{Engine: "backhaul", Instance: "native", Backhaul: &protocol.Backhaul{Role: "client", Transport: "wss", Tunnel: "example.test:19000"}}},
	}
	a, err := pairMaterialCommands("workflow", bh)
	if err != nil {
		t.Fatal(err)
	}
	b, err := pairMaterialCommands("workflow", bh)
	if err != nil || !reflect.DeepEqual(a, b) {
		t.Fatal("preview not stable", err)
	}
	if bh[0].Resource.Backhaul.Credential != "" || bh[0].Resource.Backhaul.TLS != nil {
		t.Fatal("preview modified caller")
	}
	if a[0].CreationMaterial == nil || a[1].CreationMaterial == nil || !a[0].CreationMaterial.Token || !a[1].CreationMaterial.Token || a[0].Resource.Backhaul.Credential != a[1].Resource.Backhaul.Credential || a[0].CreationMaterial.CertificateName != "example.test" || a[1].CreationMaterial.CertificateName != "" {
		t.Fatal("incorrect paired token and role-local TLS selection")
	}
	for _, c := range a {
		if _, err = c.CreationMaterial.References(c.Resource, c.Node); err != nil {
			t.Fatal(err)
		}
	}
	other, err := pairMaterialCommands("other", bh)
	if err != nil || other[0].Resource.Backhaul.Credential == a[0].Resource.Backhaul.Credential {
		t.Fatal("workflow isolation", err)
	}
	bh[0].Resource.Backhaul.Credential = "existing-server"
	bh[1].Resource.Backhaul.Credential = "existing-client"
	bh[0].Resource.Backhaul.TLS = &protocol.BackhaulTLS{Certificate: "existing-cert", Key: "existing-key"}
	explicit, err := pairMaterialCommands("workflow", bh)
	if err != nil {
		t.Fatal(err)
	}
	for i, c := range explicit {
		if c.CreationMaterial != nil || !reflect.DeepEqual(c.Resource, bh[i].Resource) {
			t.Fatal("explicit selection changed")
		}
	}
	frp := PairCreationDraft{WorkflowID: "frp-material", Pair: pair, Transfer: []PairEndpoint{
		{Node: "a", Resource: protocol.Resource{Engine: "frp", Instance: "native", FRP: &protocol.FRP{Server: &protocol.FRPServer{Control: "192.0.2.1:17000", Options: protocol.FRPServerOptions{QUICBindPort: 17002}, Registration: &protocol.FRPRegistrationConfig{Bind: "127.0.0.1:17001"}}}}},
		{Node: "b", Resource: protocol.Resource{Engine: "frp", Instance: "native", FRP: &protocol.FRP{Client: &protocol.FRPClient{Server: "example.test:17002", Options: protocol.FRPClientOptions{Protocol: "quic"}, Proxies: []protocol.FRPProxy{}}}}},
	}}
	plan, err := frp.submission()
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Stages) != 2 {
		t.Fatal("FRP native server must precede ordinary client")
	}
	server, client := plan.Stages[0].Commands[0], plan.Stages[1].Commands[0]
	for _, c := range []protocol.Command{server, client} {
		c.Version = c.WireVersion()
		if c.Version != protocol.CommandFRPOptionsVersion || c.ResourceFeatureSupported([]string{protocol.ResourceFeatureFRP, protocol.ResourceFeatureFRPRegistration, protocol.ResourceFeatureCreationMaterial}) || !c.ResourceFeatureSupported(protocol.ResourceFeatures()) {
			t.Fatal("incompatible material dispatch")
		}
	}
	if server.CreationMaterial == nil || client.CreationMaterial == nil || !server.CreationMaterial.Registration || client.CreationMaterial.Registration || server.Resource.FRP.Credential != client.Resource.FRP.Credential {
		t.Fatal("incorrect split-stage FRP material")
	}
	server.Resource.FRP.Credential = "new-explicit-token"
	kept := server.CreationMaterial.RetainSelected(server.Resource, server.Node)
	if kept == nil || kept.Token || !kept.Registration {
		t.Fatal("correction did not preserve explicit replacement and independent generated material")
	}
}
