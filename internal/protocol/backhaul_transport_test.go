package protocol

import (
	"encoding/json"
	"slices"
	"testing"
)

func TestBackhaulTransportBindingsAndWire(t *testing.T) {
	for _, tc := range []struct {
		mode  string
		udp   bool
		binds []string
	}{
		{BackhaulTCP, false, []string{"control:tcp", "entry_tcp:tcp"}},
		{BackhaulTCP, true, []string{"control:tcp", "entry_tcp:tcp", "entry_udp:udp"}},
		{BackhaulTCPMux, false, []string{"control:tcp", "entry_tcp:tcp"}},
		{BackhaulWS, false, []string{"control:tcp", "entry_tcp:tcp"}},
		{BackhaulWSMux, false, []string{"control:tcp", "entry_tcp:tcp"}},
		{BackhaulWSS, false, []string{"control:tcp", "entry_tcp:tcp"}},
		{BackhaulWSSMux, false, []string{"control:tcp", "entry_tcp:tcp"}},
		{BackhaulUDP, false, []string{"control:tcp", "tunnel_udp:udp", "entry_udp:udp"}},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			b := Backhaul{Role: BackhaulServer, Transport: tc.mode, Tunnel: "127.0.0.1:10000", Entry: "127.0.0.1:10001", Backend: "localhost:10002", Credential: "fixture", UDP: tc.udp}
			if native, _ := BackhaulProfile(tc.mode); native.TLS {
				b.TLS = &BackhaulTLS{Certificate: "cert", Key: "key"}
			}
			r := Resource{Engine: "backhaul", Instance: "instance", Backhaul: &b}
			var got []string
			for _, bind := range b.Bindings() {
				got = append(got, bind.Kind+":"+bind.Network)
			}
			if r.Validate() != nil || !slices.Equal(got, tc.binds) {
				t.Fatalf("incorrect native binds: %v %v", got, r.Validate())
			}
			c := Command{Version: Version, ID: "op", Node: "node", Epoch: "epoch", Actor: "local-uid:0", Action: "ensure", Resource: r}
			c.Version = c.WireVersion()
			if c.Validate() != nil || !c.ResourceFeatureSupported(ResourceFeatures()) {
				t.Fatal("implemented shape unavailable", c.Validate())
			}
			if tc.mode == BackhaulTCP {
				if c.RequiresExtendedStorage() || !c.ResourceFeatureSupported(nil) {
					t.Fatal("legacy TCP wire changed")
				}
			} else {
				if c.RequiredResourceFeature() != ResourceFeatureBackhaulTransports || !c.RequiresExtendedStorage() || c.ResourceFeatureSupported(nil) {
					t.Fatal("extended mode lacks exact feature discrimination")
				}
				b.UDP = true
				if b.Validate() == nil {
					t.Fatal("silently ignored native accept_udp")
				}
				b.UDP = false
			}
			b.Entry = b.Tunnel
			if b.Validate() == nil {
				t.Fatal("overlapping native same-protocol sockets admitted")
			}
			b.Role, b.Entry, b.Backend, b.UDP, b.TLS = BackhaulClient, "", "", false, nil
			if b.Validate() != nil || len(b.Bindings()) != 0 {
				t.Fatal("client inherited server bind claims")
			}
		})
	}
}
func TestBackhaulTransportTelemetryMarker(t *testing.T) {
	for _, mode := range NativeBackhaulTransports() {
		raw, _ := json.Marshal(map[string]any{"resource": "backhaul:instance", "reading": map[string]string{"transport": mode}})
		_, feature := ObservationCompatibility(raw)
		if feature != BackhaulTelemetryFeature(mode) {
			t.Fatal(mode, feature)
		}
	}
}
