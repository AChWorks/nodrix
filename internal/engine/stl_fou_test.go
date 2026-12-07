package engine

import (
	"encoding/json"
	"testing"

	"github.com/AChWorks/nodrix/internal/protocol"
)

func TestLegacyGREFouPublicConfigurationReadback(t *testing.T) {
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
}
