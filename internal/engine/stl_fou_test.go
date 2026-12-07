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
	// The alias-selected kernel row and verified public native configuration
	// establish ownership even if the optional telemetry correlation is
	// unavailable. Never attach counters to an uncorrelated interface.
	for _, tc := range []struct {
		name   string
		change func(*stlResult, *kernelLink)
	}{
		{"missing status projection", func(s *stlResult, k *kernelLink) { s.Gre = stlNativeStatus{} }},
		{"missing kernel index", func(s *stlResult, k *kernelLink) { k.Index = nil }},
		{"stale telemetry index", func(s *stlResult, k *kernelLink) { s.Gre.IfIndex = json.RawMessage("7") }},
		{"stale telemetry name", func(s *stlResult, k *kernelLink) { s.Gre.Interface = "other" }},
		{"missing telemetry encapsulation", func(s *stlResult, k *kernelLink) { s.Gre.Encapsulation = nil }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, c := status, k
			tc.change(&s, &c)
			o := nativeLinkObservation(s, &c, v, "digest")
			if !o.Present || !o.Exact || !o.Owned || o.PassiveLink != nil || o.ThroughputRevision != "" {
				t.Fatalf("optional telemetry altered legacy FOU ownership: %+v", o)
			}
		})
	}
	for _, e := range []*kernelTunnelEncapsulation{nil, {Type: "gue", Sport: 55347, Dport: 55347}, {Type: "fou", Sport: 0, Dport: 55347}, {Type: "fou", Sport: 55348, Dport: 55348}} {
		k.Info.Data.Encap = e
		if o := nativeLinkObservation(status, &k, v, "digest"); o.Exact || o.Owned || o.PassiveLink != nil {
			t.Fatal("incorrect native encapsulation admitted", o)
		}
	}
}
