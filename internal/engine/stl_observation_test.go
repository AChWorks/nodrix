package engine

import (
	"encoding/json"
	"testing"

	"github.com/AChWorks/nodrix/internal/protocol"
)

func TestSTLSharedProviderBoundary(t *testing.T) {
	for _, mode := range protocol.STLPlainModes() {
		t.Run(mode, func(t *testing.T) {
			s, k, v := nativeEvidenceFixture(t, "gre", "")
			v.Link.Backend = mode
			b, e := v.Link.STLNativeMode()
			if b == "gre" && e != "native" {
				v.Link.UDPPort = 4500
			}
			s.Link.Backend, s.Link.Encapsulation = b, e
			s.Link.DesiredLifecycle = "active"
			s.Link.ProviderIdentity = stlProviderIdentity{Incarnation: providerIncarnation, Revision: providerRevision}
			s.MachineDecoded = true
			s.SavedConsistency = "canonical_link_lease"
			s.LocalActivation = &stlLocalActivation{State: "up", IfIndex: 6}
			s.IPIP, s.L2TP = s.Gre, s.Gre
			i := stlSavedIntent{ID: v.Instance, State: "committed", Link: &stlSavedLink{stlLink: s.Link, UnderlayLocal: v.Link.UnderlayLocal, UnderlayPeer: v.Link.UnderlayPeer}}
			if b == "gre" {
				i.Link.GRE = &stlSavedGRE{UDPPort: v.Link.UDPPort}
			}
			if b == "ipip" {
				i.Link.IPIP = &struct {
					Configured uint16 `json:"configured_udp_port"`
					Planned    uint16 `json:"planned_udp_port"`
				}{0, 65500}
			}
			// No second interpretation of provider-specific kernel details.
			k.Info.Kind = "provider-specific"
			k.Info.Data.Local = "not-required-by-manager"
			for _, sample := range []*kernelLink{nil, &k} {
				o := stlProviderObservation(v, i, s, sample, "digest")
				if !o.Present || !o.Owned || !o.Exact {
					t.Fatal("native success became a duplicate admission gate", o)
				}
			}
			k.Index = json.RawMessage("7")
			o := stlProviderObservation(v, i, s, &k, "digest")
			if !o.Exact || o.PassiveLink != nil {
				t.Fatal("stale optional metrics affected ownership", o)
			}
			selection, err := selectSTLSavedMutation(v, i, nil)
			if err != nil || selection.guard == nil || selection.guard.ExpectedRevision != providerRevision || selection.absent {
				t.Fatal("shared selection", selection, err)
			}
			stale := *selection.guard
			stale.ExpectedRevision = "r1:33333333333333333333333333333333"
			if _, err = selectSTLSavedMutation(v, i, &stale); err == nil {
				t.Fatal("stale guard accepted")
			}
			fail := s
			fail.Error.Code = "inspect_failed"
			fail.Verified = false
			o = stlProviderObservation(v, i, fail, nil, "digest")
			if !o.Present || !o.Owned || o.Exact {
				t.Fatal("correlated native failure cannot be healthy or foreign", o)
			}
			fail = s
			fail.Link.ProviderIdentity.Revision = stale.ExpectedRevision
			if o = stlProviderObservation(v, i, fail, nil, "digest"); o.Owned || o.Exact {
				t.Fatal("different revision accepted", o)
			}
			fail = s
			fail.SavedConsistency = "unknown"
			if o = stlProviderObservation(v, i, fail, nil, "digest"); o.Owned || o.Exact {
				t.Fatal("uncorrelated response accepted", o)
			}
			i.PendingOperations = []string{"repair"}
			if _, err = selectSTLSavedMutation(v, i, nil); err == nil {
				t.Fatal("pending provider operation ignored")
			}
		})
	}
}

func TestSTLLegacyIntentDetection(t *testing.T) {
	for _, tc := range []struct {
		raw  string
		want bool
	}{
		{`{"schema_version":1,"error":{"code":"invalid","operation":"link","detail":"unknown or missing link subcommand"}}`, true},
		{`{"schema_version":1,"error":{"code":"invalid","operation":"link_intent"}}`, false},
		{`{"schema_version":1,"error":{"code":"conflict","operation":"link"}}`, false},
		{`{"schema_version":2,"error":{"code":"invalid","operation":"link"}}`, false},
		{`{"schema_version":1}`, false},
	} {
		if legacyIntentUnsupported([]byte(tc.raw)) != tc.want {
			t.Fatal(tc)
		}
	}
}
