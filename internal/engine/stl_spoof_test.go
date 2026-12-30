package engine

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/AChWorks/nodrix/internal/protocol"
)

func spoofFixture(t *testing.T) (stlSavedIntent, protocol.Resource, stlResult) {
	t.Helper()
	raw := `{"schema_version":1,"link_id":"` + providerFixtureID + `","saved_state":"committed","retained_identity":true,
 "known_dependent_links":[],"pending_operations":[],"removal_receipts":[],"recovery_receipts":[],
 "link":{"id":"` + providerFixtureID + `","backend":"spoof","encapsulation":"udp",
 "local_address":"10.90.0.1/32","peer_address":"10.90.0.2/32","local_underlay":"192.0.2.1","peer_underlay":"192.0.2.2",
 "desired_lifecycle":"active","local_activation_supported":true,"throughput_interface":"stlsfixture",
 "provider_identity":{"incarnation":"` + providerIncarnation + `","revision":"` + providerRevision + `"},
 "mtu":{"mode":"","bytes":0},"tx_queue":{"managed":false,"packets":0},
 "spoof":{"role":"creator","outer_protocol":"auto","tx_profile":"tcp",
 "local_alternates":"192.0.2.3:5010","peer_alternates":"192.0.2.4:5011",
 "private_mtu":{"mode":"auto","bytes":0},"manage_ingress":true,"discovery_pps":12,"background_pps":3,
 "listen_port":5000,"peer_port":5001,"bind_ipv4":"10.2.1.1","bind_port":6000,
 "bind_alternates":"10.2.1.2:6001,10.2.1.3:6001","ingress_interface":"eth0","interface":"eth1",
 "local_public_key":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE","peer_public_key":"",
 "source_file":"DO_NOT_RETAIN","private_key":"DO_NOT_RETAIN"}}}`
	i, err := decodeSTLSavedIntent([]byte(raw), providerFixtureID)
	if err != nil {
		t.Fatal(err)
	}
	v, err := carrierResource(i)
	if err != nil || !exactSTLLifecycleSpec(v, i) {
		t.Fatal("projection", err)
	}
	status := stlResult{MachineDecoded: true, Schema: 1, Link: i.Link.stlLink, Verified: true,
		SavedConsistency: "canonical_link_lease", LocalActivation: &stlLocalActivation{State: "up", IfIndex: 11}, Connectivity: "not_confirmed"}
	return i, v, status
}

func TestSpoofCommittedCarrier(t *testing.T) {
	i, v, _ := spoofFixture(t)
	raw, err := json.Marshal(v)
	if err != nil || strings.Contains(string(raw), "DO_NOT_RETAIN") || v.Link.Carrier.Interface != "stlsfixture" || v.Link.Carrier.Spoof.Interface != "eth1" || v.Link.Native.MTU != nil || v.Link.Native.TXQueue.Managed {
		t.Fatal("public projection", err)
	}
	if _, err := marshalPlainSTLEnsure(v); err == nil || carrierPairingMode("spoof") {
		t.Fatal("committed config exposed for creation")
	}
	if got := (STL{}).Claims(v); !slices.Equal(got, []string{"udp:10.2.1.1:6000", "udp:10.2.1.2:6001", "udp:10.2.1.3:6001"}) {
		t.Fatal("NAT claims", got)
	}
	s := i.Link.Spoof
	s.BindIPv4, s.BindPort, s.BindAlternates, s.TxProfile = " ", 0, "", ""
	if _, err := carrierResource(i); err == nil {
		t.Fatal("malformed binding accepted")
	}
	s.BindIPv4 = ""
	for _, profile := range []string{"", "udp", "auto", "tcp", "icmp", "gre", "ipip", "proto58", "proto58-echo", "l2tpv3"} {
		s.OuterProtocol = profile
		i.Link.Encapsulation = "native"
		var want []string
		if profile == "" || profile == "udp" || profile == "auto" {
			i.Link.Encapsulation = "udp"
			want = []string{"udp:192.0.2.1:5000"}
		}
		r, err := carrierResource(i)
		if err != nil || !slices.Equal((STL{}).Claims(r), want) {
			t.Fatal("profile claims", profile, err)
		}
	}
	if exactSTLLifecycleSpec(v, i) {
		t.Fatal("provider changes mutated selected configuration")
	}
	i.Link.Encapsulation = "udp"
	if _, err := carrierResource(i); err == nil {
		t.Fatal("mismatched encapsulation")
	}
}

func TestSpoofSavedLifecycle(t *testing.T) {
	i, v, status := spoofFixture(t)
	o, p, err := observedSTLInstance(v, i, status, nil)
	if err != nil || !o.Owned || o.State != protocol.InstanceActive || p.ExpectedRevision != providerRevision || p.ExpectedIncarnation != providerIncarnation {
		t.Fatal(o, p, err)
	}
	if _, err := selectSTLSavedMutation(v, i, p); err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(*stlResult){
		func(s *stlResult) { s.SavedConsistency = "same_saved_record_at_boundaries" },
		func(s *stlResult) { s.Link.ProviderIdentity.Revision = "r1:33333333333333333333333333333333" },
		func(s *stlResult) { s.Link.ThroughputInterface = "eth1" },
		func(s *stlResult) { s.Link.LocalActivationSupported = nil },
		func(s *stlResult) { s.LocalActivation = nil },
		func(s *stlResult) { s.LocalActivation = &stlLocalActivation{State: "down", IfIndex: 11} },
		func(s *stlResult) { s.Verified = false },
	} {
		bad := status
		change(&bad)
		if stlProviderActive(v, i, bad) || stlLifecycleWitness(v, i, bad) {
			t.Fatal("invalid activation accepted", bad.Link)
		}
	}
	drift := status
	drift.TXQueue = &stlTXQueueObservation{Saved: protocol.STLTXQueuePolicy{Managed: true, Packets: 500}}
	if stlProviderActive(v, i, drift) {
		t.Fatal("contradictory queue report accepted")
	}
	i.Link.TXQueue.Managed = true
	if exactSTLLifecycleSpec(v, i) {
		t.Fatal("saved queue change accepted")
	}
	i.Link.TXQueue.Managed = false
	i.Link.DesiredLifecycle = "paused"
	status.Link = i.Link.stlLink
	status.LocalActivation = &stlLocalActivation{State: "absent"}
	status.Verified = false
	paused, _, err := observedSTLInstance(v, i, status, nil)
	if err != nil || !paused.Owned || paused.State != protocol.InstanceStopped || paused.Revision == o.Revision || stlProviderActive(v, i, status) {
		t.Fatal(paused, err)
	}
	i.Link.ProviderIdentity.Revision = "r1:33333333333333333333333333333333"
	if _, err := selectSTLSavedMutation(v, i, p); err == nil {
		t.Fatal("stale write guard accepted")
	}
	i.Link.Spoof.PrivateMTU = protocol.STLMTUPolicy{Mode: "manual", Bytes: 1280}
	if exactSTLLifecycleSpec(v, i) {
		t.Fatal("private MTU change accepted")
	}
}

func TestSpoofPrivateAttachment(t *testing.T) {
	i, v, status := spoofFixture(t)
	k := kernelLink{Name: "stlsfixture", Alias: "stl:spoof:" + i.ID, Index: json.RawMessage("11")}
	s := STL{routeReads: &stlRouteReadback{
		intent: func(context.Context, string) (stlSavedIntent, error) { return i, nil },
		status: func(context.Context, string) (stlResult, error) { return status, nil },
		kernel: func(context.Context, bool) ([]kernelLink, error) { return []kernelLink{k}, nil },
	}}
	if name, err := s.ResolveRouteDestination(t.Context(), i.ID, "10.90.0.2"); err != nil || name != k.Name {
		t.Fatal(name, err)
	}
	if _, err := s.ResolveRouteDestination(t.Context(), i.ID, "10.90.0.3"); err == nil {
		t.Fatal("foreign destination admitted")
	}
	k.Index = json.RawMessage("12")
	if _, err := s.ResolveRouteAttachment(t.Context(), i.ID); err == nil {
		t.Fatal("replacement attachment")
	}
	raw := `[{"type":"1","dst":"10.90.0.2","protocol":"3","scope":"253","prefsrc":"10.90.0.1","table":"254","flags":[]}]`
	if preflightSTLRoutes([]byte(raw), v, k.Name) != nil || preflightSTLRoutes([]byte(raw), v, "eth1") == nil {
		t.Fatal("private route selection")
	}
	k.Name = "renamed"
	if got, err := selectedResourceKernel([]kernelLink{k}, i.ID, v.Link.Carrier.Interface); err != nil || got == nil {
		t.Fatal("renamed orphan missed", err)
	}
}

func TestSpoofCreatorFirstEnrollment(t *testing.T) {
	i, v, status := spoofFixture(t)
	before, guard, err := observedSTLInstance(v, i, status, nil)
	if err != nil {
		t.Fatal(err)
	}
	const pin = "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI"
	i.Link.Spoof.PeerPublicKey = pin
	i.Link.ProviderIdentity.Revision = "r1:33333333333333333333333333333333"
	status.Link = i.Link.stlLink
	after, _, err := observedSTLInstance(v, i, status, nil)
	if err != nil || !after.Owned || after.Identity != before.Identity || after.Revision == before.Revision || i.Link.Spoof.PeerPublicKey != pin {
		t.Fatal(after, err)
	}
	if _, err := selectSTLSavedMutation(v, i, guard); err == nil {
		t.Fatal("pre-enrollment guard admitted")
	}
	pinned, err := carrierResource(i)
	if err != nil {
		t.Fatal(err)
	}
	i.Link.Spoof.PeerPublicKey = "AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM"
	if exactCarrierIntent(pinned, i) {
		t.Fatal("peer replacement")
	}
	i.Link.Spoof.PeerPublicKey = ""
	if exactCarrierIntent(pinned, i) {
		t.Fatal("lost peer binding")
	}
	i.Link.Spoof.PeerPublicKey = pin
	i.Link.ProviderIdentity.Incarnation = "i1:33333333333333333333333333333333"
	if exactCarrierIntent(v, i) {
		t.Fatal("replacement creator")
	}
}
