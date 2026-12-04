package evidence

import (
	"encoding/json"
	"net"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/protocol"
)

func pairFixture() NativeL3Pair {
	a, b := "lnk_11111111111111111111111111111111", "lnk_22222222222222222222222222222222"
	m1, m2 := uint32(0), uint32(100)
	return NativeL3Pair{ID: "pair", Revision: 2,
		AtoB: DirectedRouteIntent{Node: NodeRef{"node-a", "epoch-a"}, Fence: 0, PeerLinkID: b,
			Resource: protocol.Resource{Engine: "route", Instance: "out-a", Route: &protocol.RouteBinding{LinkID: a, Source: "192.0.2.1", Destination: "192.0.2.2", Metric: &m1}}},
		BtoA: DirectedRouteIntent{Node: NodeRef{"node-b", "epoch-b"}, Fence: 7, PeerLinkID: a,
			Resource: protocol.Resource{Engine: "route", Instance: "out-b", Route: &protocol.RouteBinding{LinkID: b, Source: "192.0.2.2", Destination: "192.0.2.1", Metric: &m2}}},
	}
}

func routeSample(d DirectedRouteIntent) *ManagedRouteEvidence {
	r := *d.Resource.Route
	m := *r.Metric
	r.Metric = &m
	f := d.Fence
	start := time.Unix(100, 0).UTC()
	return &ManagedRouteEvidence{Node: d.Node.Node, Epoch: d.Node.Epoch, Resource: d.Resource.Key(), Route: &r, Fence: &f, StartedAt: start, ObservedAt: start.Add(time.Second),
		PeerState: "unmeasured", Reading: &engine.NativeRouteEvidence{SlotState: "verified", ExpectedDevice: "stltest",
			Selection: &engine.RouteSelection{State: "selected", Source: r.Source, Destination: r.Destination, Context: engine.LocalIPv4FIBContext, UID: 42, Table: "254", Device: "stltest", Metric: &m}}}
}

func TestNativeL3PairTopology(t *testing.T) {
	for _, tc := range []struct {
		name, topology string
		change         func(*NativeL3Pair)
	}{
		{"symmetric", "symmetric", nil},
		{"asymmetric", "asymmetric", func(p *NativeL3Pair) {
			p.BtoA.Resource.Route.LinkID = "lnk_33333333333333333333333333333333"
			p.BtoA.PeerLinkID = "lnk_44444444444444444444444444444444"
		}},
		{"same_local_ids_not_proof", "asymmetric", func(p *NativeL3Pair) { p.BtoA.Resource.Route.LinkID = p.AtoB.Resource.Route.LinkID }},
		{"unknown_peer", "unknown", func(p *NativeL3Pair) { p.BtoA.PeerLinkID = "" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := pairFixture()
			if tc.change != nil {
				tc.change(&p)
			}
			a, b := routeSample(p.AtoB), routeSample(p.BtoA)
			b.StartedAt = b.StartedAt.Add(24 * time.Hour)
			b.ObservedAt = b.ObservedAt.Add(24 * time.Hour)
			got, err := p.AssessRoutes(a, b)
			if err != nil || got.TopologyIntent != tc.topology || got.PairID != p.ID || got.Revision != p.Revision ||
				got.AtoB.State != "selected" || got.BtoA.State != "selected" ||
				got.PayloadState != "unmeasured" || got.ControlState != "unmeasured" ||
				!got.BtoA.ObservedAt.Equal(b.ObservedAt) || got.AtoB.UID == nil || *got.AtoB.UID != 42 {
				t.Fatalf("%+v %v", got, err)
			}
		})
	}
	for _, tc := range []struct {
		name   string
		change func(*NativeL3Pair)
	}{
		{"same_node", func(p *NativeL3Pair) { p.BtoA.Node.Node = p.AtoB.Node.Node }},
		{"wrong_logical_end", func(p *NativeL3Pair) { p.BtoA.Resource.Route.Source = "192.0.2.9" }},
		{"missing_metric", func(p *NativeL3Pair) { p.BtoA.Resource.Route.Metric = nil }},
		{"bad_peer_id", func(p *NativeL3Pair) { p.AtoB.PeerLinkID = "foreign" }},
		{"negative_fence", func(p *NativeL3Pair) { p.AtoB.Fence = -1 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := pairFixture()
			tc.change(&p)
			if _, err := p.AssessRoutes(nil, nil); err == nil {
				t.Fatal("invalid pair accepted")
			}
		})
	}
}

func TestRouteAssessmentIdentityAndIsolation(t *testing.T) {
	for _, tc := range []struct {
		name, state, reason string
		change              func(*ManagedRouteEvidence)
	}{
		{"node", "unknown", "observation_identity_unverified", func(o *ManagedRouteEvidence) { o.Node = "other" }},
		{"epoch", "unknown", "observation_identity_unverified", func(o *ManagedRouteEvidence) { o.Epoch = "old" }},
		{"resource", "unknown", "observation_identity_unverified", func(o *ManagedRouteEvidence) { o.Resource = "route:other" }},
		{"fence", "unknown", "observation_identity_unverified", func(o *ManagedRouteEvidence) { *o.Fence++ }},
		{"missing_fence", "unknown", "observation_identity_unverified", func(o *ManagedRouteEvidence) { o.Fence = nil }},
		{"metric", "unknown", "observation_identity_unverified", func(o *ManagedRouteEvidence) { *o.Route.Metric++ }},
		{"link", "unknown", "observation_identity_unverified", func(o *ManagedRouteEvidence) { o.Route.LinkID = "lnk_33333333333333333333333333333333" }},
		{"source", "unknown", "observation_identity_unverified", func(o *ManagedRouteEvidence) { o.Route.Source = "192.0.2.9" }},
		{"interval", "unknown", "observation_interval_invalid", func(o *ManagedRouteEvidence) { o.ObservedAt = o.StartedAt.Add(-time.Second) }},
		{"pending", "unknown", "pending_effect", func(o *ManagedRouteEvidence) { o.Reason = "pending_effect" }},
		{"no_reading", "unknown", "route_reading_unavailable", func(o *ManagedRouteEvidence) { o.Reading = nil }},
		{"absent", "absent", "absent slot", func(o *ManagedRouteEvidence) {
			o.Reading = &engine.NativeRouteEvidence{SlotState: "absent", SlotDetail: "absent slot"}
		}},
		{"ambiguous", "present_unverified", "ambiguous", func(o *ManagedRouteEvidence) {
			o.Reading = &engine.NativeRouteEvidence{SlotState: "present_unverified", SlotDetail: "ambiguous"}
		}},
		{"unknown_metric", "unknown", "unknown metric", func(o *ManagedRouteEvidence) {
			o.Reading = &engine.NativeRouteEvidence{SlotState: "unknown", SlotDetail: "unknown metric"}
		}},
		{"wrong_context", "unknown", "lookup_context_unverified", func(o *ManagedRouteEvidence) { o.Reading.Selection.Context = "other" }},
		{"wrong_lookup", "unknown", "lookup_context_unverified", func(o *ManagedRouteEvidence) { o.Reading.Selection.Source = "192.0.2.9" }},
		{"missing_lookup", "unknown", "lookup_context_unverified", func(o *ManagedRouteEvidence) { o.Reading.Selection = nil }},
		{"different", "different", "different_table_or_device", func(o *ManagedRouteEvidence) {
			o.Reading.Selection.State = "different"
			o.Reading.Selection.Reason = "different_table_or_device"
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := pairFixture()
			a, b := routeSample(p.AtoB), routeSample(p.BtoA)
			tc.change(a)
			got, err := p.AssessRoutes(a, b)
			if err != nil || got.AtoB.State != tc.state || got.AtoB.Reason != tc.reason || got.BtoA.State != "selected" || got.PayloadState != "unmeasured" {
				t.Fatalf("%+v %v", got, err)
			}
		})
	}
	p := pairFixture()
	b := routeSample(p.BtoA)
	b.Reading.Selection.LinkDown = true
	got, err := p.AssessRoutes(nil, b)
	if err != nil || got.AtoB.Reason != "missing_observation" || got.BtoA.State != "selected" || !got.BtoA.LinkDown || got.PayloadState != "unmeasured" {
		t.Fatalf("%+v %v", got, err)
	}
}

func controlFixture(p NativeL3Pair, d Direction) (BackhaulControlEnd, BackhaulControlEnd) {
	send, recv, _ := p.directions(d)
	endpoint := send.Resource.Route.Destination + ":9000"
	return BackhaulControlEnd{Node: recv.Node, Resource: protocol.Resource{Engine: "backhaul", Instance: "listener", Backhaul: &protocol.Backhaul{Role: protocol.BackhaulServer, Transport: protocol.BackhaulTCP, Tunnel: endpoint, Entry: ":9001", Backend: "127.0.0.1:9002", Credential: "fixture-ref"}}},
		BackhaulControlEnd{Node: send.Node, Resource: protocol.Resource{Engine: "backhaul", Instance: "dialer", Backhaul: &protocol.Backhaul{Role: protocol.BackhaulClient, Transport: protocol.BackhaulTCP, Tunnel: endpoint, Credential: "other-local-ref"}}}
}

func TestBackhaulControlDirectionAndBinding(t *testing.T) {
	for _, d := range []Direction{AtoB, BtoA} {
		p := pairFixture()
		for _, tc := range []struct {
			name, state string
			change      func(*BackhaulControlEnd, *BackhaulControlEnd)
		}{
			{"logical", "intent_matches", nil},
			{"mapped", "intent_matches", func(l, c *BackhaulControlEnd) {
				host, port, _ := net.SplitHostPort(c.Resource.Backhaul.Tunnel)
				c.Resource.Backhaul.Tunnel = net.JoinHostPort("::ffff:"+host, port)
			}},
			{"mapped_other", "different", func(l, c *BackhaulControlEnd) { c.Resource.Backhaul.Tunnel = "[::ffff:192.0.2.9]:9000" }},
			{"wildcard", "intent_matches", func(l, c *BackhaulControlEnd) { l.Resource.Backhaul.Tunnel = ":9000" }},
			{"other_port", "different", func(l, c *BackhaulControlEnd) { l.Resource.Backhaul.Tunnel = ":9003" }},
			{"external", "different", func(l, c *BackhaulControlEnd) { c.Resource.Backhaul.Tunnel = "192.0.2.9:9000" }},
			{"hostname", "unverified", func(l, c *BackhaulControlEnd) { c.Resource.Backhaul.Tunnel = "example.test:9000" }},
		} {
			t.Run(string(d)+"/"+tc.name, func(t *testing.T) {
				l, c := controlFixture(p, d)
				if tc.change != nil {
					tc.change(&l, &c)
				}
				got, err := p.BackhaulControl(l, c)
				if err != nil || got.PairID != p.ID || got.PairRevision != p.Revision || got.BindingState != tc.state || got.Initiation != d || got.SessionState != "unmeasured" || got.Dialer != c.Node || got.Listener != l.Node {
					t.Fatalf("%+v %v", got, err)
				}
				if tc.state == "intent_matches" {
					if len(got.ControlDirections) != 2 || got.ControlDirections[0] != d || got.ControlDirections[1] != opposite(d) {
						t.Fatalf("%+v", got)
					}
				} else if len(got.ControlDirections) != 0 {
					t.Fatal("unqualified endpoint acquired path dependencies")
				}
			})
		}
	}
	p := pairFixture()
	l, c := controlFixture(p, AtoB)
	if _, err := p.BackhaulControl(c, l); err == nil {
		t.Fatal("role swap accepted")
	}
	c.Node.Epoch = "old"
	if _, err := p.BackhaulControl(l, c); err == nil {
		t.Fatal("stale control identity accepted")
	}
}

func TestTypedAsymmetricPairEvidence(t *testing.T) {
	p := pairFixture()
	// A sends over STL, B sends over a separate provider. Peer attachment
	// references describe the receiving interface, not the reverse path.
	p.BtoA.Resource.Route.LinkID = ""
	p.BtoA.Resource.Route.AttachmentRef = &protocol.AttachmentRef{Engine: "wireguard", Instance: "b-wg"}
	p.BtoA.PeerLinkID = ""
	p.BtoA.PeerAttachment = &protocol.AttachmentRef{Engine: "wireguard", Instance: "a-wg"}
	a, b := routeSample(p.AtoB), routeSample(p.BtoA)
	raw, _ := json.Marshal(p.BtoA.Resource)
	b.SpecSHA256 = protocol.Digest(raw)
	got, err := p.AssessRoutes(a, b)
	if err != nil || got.TopologyIntent != "asymmetric" || got.AtoB.State != "selected" || got.BtoA.State != "selected" || got.PayloadState != "unmeasured" || got.ControlState != "unmeasured" {
		t.Fatal(got, err)
	}
	b.SpecSHA256 = ""
	got, err = p.AssessRoutes(a, b)
	if err != nil || got.BtoA.State != "unknown" || got.AtoB.State != "selected" {
		t.Fatal("typed evidence without exact digest qualified", got, err)
	}
	b.SpecSHA256 = protocol.Digest(raw)
	b.Route.AttachmentRef = &protocol.AttachmentRef{Engine: "wireguard", Instance: "other"}
	got, err = p.AssessRoutes(a, b)
	if err != nil || got.BtoA.State != "unknown" || got.AtoB.State != "selected" {
		t.Fatal("foreign attachment qualified", got, err)
	}
}
