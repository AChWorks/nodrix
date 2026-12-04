package protocol

import (
	"encoding/json"
	"net/netip"
	"testing"
)

func TestTypedOperationAndFingerprint(t *testing.T) {
	r := Resource{Engine: "stl", Instance: "lnk_0123456789abcdef0123456789abcdef", Link: &Link{Backend: "gre", UnderlayLocal: "192.0.2.1", UnderlayPeer: "192.0.2.2", Local: "10.0.0.1/30", Peer: "10.0.0.2/30"}}
	c := Command{Version: Version, ID: "op", Node: "node", Epoch: "epoch", Actor: "local-uid:0", Action: "ensure", Resource: r}
	if e := c.Validate(); e != nil {
		t.Fatal(e)
	}
	receipt := NewReceipt(c, "verified", "observed")
	if !receipt.Match(c) {
		t.Fatal("receipt not bound")
	}
	c.Fence++
	if receipt.Match(c) {
		t.Fatal("stale receipt accepted")
	}
	c.Action = "shell"
	if c.Validate() == nil {
		t.Fatal("arbitrary action admitted")
	}
	r.Instance = "../foreign"
	if r.Validate() == nil {
		t.Fatal("path-like resource identity admitted")
	}
}

func TestRouteBindingRequiresExplicitHostAndMetric(t *testing.T) {
	zero := uint32(0)
	valid := RouteBinding{LinkID: "lnk_11111111111111111111111111111111", Source: "192.0.2.1", Destination: "192.0.2.2", Metric: &zero}
	v := Resource{Engine: "route", Instance: "route-a", Route: &valid}
	if e := v.Validate(); e != nil {
		t.Fatal(e)
	}
	for _, change := range []func(*RouteBinding){
		func(r *RouteBinding) { r.Metric = nil },
		func(r *RouteBinding) { r.LinkID = "lo" },
		func(r *RouteBinding) { r.Destination = "0.0.0.0" },
		func(r *RouteBinding) { r.Destination = "192.0.2.2/24" },
		func(r *RouteBinding) { r.Destination = r.Source },
	} {
		r := valid
		change(&r)
		v.Route = &r
		if e := v.Validate(); e == nil {
			t.Fatalf("invalid route admitted: %+v", r)
		}
	}
}

func TestLogicalAddressTypedPayload(t *testing.T) {
	r := Resource{Engine: "address", Instance: "logical", Address: &LogicalAddress{IP: "192.0.2.1"}}
	if e := r.Validate(); e != nil {
		t.Fatal(e)
	}
	for _, ip := range []string{"127.0.0.1", "0.0.0.0", "224.0.0.1", "192.0.2.1/32", "2001:db8::1"} {
		r.Address.IP = ip
		if e := r.Validate(); e == nil {
			t.Fatal("invalid logical IP", ip)
		}
	}
	r.Address.IP = "192.0.2.1"
	r.Link = &Link{}
	if e := r.Validate(); e == nil {
		t.Fatal("mixed payload admitted")
	}
}

func TestVerifiedEffectRequiresMatchingObservation(t *testing.T) {
	v := Resource{Engine: "address", Instance: "source", Address: &LogicalAddress{IP: "192.0.2.1"}}
	for _, tc := range []struct{ action, observed string }{{"ensure", "present"}, {"adopt", "present"}, {"remove", "absent"}} {
		c := Command{Version: Version, ID: "op", Node: "node", Epoch: "epoch", Actor: "local-uid:0", Action: tc.action, Resource: v}
		r := NewReceipt(c, "verified", "test")
		if r.ValidateFor(c, "remote") == nil {
			t.Fatal("missing observation admitted", tc.action)
		}
		// Prior local-only evidence has no structured observation.
		// Retain it as history without synthesizing one.
		if err := r.ValidateFor(c, "local"); err != nil {
			t.Fatal(err)
		}
		r.Observed = tc.observed
		if err := r.ValidateFor(c, "remote"); err != nil {
			t.Fatal(err)
		}
		if tc.observed == "present" {
			r.Observed = "absent"
		} else {
			r.Observed = "present"
		}
		if r.ValidateFor(c, "remote") == nil || r.ValidateFor(c, "local") == nil {
			t.Fatal("contradictory observation admitted", tc.action)
		}
	}
}

func TestPollInventoryDoesNotImposeEngineAllowlist(t *testing.T) {
	p := PollRequest{Version: Version, Node: "node", Epoch: "epoch", ConfiguredAdapters: []string{}}
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	p.ConfiguredAdapters = []string{"future-adapter", "address", "vendor_engine"}
	if err := p.Validate(); err != nil {
		t.Fatal("valid future adapter identity denied", err)
	}
	for _, invalid := range [][]string{nil, {"address", "address"}, {"../foreign"}} {
		p.ConfiguredAdapters = invalid
		if err := p.Validate(); err == nil {
			t.Fatal("invalid report admitted", invalid)
		}
	}
}

func TestBackhaulEndpointProfiles(t *testing.T) {
	tests := []struct {
		name, tunnel, entry, backend, role string
		valid                              bool
	}{
		{"numeric", "127.0.0.1:9000", "127.0.0.1:9001", "127.0.0.1:9002", "server", true},
		{"distinct local IP same port", "127.0.0.1:9000", "127.0.0.2:9000", "backend.internal.:9002", "server", true},
		{"wildcard entry", "127.0.0.1:9000", ":9001", "backend:9002", "server", true},
		{"wildcard control", "0.0.0.0:9000", "[::]:9001", "backend:9002", "server", true},
		{"canonical mapped overlap", "127.0.0.1:9000", "[::ffff:127.0.0.1]:9000", "backend:9002", "server", false},
		{"canonical IPv6 overlap", "[2001:db8::1]:9000", "[2001:0db8::1]:9000", "backend:9002", "server", false},
		{"wildcard overlaps IPv4", "[::]:9000", "127.0.0.1:9000", "backend:9002", "server", false},
		{"wildcard overlaps IPv6", "0.0.0.0:9000", "[::1]:9000", "backend:9002", "server", false},
		{"DNS local bind not stable", "host:9000", "127.0.0.1:9001", "backend:9002", "server", false},
		{"mapped multicast", "[::ffff:224.0.0.1]:9000", "127.0.0.1:9001", "backend:9002", "server", false},
		{"DNS remote", "engine.example:9000", "", "", "client", true},
		{"single label remote", "localhost:9000", "", "", "client", true},
		{"wildcard remote", ":9000", "", "", "client", false},
		{"mapped unspecified remote", "[::ffff:0.0.0.0]:9000", "", "", "client", false},
		{"invalid port", "engine.example:65536", "", "", "client", false},
		{"injection", "engine=example:9000", "", "", "client", false},
		{"invalid label", "engine..example:9000", "", "", "client", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := Resource{Engine: "backhaul", Instance: "profile", Backhaul: &Backhaul{Role: tc.role, Transport: "tcp", Tunnel: tc.tunnel, Entry: tc.entry, Backend: tc.backend, Credential: "fixture"}}
			if err := r.Validate(); (err == nil) != tc.valid {
				t.Fatalf("valid=%t; got %v", tc.valid, err)
			}
		})
	}
}

func TestCanonicalNumericEndpoint(t *testing.T) {
	for _, tc := range []struct{ raw, want string }{
		{"192.0.2.1:9000", "192.0.2.1:9000"},
		{"[192.0.2.1]:9000", "192.0.2.1:9000"},
		{"[::ffff:192.0.2.1]:9000", "192.0.2.1:9000"},
		{"[::ffff:c000:201]:9000", "192.0.2.1:9000"},
		{"[2001:0db8::1]:9000", "[2001:db8::1]:9000"},
		{"127.0.0.1:65535", "127.0.0.1:65535"},
	} {
		t.Run(tc.raw, func(t *testing.T) {
			got, ok := ParseNumericEndpoint(tc.raw)
			if !ok || got != netip.MustParseAddrPort(tc.want) || !dialEndpoint(tc.raw) {
				t.Fatal("numeric intent disagreement", got, ok)
			}
			if canonical, ok := CanonicalNumericEndpoint(got); !ok || canonical != got {
				t.Fatal("not idempotent", canonical, ok)
			}
		})
	}
	for _, raw := range []string{
		"", "invalid", "192.0.2.1", "[::ffff:192.0.2.1]", "192.0.2.1:0", "192.0.2.1:65536", "192.0.2.1:-1", "192.0.2.1:abc", "192.0.2.1:1:2",
		":9000", "0.0.0.0:9000", "[::]:9000", "[::ffff:0.0.0.0]:9000",
		"224.0.0.1:9000", "[ff02::1]:9000", "[::ffff:224.0.0.1]:9000",
		"[fe80::1%eth0]:9000", "[::ffff:192.0.2.1%eth0]:9000",
	} {
		t.Run(raw, func(t *testing.T) {
			if got, ok := ParseNumericEndpoint(raw); ok || got.IsValid() || dialEndpoint(raw) {
				t.Fatal("invalid destination admitted", got, ok)
			}
		})
	}
	for _, raw := range []string{"localhost:9000", "engine.example.:9000"} {
		if got, ok := ParseNumericEndpoint(raw); ok || got.IsValid() || !dialEndpoint(raw) {
			t.Fatal("DNS intent and numeric evidence conflated", raw, got, ok)
		}
	}
	if got, ok := CanonicalNumericEndpoint(netip.AddrPort{}); ok || got.IsValid() {
		t.Fatal("invalid zero value admitted", got, ok)
	}
}

func TestLocalEvidenceWriterGeneration(t *testing.T) {
	c := Command{Version: Version, ID: "local-evidence", Node: "node", Epoch: "epoch", Actor: "local-uid:0", Action: "inspect", Resource: Resource{Engine: "address", Instance: "source", Address: &LogicalAddress{IP: "192.0.2.1"}}}
	// The exact historical ordinary representation omits the new field.
	legacy := []byte(`{"version":1,"id":"local-evidence","node":"node","epoch":"epoch","fence":0,"actor":"local-uid:0","action":"inspect","resource":{"engine":"address","instance":"source","address":{"ip":"192.0.2.1"}}}`)
	if c.Fingerprint() != Digest(legacy) {
		t.Fatal("ordinary local fingerprint changed")
	}
	for _, state := range []string{"verified", "uncertain", "rejected"} {
		r := NewReceipt(c, state, "fixture")
		if err := r.ValidateFor(c, "local"); err != nil {
			t.Fatal("ordinary local evidence denied", state, err)
		}
		bound := c
		bound.WriterGeneration = Digest([]byte("writer"))
		r = NewReceipt(bound, state, "fixture")
		if r.ValidateFor(bound, "local") == nil {
			t.Error("nonempty local generation accepted", state)
		}
		if err := r.ValidateFor(bound, "remote"); err != nil {
			t.Error("historical remote generation rejected", state, err)
		}
	}
}

func TestLegacyRouteAttachmentProjectionPreservesWire(t *testing.T) {
	metric := uint32(0)
	v := Resource{Engine: "route", Instance: "route-a", Route: &RouteBinding{LinkID: "lnk_11111111111111111111111111111111", Source: "192.0.2.1", Destination: "192.0.2.2", Metric: &metric}}
	const want = `{"engine":"route","instance":"route-a","route":{"link_id":"lnk_11111111111111111111111111111111","source":"192.0.2.1","destination":"192.0.2.2","metric":0}}`
	raw, err := json.Marshal(v)
	if err != nil || string(raw) != want || v.Route.Attachment().Key() != "stl:"+v.Route.LinkID {
		t.Fatal("legacy wire, resource key or attachment projection changed", string(raw), err)
	}
	var historical Resource
	if err = json.Unmarshal([]byte(want), &historical); err != nil || historical.Validate() != nil {
		t.Fatal("historical route rejected", err)
	}
	c := Command{Version: Version, ID: "route-op", Node: "node", Epoch: "epoch", Actor: "fixture-owner", Resource: historical, Action: "ensure"}
	receipt := NewReceipt(c, "verified", "fixture route")
	receipt.Observed = "present"
	c.Resource = v
	if receipt.ValidateFor(c, "remote") != nil || !receipt.Match(c) || v.Route.Attachment() != historical.Route.Attachment() {
		t.Fatal("legacy receipt or dependency identity changed")
	}
}

func TestTypedRouteAttachmentWireIdentity(t *testing.T) {
	metric := uint32(20)
	legacy := Resource{Engine: "route", Instance: "route-a", Route: &RouteBinding{LinkID: "lnk_11111111111111111111111111111111", Source: "192.0.2.1", Destination: "192.0.2.2", Metric: &metric}}
	typed := legacy
	binding := *legacy.Route
	ref := binding.Attachment()
	binding.LinkID = ""
	binding.AttachmentRef = &ref
	typed.Route = &binding
	if typed.Validate() != nil || !typed.UsesTypedAttachment() || legacy.UsesTypedAttachment() || typed.Route.Attachment() != legacy.Route.Attachment() {
		t.Fatal("attachment projection mismatch")
	}
	raw, err := json.Marshal(typed)
	const want = `{"engine":"route","instance":"route-a","route":{"attachment":{"engine":"stl","instance":"lnk_11111111111111111111111111111111"},"source":"192.0.2.1","destination":"192.0.2.2","metric":20}}`
	if err != nil || string(raw) != want {
		t.Fatal(string(raw), err)
	}
	var roundTrip Resource
	if err = json.Unmarshal(raw, &roundTrip); err != nil || roundTrip.Validate() != nil || roundTrip.Route.Attachment() != ref {
		t.Fatal(roundTrip, err)
	}
	c := Command{Version: Version, ID: "route-op", Node: "node", Epoch: "epoch", Actor: "fixture", Action: "ensure", Resource: legacy}
	legacyReceipt := NewReceipt(c, "verified", "fixture")
	c.Resource = typed
	if legacyReceipt.Match(c) || !c.UsesTypedAttachment() {
		t.Fatal("distinct wire identities conflated")
	}
	for _, invalid := range []RouteBinding{
		{LinkID: legacy.Route.LinkID, AttachmentRef: &ref, Source: binding.Source, Destination: binding.Destination, Metric: &metric},
		{Source: binding.Source, Destination: binding.Destination, Metric: &metric},
		{AttachmentRef: &AttachmentRef{Engine: "stl", Instance: "eth0"}, Source: binding.Source, Destination: binding.Destination, Metric: &metric},
		{AttachmentRef: &AttachmentRef{Engine: "route", Instance: "route-a"}, Source: binding.Source, Destination: binding.Destination, Metric: &metric},
		{AttachmentRef: &AttachmentRef{Engine: "../engine", Instance: "peer"}, Source: binding.Source, Destination: binding.Destination, Metric: &metric},
	} {
		v := typed
		v.Route = &invalid
		if v.Validate() == nil {
			t.Fatalf("invalid attachment admitted: %+v", invalid)
		}
	}
	// A future provider identity is syntactically valid; only a verified
	// local adapter can resolve it to a native attachment.
	binding.AttachmentRef = &AttachmentRef{Engine: "wireguard", Instance: "peer-a"}
	if typed.Validate() != nil {
		t.Fatal("generic attachment syntax coupled to STL")
	}
	c.Resource = legacy
	c.RouteTransition = &RouteTransition{Guard: typed}
	if !c.UsesTypedAttachment() {
		t.Fatal("typed guard was not negotiated")
	}
}
