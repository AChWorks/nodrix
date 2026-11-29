package protocol

import "testing"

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
