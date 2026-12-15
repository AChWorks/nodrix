package main

import (
	"net/url"
	"slices"
	"testing"

	"github.com/AChWorks/nodrix/internal/controller"
)

func TestConnectionDraftTransition(t *testing.T) {
	v := url.Values{"node_a": {"node-a"}, "node_b": {"node-b"}, "connectivity": {"new"}, "mode": {"gre"}, "transfer": {"backhaul:tcp"}, "workflow_id": {"one"}, "name": {"keep name"}, "mtu_mode": {"manual"}, "mtu_bytes": {"1420"}, "accept_udp": {"no"}, "gre_key": {"0"}, "credential_a": {"existing"}, "entry": {"0.0.0.0:12345", "0.0.0.0:12346"}}
	if transitionConnectionDraft(v) {
		t.Fatal("first configuration reported selection change")
	}
	applyPanelConnectionSuggestions(v, map[string]string{"underlay_a": "192.0.2.1", "underlay_b": "192.0.2.2", "prefix_a": "10.1.0.1/30", "prefix_b": "10.1.0.2/30", "control_port": "50000"})
	if connectionOrigin(v, "prefix_a") != "automatic" {
		t.Fatal("suggestion origin missing")
	}
	v.Set("control_port", "0")
	v.Set("underlay_b", "198.51.100.9")
	v.Set("node_b", "node-c")
	if !transitionConnectionDraft(v) {
		t.Fatal("changed selection not recognized")
	}
	if v.Get("underlay_a") != "192.0.2.1" || connectionOrigin(v, "underlay_a") != "automatic" ||
		v.Get("underlay_b") != "198.51.100.9" || connectionOrigin(v, "underlay_b") != "custom" ||
		v.Get("control_port") != "0" || connectionOrigin(v, "control_port") != "custom" ||
		v.Get("prefix_a") != "" || v.Get("prefix_b") != "" ||
		v.Get("name") != "keep name" || v.Get("mtu_bytes") != "1420" || v.Get("gre_key") != "0" ||
		v.Get("accept_udp") != "no" || v.Get("credential_a") != "existing" || len(v["entry"]) != 2 {
		t.Fatal("dependent regeneration lost explicit/unaffected settings", v)
	}
	if transitionConnectionDraft(v) {
		t.Fatal("same selection was not idempotent")
	}
	applyPanelConnectionSuggestions(v, map[string]string{"prefix_a": "10.2.0.1/30", "prefix_b": "10.2.0.2/30", "control_port": "50001"})
	if v.Get("control_port") != "0" || connectionOrigin(v, "prefix_b") != "automatic" {
		t.Fatal("manual zero replaced")
	}
	// Changing only the transfer leaves the private-link pair untouched.
	v.Set("transfer", "frp")
	if !transitionConnectionDraft(v) || v.Get("prefix_a") != "10.2.0.1/30" || v.Get("prefix_b") != "10.2.0.2/30" {
		t.Fatal("unaffected link changed")
	}
	// Clearing a field explicitly permits a new suggestion, but not
	// overwriting the separately entered peer or a native option.
	v.Del("control_port")
	transitionConnectionDraft(v)
	applyPanelConnectionSuggestions(v, map[string]string{"control_port": "50010", "underlay_b": "192.0.2.3"})
	if v.Get("control_port") != "50010" || connectionOrigin(v, "control_port") != "automatic" || v.Get("underlay_b") != "198.51.100.9" {
		t.Fatal("explicit reset failed")
	}
}

func TestConnectionDraftReuseSelection(t *testing.T) {
	v := url.Values{"node_a": {"node-a"}, "node_b": {"node-b"}, "connectivity": {"existing"}, "mode": {"gre"}, "transfer": {"none"}}
	transitionConnectionDraft(v)
	keep := selectionJSON(controller.InspectSelection{Node: "node-a", Resource: "stl:one", Source: "central", OperationID: "op-one"})
	old := selectionJSON(controller.InspectSelection{Node: "node-b", Resource: "stl:two", Source: "returned", OperationID: "op-two"})
	v["reuse"] = []string{keep, old}
	v.Set("node_b", "node-c")
	transitionConnectionDraft(v)
	if !slices.Equal(v["reuse"], []string{keep}) {
		t.Fatal("unaffected exact reuse selection lost", v["reuse"])
	}
	v.Set("connectivity", "direct")
	transitionConnectionDraft(v)
	if len(v["reuse"]) != 0 {
		t.Fatal("stale dependency crossed path selection")
	}
}

func TestConnectionTransferEndpointProjection(t *testing.T) {
	v := connectionFixtureForm()
	e := connectionTransferEndpoints(v)
	if !e.ValidSide || e.ServerNode != v.Get("node_a") || e.Bind != "10.211.0.1:19941" || e.Dial != e.Bind {
		t.Fatal(e)
	}
	v.Set("server_side", "b")
	e = connectionTransferEndpoints(v)
	if e.ServerNode != v.Get("node_b") || e.Dial != "10.211.0.2:19941" {
		t.Fatal(e)
	}
	v.Set("control_bind", "0.0.0.0:19941")
	d, err := connectionFormDraft(v)
	e = connectionTransferEndpoints(v)
	if err != nil || d.Transfer[0].Resource.Backhaul.Tunnel != e.Bind || d.Transfer[1].Resource.Backhaul.Tunnel != e.Dial {
		t.Fatal("compiler differs from presentation", err, e)
	}
	v.Set("connectivity", "direct")
	v.Set("underlay_b", "2001:db8::17")
	e = connectionTransferEndpoints(v)
	if e.Bind != "0.0.0.0:19941" || e.Dial != "[2001:db8::17]:19941" {
		t.Fatal("independent bind override lost", e)
	}
	v.Set("connectivity", "existing")
	if e = connectionTransferEndpoints(v); e.Dial != "" {
		t.Fatal("existing path fabricated host", e)
	}
	v.Set("server_host", "example.invalid")
	v.Set("control_dial", "192.0.2.17:1234")
	if e = connectionTransferEndpoints(v); e.Host != "example.invalid" || e.Dial != "192.0.2.17:1234" {
		t.Fatal("explicit dial changed", e)
	}
	v.Set("server_side", "invalid")
	if connectionTransferEndpoints(v).ValidSide {
		t.Fatal("invalid role accepted")
	}
}
