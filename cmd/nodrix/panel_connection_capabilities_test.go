package main

import (
	"bytes"
	"net/url"
	"strings"
	"testing"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
)

func connectionProfileDiscovery(node string, adapters ...engine.AdapterCapability) *controller.NodeDiscovery {
	return &controller.NodeDiscovery{
		Node:      node,
		Selection: controller.RetainedSelection{State: "unique_retained", NodeEnrolled: true},
		Source:    &evidence.SourceFreshness{State: "recent"},
		Receipt:   &evidence.ReceiptFreshness{State: "recent"},
		Report:    &evidence.CapabilityEvidence{State: "complete", Adapters: adapters},
	}
}

func profileAdapter(name string, profiles ...engine.ModeProfile) engine.AdapterCapability {
	return engine.AdapterCapability{Adapter: name, Profiles: profiles}
}

func profile(mode, role string) engine.ModeProfile {
	return engine.ModeProfile{Mode: mode, Role: role}
}

func connectionProfilePair() (*controller.NodeDiscovery, *controller.NodeDiscovery) {
	a := connectionProfileDiscovery("node-a",
		profileAdapter("stl", profile("ipip", "peer")),
		profileAdapter("backhaul", profile("tcp", "server")),
		profileAdapter("frp", profile("tcp", "client")))
	b := connectionProfileDiscovery("node-b",
		profileAdapter("stl", profile("ipip", "peer")),
		profileAdapter("backhaul", profile("tcp", "client")),
		profileAdapter("frp", profile("tcp", "server")))
	return a, b
}

func profileDraft(values url.Values, a, b *controller.NodeDiscovery) *panelConnectionDraft {
	d := newPanelConnectionDraft(values)
	d.Capabilities = []panelConnectionCapability{connectionCapability("node-a", a), connectionCapability("node-b", b)}
	qualifyConnectionChoices(d)
	return d
}

func TestConnectionProfileSuggestions(t *testing.T) {
	a, b := connectionProfilePair()
	values := url.Values{"node_a": {"node-a"}, "node_b": {"node-b"}, "connectivity": {"new"}, "credential_a": {"manual"}, "name": {"kept"}}
	d := profileDraft(values, a, b)
	if d.Values.Get("mode") != "ipip" || d.Values.Get("configured_mode") != "ipip" || d.Values.Get("transfer") != "none" {
		t.Fatalf("unexpected unspecified defaults: %v", d.Values)
	}
	if d.ModeEvidence["ipip"] != "reported" || d.ModeEvidence["gre"] != "not_reported" ||
		d.TransferEvidence["backhaul:tcp"] != "server_a" || d.TransferEvidence["frp"] != "server_b" ||
		d.Values.Get("credential_a") != "manual" || d.Values.Get("name") != "kept" {
		t.Fatalf("unexpected role matches or draft mutation: %+v %+v", d.ModeEvidence, d.TransferEvidence)
	}
	explicit := profileDraft(url.Values{"node_a": {"node-a"}, "node_b": {"node-b"}, "connectivity": {"new"}, "mode": {"gre"}, "transfer": {"frp"}}, a, b)
	if explicit.Values.Get("mode") != "gre" || explicit.Values.Get("transfer") != "frp" {
		t.Fatal("explicit choices changed", explicit.Values)
	}
	explicit.Values.Set("frp_client_protocol", "quic")
	qualifyConnectionChoices(explicit)
	if explicit.TransferEvidence["frp"] != "not_reported" {
		t.Fatal("TCP profile presented for QUIC")
	}
	explicit.Values.Set("frp_client_protocol", "wss")
	a.Report.Adapters[2].Profiles = []engine.ModeProfile{profile("wss", "client")}
	b.Report.Adapters[2].Profiles = []engine.ModeProfile{profile("websocket", "server")}
	qualifyConnectionChoices(explicit)
	if explicit.TransferEvidence["frp"] != "server_b" {
		t.Fatal("WSS needs WebSocket on the server after TLS termination")
	}
	b.Report.Adapters[1].Profiles = []engine.ModeProfile{profile("tcp", "server")}
	mismatch := profileDraft(url.Values{"node_a": {"node-a"}, "node_b": {"node-b"}, "connectivity": {"new"}, "mode": {"gre"}, "transfer": {"backhaul:tcp"}}, a, b)
	if mismatch.TransferEvidence["backhaul:tcp"] != "not_reported" || mismatch.Values.Get("transfer") != "backhaul:tcp" {
		t.Fatal("role mismatch must remain a manual option", mismatch.TransferEvidence)
	}
	a.Report.Adapters[0].Profiles = append(a.Report.Adapters[0].Profiles, profile("gre", "peer"))
	b.Report.Adapters[0].Profiles = append(b.Report.Adapters[0].Profiles, profile("gre", "peer"))
	ambiguous := profileDraft(url.Values{"node_a": {"node-a"}, "node_b": {"node-b"}, "connectivity": {"new"}}, a, b)
	if ambiguous.Values.Get("mode") != "gre" || ambiguous.ModeEvidence["gre"] != "reported" || ambiguous.ModeEvidence["ipip"] != "reported" {
		t.Fatal("ambiguous evidence should retain existing fallback", ambiguous.Values)
	}
}

func TestConnectionProfileEvidenceMustBeQualified(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*controller.NodeDiscovery)
	}{
		{"missing", func(r *controller.NodeDiscovery) { r.Report = nil }},
		{"wrong node", func(r *controller.NodeDiscovery) { r.Node = "other" }},
		{"partial traversal", func(r *controller.NodeDiscovery) { r.Report.State = "partial" }},
		{"unordered", func(r *controller.NodeDiscovery) { r.Selection.State = "partial_retained" }},
		{"not enrolled", func(r *controller.NodeDiscovery) { r.Selection.NodeEnrolled = false }},
		{"revoked", func(r *controller.NodeDiscovery) { r.Selection.NodeRevoked = true }},
		{"stale source", func(r *controller.NodeDiscovery) { r.Source.State = "stale" }},
		{"unknown source", func(r *controller.NodeDiscovery) { r.Source = nil }},
		{"stale receipt", func(r *controller.NodeDiscovery) { r.Receipt.State = "stale" }},
		{"unknown receipt", func(r *controller.NodeDiscovery) { r.Receipt = nil }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, b := connectionProfilePair()
			tc.mutate(b)
			d := profileDraft(url.Values{"node_a": {"node-a"}, "node_b": {"node-b"}, "connectivity": {"new"}}, a, b)
			if d.ModeEvidence != nil || d.TransferEvidence != nil || d.Values.Get("mode") != "gre" {
				t.Fatalf("unqualified report influenced choices: %+v %+v %v", d.ModeEvidence, d.TransferEvidence, d.Values)
			}
		})
	}
}

func TestConnectionProfilePresentationOwnerAndHuman(t *testing.T) {
	tpl, err := newPanelTemplate()
	if err != nil {
		t.Fatal(err)
	}
	for _, human := range []bool{false, true} {
		for _, lang := range []string{"en", "fa"} {
			initial := panelPage{Page: "connection_new", Lang: lang, Human: human, CSRF: "fixture", Ops: &panelOperations{ConnectionDraft: newPanelConnectionDraft(url.Values{})}}
			if human {
				initial.HumanView = &panelHumanView{CanConnectionNew: true, Selected: &controller.HumanAccount{ID: "fixture"}}
			}
			var first bytes.Buffer
			if err := tpl.ExecuteTemplate(&first, "panel.html", initial); err != nil {
				t.Fatal(err)
			}
			requirePanelText(t, first.Bytes(), `<option value="" selected>`+panelText(lang, "connection_profile_auto")+`</option>`)

			a, b := connectionProfilePair()
			d := profileDraft(url.Values{"node_a": {"node-a"}, "node_b": {"node-b"}, "connectivity": {"new"}, "mode": {"gre"}, "transfer": {"frp"}}, a, b)
			page := panelPage{Page: "connection_new", Lang: lang, Human: human, CSRF: "fixture", Ops: &panelOperations{ConnectionDraft: d}}
			if human {
				page.HumanView = &panelHumanView{CanConnectionNew: true, Selected: &controller.HumanAccount{ID: "fixture"}}
			}
			var out bytes.Buffer
			if err := tpl.ExecuteTemplate(&out, "panel.html", page); err != nil {
				t.Fatal(err)
			}
			for _, text := range []string{panelText(lang, "connection_profile_help"), panelText(lang, "connection_profile_server_a"), panelText(lang, "connection_profile_server_b"), panelText(lang, "connection_profile_not_reported"), `value="gre" selected`, `value="frp" selected`, `name="csrf" value="fixture"`} {
				requirePanelText(t, out.Bytes(), text)
			}
			for _, mode := range connectionSTLModes() {
				if !strings.Contains(out.String(), `value="`+mode+`"`) {
					t.Fatalf("manual mode %s missing", mode)
				}
			}
			for _, mode := range protocol.NativeBackhaulTransports() {
				if !strings.Contains(out.String(), `value="backhaul:`+mode+`"`) {
					t.Fatalf("manual transfer %s missing", mode)
				}
			}
		}
	}
}
