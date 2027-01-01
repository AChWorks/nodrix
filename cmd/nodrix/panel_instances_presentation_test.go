package main

import (
	"bytes"
	"html"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/evidence"
)

func TestInstanceInventoryPresentation(t *testing.T) {
	tpl, err := newPanelTemplate()
	if err != nil {
		t.Fatal(err)
	}
	for _, lang := range []string{"en", "fa"} {
		v := panelPresentationFixture(lang, "monitoring_engines")
		v.Ops.MonitoringInstances = &controller.MonitoringInstancePage{
			BrowsePage: controller.BrowsePage[controller.MonitoringInstance]{Items: []controller.MonitoringInstance{
				{Node: "node-a", Resource: "backhaul:one", Mode: "wss", Role: "client", RecordState: "retained_match", LocalState: "unknown", LocalReason: "unobserved", ConnectionsRead: true,
					Connections: []controller.MonitoringInstanceConnection{{Kind: "group", ID: "hidden-detail", Name: "Named link"}, {Kind: "group", ID: "visible-detail", Name: "Other link", CanDetail: true}}},
			}},
		}
		v.EngineDiscovery = &controller.BrowsePage[controller.MonitoringInstanceDiscovery]{
			Items: []controller.MonitoringInstanceDiscovery{{Node: "node-a", NodeFleetDiscovery: &controller.NodeFleetDiscovery{
				Report: &evidence.CapabilityEvidence{Adapters: []engine.AdapterCapability{{Adapter: "frp", Qualification: "needs_validation", RoleArtifacts: []engine.RoleArtifactEvidence{
					{Role: "server", Artifact: engine.ArtifactEvidence{Version: "fixture-version"}},
					{Role: "client"},
				}}}},
			}}},
		}
		var out bytes.Buffer
		if err := tpl.ExecuteTemplate(&out, "monitoring_instances", v); err != nil {
			t.Fatal(err)
		}
		raw := out.String()
		for _, want := range []string{"wss", "client", "fixture-version", "Named link", "Other link", "visible-detail", panelText(lang, "unknown"), panelText(lang, "engine_fleet_discovery_notice")} {
			if !strings.Contains(raw, want) {
				t.Fatalf("%s: missing %q", lang, want)
			}
		}
		if strings.Contains(raw, "hidden-detail") {
			t.Fatalf("%s: ungranted detail link exposed", lang)
		}
	}
}

func TestEngineFleetDiscoveryIndependentPresentation(t *testing.T) {
	tpl, err := newPanelTemplate()
	if err != nil {
		t.Fatal(err)
	}
	for _, lang := range []string{"en", "fa"} {
		for _, page := range []string{"connectivity", "human_resources", "monitoring_engines"} {
			v := panelPresentationFixture(lang, page)
			v.EngineDiscovery = &controller.BrowsePage[controller.MonitoringInstanceDiscovery]{Items: []controller.MonitoringInstanceDiscovery{{
				Node: "no-instance", NodeFleetDiscovery: &controller.NodeFleetDiscovery{
					Report: &evidence.CapabilityEvidence{Adapters: []engine.AdapterCapability{{Adapter: "frp", RoleArtifacts: []engine.RoleArtifactEvidence{{Role: "client", Artifact: engine.ArtifactEvidence{Version: "observed-version"}}}}}},
				},
			}}}
			v.EngineDiscoveryNext = "/fixture?discovery_cursor=next"
			name := "operational"
			if page == "human_resources" {
				name = "human_access"
				v.HumanView.Resources = nil
			} else if page == "monitoring_engines" {
				v.Ops.MonitoringInstances = &controller.MonitoringInstancePage{}
			}
			var out bytes.Buffer
			if err := tpl.ExecuteTemplate(&out, name, v); err != nil {
				t.Fatal(err)
			}
			for _, want := range []string{"no-instance", "observed-version", "discovery_cursor=next", panelText(lang, "engine_fleet_discovery_notice")} {
				if !strings.Contains(out.String(), want) {
					t.Fatalf("%s/%s missing %q", lang, page, want)
				}
			}
			v.EngineDiscovery = nil
			out.Reset()
			if err := tpl.ExecuteTemplate(&out, "engine_fleet_discovery", v); err != nil || strings.Contains(out.String(), "no-instance") {
				t.Fatalf("%s/%s disclosed missing capability scope: %v", lang, page, err)
			}
		}
	}
}

func TestDiscoveryCursorQuerySeparation(t *testing.T) {
	for _, tc := range []struct {
		raw string
		ok  bool
	}{
		{"/human/resources?node=one&cursor=instances&discovery_cursor=discovery", true},
		{"/human/resources?discovery_cursor=", false},
		{"/human/resources?discovery_cursor=a&discovery_cursor=b", false},
	} {
		q, err := opQuery(httptest.NewRequest("GET", tc.raw, nil), "resources")
		if (err == nil) != tc.ok {
			t.Fatalf("%s: %v", tc.raw, err)
		}
		if tc.ok && (q.Node != "one" || q.Cursor != "instances") {
			t.Fatalf("discovery cursor replaced instance cursor: %+v", q)
		}
	}
}

func TestInventoryInstancePresentation(t *testing.T) {
	tpl, err := newPanelTemplate()
	if err != nil {
		t.Fatal(err)
	}
	for _, lang := range []string{"en", "fa"} {
		v := panelPage{Lang: lang, InventoryInstances: map[inventoryKey]*controller.MonitoringInstance{
			{"node-a", "frp:one"}: {Node: "node-a", Resource: "frp:one", Mode: "tcp, udp", Role: "client"},
		}}
		item := v.InventoryInstances[inventoryKey{"node-a", "frp:one"}]
		item.ConnectionsRead = true
		item.Connections = []controller.MonitoringInstanceConnection{{Name: "scoped-name", ID: "private-id", Kind: "workflow"}}
		item.LocalState = "local_ready"
		for _, node := range []string{"node-a", "node-b"} {
			var out bytes.Buffer
			for _, key := range []string{"inventory_resource", "inventory_runtime"} {
				if err := tpl.ExecuteTemplate(&out, key, map[string]any{"page": v, "row": controller.ResourceInventory{Node: node, Resource: "frp:one"}}); err != nil {
					t.Fatal(err)
				}
			}
			for _, val := range []string{"tcp, udp", "client", "scoped-name", "local_ready"} {
				if strings.Contains(out.String(), val) != (node == "node-a") {
					t.Fatalf("%s: wrong instance evidence: %s", lang, out.String())
				}
			}
			if strings.Contains(out.String(), "private-id") {
				t.Fatal("connection detail exposed without grant")
			}
		}
	}
}

func TestCapabilityOnlyEngineNavigationAndPartialInventory(t *testing.T) {
	tpl, err := newPanelTemplate()
	if err != nil {
		t.Fatal(err)
	}
	for _, lang := range []string{"en", "fa"} {
		v := panelPresentationFixture(lang, "human_resources")
		humanNav(v.HumanView, controller.HumanAccount{Grants: []controller.AccessGrant{{Operation: "capabilities", Node: "node-a", Resource: "*"}}})
		if !v.HumanView.CanEngineDiscovery {
			t.Fatal("capability grant not exposed in navigation")
		}
		v.HumanView.CanResources = false
		v.HumanView.ResourcesUnavailable = true
		v.EngineDiscovery = &controller.BrowsePage[controller.MonitoringInstanceDiscovery]{Items: []controller.MonitoringInstanceDiscovery{{
			Node: "node-a", NodeFleetDiscovery: &controller.NodeFleetDiscovery{},
		}}}
		var out bytes.Buffer
		if err := tpl.ExecuteTemplate(&out, "human_access", v); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(out.String(), "node-a") || !strings.Contains(out.String(), panelText(lang, "engine_inventory_scope")) || strings.Contains(out.String(), panelText(lang, "no_operational_records")) {
			t.Fatalf("%s: capability-only page misrepresents inventory", lang)
		}
		v = panelPresentationFixture(lang, "monitoring_engines")
		v.Ops.InstanceInventoryDenied = true
		v.EngineDiscovery = &controller.BrowsePage[controller.MonitoringInstanceDiscovery]{Items: []controller.MonitoringInstanceDiscovery{{Node: "node-a", NodeFleetDiscovery: &controller.NodeFleetDiscovery{}}}}
		out.Reset()
		if err := tpl.ExecuteTemplate(&out, "monitoring_instances", v); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(out.String(), panelText(lang, "engine_inventory_scope")) || strings.Contains(out.String(), `data-monitoring-instance>`) {
			t.Fatalf("%s: denied instance inventory rendered", lang)
		}
	}
	var scoped panelHumanView
	humanNav(&scoped, controller.HumanAccount{Grants: []controller.AccessGrant{{Operation: "capabilities", Node: "node-a", Resource: "frp:one"}}})
	if scoped.CanEngineDiscovery {
		t.Fatal("non-node-wide capability grant implied node discovery")
	}
}

func TestInstanceEvidenceDisclosure(t *testing.T) {
	tpl, err := newPanelTemplate()
	if err != nil {
		t.Fatal(err)
	}
	for _, lang := range []string{"en", "fa"} {
		v := panelPresentationFixture(lang, "monitoring_engines")
		item := &v.Ops.MonitoringInstances.Items[0]
		item.LocalState, item.LocalReason = "local_not_ready", "observed_local_requirement_not_met"
		candidate := item.Runtime.Candidate
		candidate.Local.Components = append(candidate.Local.Components,
			evidence.RuntimeComponent{Name: "entry_tcp", State: "not_applicable", Reason: "not_required_by_selected_intent"},
			evidence.RuntimeComponent{Name: "process", State: "unsatisfied", Reason: "local_requirement_not_met"})
		var out bytes.Buffer
		if err := tpl.ExecuteTemplate(&out, "monitoring_instances", v); err != nil {
			t.Fatal(err)
		}
		row, more, found := strings.Cut(out.String(), `id="instance-details-0"`)
		if !found || !strings.Contains(row, `aria-controls="instance-details-0"`) ||
			!strings.Contains(row, panelText(lang, "instance_state_local_not_ready")) || strings.Contains(row, item.Resource) {
			t.Fatal("summary must expose local failure and link to its separate detail row")
		}
		body, _, _ := strings.Cut(more, "</tr>")
		checks, technical, found := strings.Cut(body, `<details class="technical-details">`)
		if !found || !strings.Contains(checks, `colspan="5"`) || !strings.Contains(checks, html.EscapeString(panelText(lang, "diagnosis"))) {
			t.Fatal("missing full-width detail, diagnosis or technical disclosure")
		}
		rest := checks
		for _, class := range []string{"check-unsatisfied", "check-unknown", "check-satisfied"} {
			_, rest, found = strings.Cut(rest, class)
			if !found {
				t.Fatal("missing or misplaced check", class)
			}
		}
		for _, value := range []string{item.Resource, "local_requirement_not_met", "not_required_by_selected_intent", "local_requirement_observed", panelText(lang, "monitoring_component_entry_tcp")} {
			if strings.Contains(checks, value) || !strings.Contains(technical, value) {
				t.Fatal("expected only in technical details", value)
			}
		}
	}
}
