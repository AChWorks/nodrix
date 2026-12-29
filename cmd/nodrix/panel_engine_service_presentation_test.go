package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/evidence"
)

func TestServiceListAndDraftPresentation(t *testing.T) {
	tpl, err := newPanelTemplate()
	if err != nil {
		t.Fatal(err)
	}
	detail := &controller.ServiceSummaryDetail{
		Endpoints: []controller.ServiceEndpoint{{ID: "entry", Address: "example.invalid", Protocol: "tcp", Port: 443, Role: "ingress"}, {ID: "backend", Address: "2001:db8::1", Protocol: "tcp", Port: 80, Role: "destination"}, {ID: "ingress", Address: "legacy.invalid", Protocol: "local"}, {ID: "origin", Role: "origin", Address: "origin.invalid", Protocol: "local"}, {ID: "client", Role: "client", Address: "client.invalid", Protocol: "local"}},
		Bindings:  []controller.ServiceBinding{{ServiceBindingSelection: controller.ServiceBindingSelection{Selection: controller.InspectSelection{Node: "node-a", Resource: "frp:one"}, Endpoints: []string{"entry"}}}},
		Paths:     []controller.ServicePathEvidence{{RunID: "run-a"}},
	}
	for _, lang := range []string{"en", "fa"} {
		for _, allowed := range []bool{false, true} {
			v := panelPresentationFixture(lang, "services")
			v.Human = true
			v.HumanView = &panelHumanView{CanServices: true}
			v.Ops.Services = []controller.ServiceSummary{{ID: "service-a", Name: "Service A", Revision: 1, Endpoints: 5, Bindings: 1, CanDetail: allowed, Detail: detail}}
			var out bytes.Buffer
			if err := tpl.ExecuteTemplate(&out, "service_list", v); err != nil {
				t.Fatal(err)
			}
			raw := out.String()
			_, rest, found := strings.Cut(raw, `<td data-label="`+panelText(lang, "service_role_ingress")+`">`)
			cell, _, _ := strings.Cut(rest, "</td>")
			if found != allowed || allowed && (!strings.Contains(cell, "example.invalid:443") || strings.Count(cell, ".invalid") != 1 || strings.Contains(cell, "2001:db8")) {
				t.Fatalf("%s: misclassified endpoints in ingress column %q", lang, cell)
			}
			for _, value := range []string{"Service A", panelText(lang, "service_health_unknown")} {
				if !strings.Contains(raw, value) {
					t.Fatalf("%s: missing %q", lang, value)
				}
			}
			for _, value := range []string{"example.invalid", "legacy.invalid", "origin.invalid", "client.invalid", "[2001:db8::1]:80", "frp:one", "run-a", panelText(lang, "link_service_details")} {
				if strings.Contains(raw, value) != allowed {
					t.Fatalf("%s: detail grant %v, value %q", lang, allowed, value)
				}
			}
		}
		v := panelPresentationFixture(lang, "service_edit")
		v.Ops.Service = nil
		v.Ops.ServiceDraft = &serviceDraft{ID: "service-a", Revision: "1", Existing: true,
			Endpoints: []serviceEndpointRow{{ID: "entry", Address: "example.invalid", Protocol: "tcp", Port: "443"}},
			Bindings:  []serviceBindingRow{{Selection: controller.InspectSelection{Node: "node-a", Resource: "frp:one"}, Endpoints: "entry"}},
			Paths:     []string{"run-a"}}
		var out bytes.Buffer
		if err := tpl.ExecuteTemplate(&out, "service_edit", v); err != nil {
			t.Fatal(err)
		}
		for _, value := range []string{`data-service-draft`, `data-service-preview`, panelText(lang, "link_service_state"), panelText(lang, "link_service_revision"), "example.invalid", "frp:one", "run-a", panelText(lang, "service_preview_help"), `name="csrf"`} {
			if !strings.Contains(out.String(), value) {
				t.Fatalf("%s: draft missing %q", lang, value)
			}
		}
	}
}

func TestRoleArtifactVersionsAreSeparateDiscoveryEvidence(t *testing.T) {
	tpl, err := newPanelTemplate()
	if err != nil {
		t.Fatal(err)
	}
	for _, lang := range []string{"en", "fa"} {
		report := engine.AdapterCapability{Adapter: "frp", Qualification: "needs_validation", RoleArtifacts: []engine.RoleArtifactEvidence{
			{Role: "client", Artifact: engine.ArtifactEvidence{Path: "/frpc", Version: "1.2.3"}},
			{Role: "server", Artifact: engine.ArtifactEvidence{Path: "/frps"}},
		}}
		v := panelPage{Page: "capabilities", Lang: lang, Ops: &panelOperations{Discovery: &controller.NodeDiscovery{Report: &evidence.CapabilityEvidence{State: "complete", Adapters: []engine.AdapterCapability{report}}}, Form: map[string]string{}}}
		var out bytes.Buffer
		if err := tpl.ExecuteTemplate(&out, "capabilities", v); err != nil {
			t.Fatal(err)
		}
		for _, value := range []string{"client", "server", "/frpc", "/frps", "1.2.3", panelText(lang, "unknown")} {
			if !strings.Contains(out.String(), value) {
				t.Fatalf("%s: missing %q", lang, value)
			}
		}
	}
}
