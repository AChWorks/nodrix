package main

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/protocol"
)

func TestSettingsGrantScopePresentation(t *testing.T) {
	tpl, err := newPanelTemplate()
	if err != nil {
		t.Fatal(err)
	}
	grants := []controller.AccessGrant{
		{Operation: "nodes", Node: "node-a", Resource: "*"},
		{Operation: "*", Node: "*", Resource: "*", Action: "*"},
		{Operation: "future_operation", Node: "node-b", Resource: "stl:example", Action: "inspect"},
	}
	for _, lang := range []string{"en", "fa"} {
		for _, name := range []string{"access_grants_table", "access_grants_summary"} {
			t.Run(lang+"/"+name, func(t *testing.T) {
				var b bytes.Buffer
				if err := tpl.ExecuteTemplate(&b, name, map[string]any{"lang": lang, "grants": grants}); err != nil {
					t.Fatal(err)
				}
				for _, want := range []string{panelText(lang, "access_op_nodes"), panelText(lang, "access_all_operations"), panelText(lang, "access_all_nodes"), panelText(lang, "access_all_resources"), panelText(lang, "access_all_actions"), panelText(lang, "access_no_action"), "node-a", "node-b", "stl:example", "inspect", "future_operation", panelText(lang, "access_scope_help")} {
					if !strings.Contains(b.String(), want) {
						t.Errorf("missing %q", want)
					}
				}
			})
		}
	}
}

func TestSettingsNavigationBoundaries(t *testing.T) {
	tpl, err := newPanelTemplate()
	if err != nil {
		t.Fatal(err)
	}
	for _, lang := range []string{"en", "fa"} {
		for _, tc := range []struct {
			name    string
			page    panelPage
			want    []string
			notWant []string
		}{
			{"owner", panelPage{Page: "settings", CSRF: "csrf"}, []string{`href="/settings/management"`, `href="/settings/users"`, `href="/settings/access"`, `href="/monitoring/retention"`}, nil},
			{"offline", panelPage{Page: "settings", CSRF: "csrf", Offline: true}, []string{`href="/restore"`}, []string{`href="/settings/management"`, `href="/settings/users"`, `href="/settings/access"`, `href="/monitoring/retention"`}},
			{"human", panelPage{Page: "human_settings", CSRF: "csrf", Human: true, HumanView: &panelHumanView{Base: "/human/settings", Back: "/human/settings", Observed: true, Selected: &controller.HumanAccount{ID: "restricted", Grants: []controller.AccessGrant{{Operation: "nodes", Node: "node-a", Resource: "*"}}}}}, []string{`href="/human/settings"`, "node-a"}, []string{`href="/settings/users"`, `href="/settings/access"`, `href="/settings/management"`}},
			{"login", panelPage{Page: "login"}, []string{`action="/login"`, `autocomplete="current-password"`}, []string{`<aside id="navigation"`, `action="/logout"`, `data-settings-navigation`}},
		} {
			t.Run(lang+"/"+tc.name, func(t *testing.T) {
				tc.page.Lang = lang
				tc.page.Dir = "ltr"
				if lang == "fa" {
					tc.page.Dir = "rtl"
				}
				var b bytes.Buffer
				if err := tpl.ExecuteTemplate(&b, "panel.html", tc.page); err != nil {
					t.Fatal(err)
				}
				for _, want := range tc.want {
					if !strings.Contains(b.String(), want) {
						t.Errorf("missing %q", want)
					}
				}
				for _, unwanted := range tc.notWant {
					if strings.Contains(b.String(), unwanted) {
						t.Errorf("unexpected %q", unwanted)
					}
				}
			})
		}
	}
}

func TestSettingsInventoryGrantSummaries(t *testing.T) {
	tpl, err := newPanelTemplate()
	if err != nil {
		t.Fatal(err)
	}
	grant := controller.AccessGrant{Operation: "nodes", Node: "only-node", Resource: "*"}
	for _, lang := range []string{"en", "fa"} {
		for _, page := range []panelPage{
			{Page: "human_settings", HumanView: &panelHumanView{Observed: true, Accounts: []controller.HumanAccount{{ID: "user-a", Grants: []controller.AccessGrant{grant}}}}},
			{Page: "settings_access", Access: &panelAccessView{ListObserved: true, Draft: &panelAccessDraft{}, Clients: []controller.AccessClient{{ID: "client-a", Grants: []controller.AccessGrant{grant}}}}},
		} {
			page.Lang, page.CSRF = lang, "csrf"
			var b bytes.Buffer
			if err := tpl.ExecuteTemplate(&b, "panel.html", page); err != nil {
				t.Fatal(err)
			}
			for _, want := range []string{`data-grant-summary`, "only-node", panelText(lang, "access_op_nodes")} {
				if !strings.Contains(b.String(), want) {
					t.Errorf("%s/%s missing %q", lang, page.Page, want)
				}
			}
		}
	}
}

func TestManagementDetailQualifiesRouteEvidence(t *testing.T) {
	tpl, err := newPanelTemplate()
	if err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	for _, lang := range []string{"en", "fa"} {
		for _, current := range []bool{true, false} {
			n := protocol.NodeInventory{Node: "node-a", Enrolled: true, LastSeen: &at, WriterGeneration: "writer", ControllerWriterGeneration: "writer", Metadata: &protocol.NodeMetadata{Labels: map[string]string{"name": "Example node"}}, LastRuntime: &protocol.AgentRuntimeObservation{
				AgentRuntimeReport: protocol.AgentRuntimeReport{ManagementPath: 1, ManagementPaths: &protocol.ManagementPathSelection{Node: "node-a", Epoch: "epoch", ControllerURL: "https://controller.example.test", Alternates: []string{"relay.example.test:7790"}}},
				ReceivedAt:         at, WriterGeneration: "writer",
			}}
			if !current {
				n.LastRuntime.WriterGeneration = "prior"
			}
			v := managementPathsView(n, nil)
			v.AddressReview = &controller.AddressReviewPage{Items: []controller.AddressReferenceRecord{{Kind: "management", Node: "node-b", Object: "node-b"}}}
			v.AddressNodeNames = map[string]string{"node-b": "Relay node"}
			page := panelPage{Lang: lang, Ops: &panelOperations{ManagementPaths: v}}
			var b bytes.Buffer
			if err := tpl.ExecuteTemplate(&b, "node_management_paths", page); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(b.String(), "Example node") || !strings.Contains(b.String(), "node-a") {
				t.Error("missing display name or stable node ID")
			}
			if !strings.Contains(b.String(), `href="/nodes/node-b"`) || !strings.Contains(b.String(), "Relay node (node-b)") || !strings.Contains(b.String(), `href="/nodes/node-b/management"`) {
				t.Error("missing named route dependency and exact management links")
			}
			if strings.Contains(b.String(), `class="status s-verified"`) != current {
				t.Errorf("%s current=%v: incorrect active route presentation", lang, current)
			}
			if !current && !strings.Contains(b.String(), panelText(lang, "management_no_report")) {
				t.Error("unqualified observation must not be shown as the active route")
			}
			if !strings.Contains(b.String(), "nodrix recovery node management-paths show") {
				t.Error("local recovery must remain available")
			}
		}
	}
}

func TestHumanNavigationUsesScopedBrowseGrant(t *testing.T) {
	for _, tc := range []struct {
		grant controller.AccessGrant
		want  bool
	}{
		{controller.AccessGrant{Operation: "nodes", Node: "node-a", Resource: "*"}, true},
		{controller.AccessGrant{Operation: "nodes", Node: "node-a", Resource: "stl:example"}, false},
		{controller.AccessGrant{Operation: "node", Node: "node-a", Resource: "*"}, false},
		{controller.AccessGrant{Operation: "nodes", Node: "node-a", Resource: "*", Action: "inspect"}, false},
	} {
		v := &panelHumanView{}
		humanNav(v, controller.HumanAccount{Grants: []controller.AccessGrant{tc.grant}})
		if v.CanNodes != tc.want {
			t.Errorf("grant %+v: CanNodes=%v, want %v", tc.grant, v.CanNodes, tc.want)
		}
	}
}
