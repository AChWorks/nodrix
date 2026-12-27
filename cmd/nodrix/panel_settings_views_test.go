package main

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/protocol"
)

func TestSettingsInventoryPresentation(t *testing.T) {
	tpl, err := newPanelTemplate()
	if err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	node := protocol.NodeInventory{Node: "fixture-node", Enrolled: true, LastSeen: &at, WriterGeneration: "fixture-writer", ControllerWriterGeneration: "fixture-writer", LastRuntime: &protocol.AgentRuntimeObservation{
		AgentRuntimeReport: protocol.AgentRuntimeReport{ManagementPath: 1, ManagementPaths: &protocol.ManagementPathSelection{
			Node: "fixture-node", Epoch: "fixture-epoch", ControllerURL: "https://controller.example.test", Alternates: []string{"relay.example.test:7790"},
		}},
		ReceivedAt: at, WriterGeneration: "fixture-writer",
	}}
	for _, lang := range []string{"en", "fa"} {
		dir := "ltr"
		if lang == "fa" {
			dir = "rtl"
		}
		pages := []struct {
			page panelPage
			want []string
		}{
			{panelPage{Page: "settings_management", Ops: &panelOperations{Nodes: []protocol.NodeInventory{node, {Node: "missing-observation"}}, AsOf: at, Next: "?q=node&cursor=next", ReadComplete: true}},
				[]string{`href="/settings/management" aria-current="page"`, "controller.example.test", "relay.example.test:7790", "/nodes/fixture-node/management", "missing-observation", "/settings/management?q=node&amp;cursor=next", panelText(lang, "management_reported_help")}},
			{panelPage{Page: "settings_access", Access: &panelAccessView{ListObserved: true, Draft: &panelAccessDraft{}, Search: "A&B", NextCursor: "next"}},
				[]string{`name="q" value="A&amp;B"`, "cursor=next&amp;q=A%26B"}},
			{panelPage{Page: "human_settings", HumanView: &panelHumanView{Observed: true, Search: "A&B", Next: "next"}},
				[]string{`name="q" value="A&amp;B"`, "cursor=next&amp;q=A%26B"}},
		}
		for _, tc := range pages {
			tc.page.Lang, tc.page.Dir, tc.page.CSRF = lang, dir, "fixture"
			var b bytes.Buffer
			if err := tpl.ExecuteTemplate(&b, "panel.html", tc.page); err != nil {
				t.Fatalf("%s/%s: %v", lang, tc.page.Page, err)
			}
			for _, want := range tc.want {
				if !strings.Contains(b.String(), want) {
					t.Errorf("%s/%s missing %q", lang, tc.page.Page, want)
				}
			}
		}
	}
}

func TestManagementInventoryEvidence(t *testing.T) {
	tpl, err := newPanelTemplate()
	if err != nil {
		t.Fatal(err)
	}
	seen := time.Date(2026, 12, 2, 13, 14, 15, 0, time.UTC)
	older := seen.Add(-time.Hour)
	fixture := func() protocol.NodeInventory {
		return protocol.NodeInventory{
			Node: "evidence-node", Enrolled: true, LastSeen: &seen,
			WriterGeneration: "writer", ControllerWriterGeneration: "writer",
			LastRuntime: &protocol.AgentRuntimeObservation{
				AgentRuntimeReport: protocol.AgentRuntimeReport{ManagementPath: 1, ManagementPaths: &protocol.ManagementPathSelection{
					Node: "evidence-node", Epoch: "epoch", ControllerURL: "https://authority.example.test",
					Alternates: []string{"relay.example.test:7790"},
				}},
				ReceivedAt: seen, WriterGeneration: "writer",
			},
		}
	}
	tests := []struct {
		name      string
		mutate    func(*protocol.NodeInventory)
		authority bool
		route     bool
		contact   bool
	}{
		{"current", func(*protocol.NodeInventory) {}, true, true, true},
		{"no runtime", func(n *protocol.NodeInventory) { n.LastRuntime = nil }, false, false, true},
		{"no contact", func(n *protocol.NodeInventory) { n.LastSeen = nil }, false, false, false},
		{"older runtime", func(n *protocol.NodeInventory) { n.LastRuntime.ReceivedAt = older }, false, false, true},
		{"prior writer", func(n *protocol.NodeInventory) { n.LastRuntime.WriterGeneration = "prior" }, false, false, true},
		{"controller writer changed", func(n *protocol.NodeInventory) { n.ControllerWriterGeneration = "new" }, false, false, true},
		{"revoked", func(n *protocol.NodeInventory) { n.Revoked = true }, false, false, true},
		{"not enrolled", func(n *protocol.NodeInventory) { n.Enrolled = false }, false, false, true},
		{"wrong node", func(n *protocol.NodeInventory) { n.LastRuntime.ManagementPaths.Node = "other-node" }, false, false, true},
		{"invalid selection", func(n *protocol.NodeInventory) { n.LastRuntime.ManagementPaths.Epoch = "" }, false, false, true},
		{"invalid index", func(n *protocol.NodeInventory) { n.LastRuntime.ManagementPath = 2 }, false, false, true},
		{"negative index", func(n *protocol.NodeInventory) { n.LastRuntime.ManagementPath = -1 }, false, false, true},
		{"no selection", func(n *protocol.NodeInventory) { n.LastRuntime.ManagementPaths = nil }, false, true, true},
	}
	for _, lang := range []string{"en", "fa"} {
		for _, tc := range tests {
			t.Run(lang+"/"+tc.name, func(t *testing.T) {
				node := fixture()
				tc.mutate(&node)
				page := panelPage{Page: "settings_management", Lang: lang, Ops: &panelOperations{
					ReadComplete: true, Nodes: []protocol.NodeInventory{node},
				}}
				var b bytes.Buffer
				if err := tpl.ExecuteTemplate(&b, "management_inventory", page); err != nil {
					t.Fatal(err)
				}
				got := b.String()
				authority := `<td data-label="` + panelText(lang, "management_authority") + `">`
				if tc.authority {
					authority += `<bdi dir="ltr">https://authority.example.test</bdi></td>`
				} else {
					authority += panelText(lang, "unknown") + `</td>`
				}
				if !strings.Contains(got, authority) {
					t.Errorf("missing authority cell %q", authority)
				}
				routeUnknown := `<td data-label="` + panelText(lang, "management_reported") + `"><span class="sub">` + panelText(lang, "unknown") + `</span></td>`
				if strings.Contains(got, routeUnknown) == tc.route {
					t.Errorf("route qualification does not match expected valid=%v: %s", tc.route, got)
				}
				if tc.route && tc.name != "no selection" && !strings.Contains(got, "relay.example.test:7790") {
					t.Errorf("missing current route locator: %s", got)
				}
				if !tc.authority && strings.Contains(got, "authority.example.test") {
					t.Errorf("unqualified authority exposed: %s", got)
				}
				contact := `<td data-label="` + panelText(lang, "last_contact") + `">`
				if tc.contact {
					contact += `<bdi>2026-12-02 13:14:15 UTC</bdi></td>`
				} else {
					contact += panelText(lang, "unknown") + `</td>`
				}
				if !strings.Contains(got, contact) || strings.Contains(got, "2026-12-02 12:14:15 UTC") {
					t.Errorf("incorrect contact, expected %q: %s", contact, got)
				}
			})
		}
	}
}

func TestManagementInventoryUnavailableAndEmpty(t *testing.T) {
	tpl, err := newPanelTemplate()
	if err != nil {
		t.Fatal(err)
	}
	for _, lang := range []string{"en", "fa"} {
		for _, tc := range []struct {
			name  string
			page  panelPage
			empty bool
		}{
			{"offline", panelPage{Offline: true, Error: "offline fixture"}, false},
			{"read unavailable", panelPage{Error: "read failure fixture", Ops: &panelOperations{
				Nodes: []protocol.NodeInventory{{Node: "unavailable-node"}}, Next: "?cursor=unavailable",
			}}, false},
			{"complete empty", panelPage{Ops: &panelOperations{ReadComplete: true}}, true},
		} {
			t.Run(lang+"/"+tc.name, func(t *testing.T) {
				tc.page.Page, tc.page.Lang, tc.page.CSRF = "settings_management", lang, "fixture"
				tc.page.Dir = "ltr"
				if lang == "fa" {
					tc.page.Dir = "rtl"
				}
				var b bytes.Buffer
				if err := tpl.ExecuteTemplate(&b, "panel.html", tc.page); err != nil {
					t.Fatal(err)
				}
				got := b.String()
				if tc.page.Error != "" && !strings.Contains(got, tc.page.Error) {
					t.Errorf("missing failure %q", tc.page.Error)
				}
				if strings.Contains(got, panelText(lang, "no_operational_records")) != tc.empty {
					t.Errorf("empty result incorrectly represented: %s", got)
				}
				if strings.Contains(got, "unavailable-node") || strings.Contains(got, "cursor=unavailable") {
					t.Errorf("incomplete read exposed inventory: %s", got)
				}
			})
		}
	}
}
