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
	node := protocol.NodeInventory{Node: "fixture-node", LastRuntime: &protocol.AgentRuntimeObservation{
		AgentRuntimeReport: protocol.AgentRuntimeReport{ManagementPath: 1, ManagementPaths: &protocol.ManagementPathSelection{
			ControllerURL: "https://controller.example.test", Alternates: []string{"relay.example.test:7790"},
		}},
		ReceivedAt: at,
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
