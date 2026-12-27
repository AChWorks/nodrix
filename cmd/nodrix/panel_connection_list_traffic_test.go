package main

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
)

func TestConnectionListTrafficPresentation(t *testing.T) {
	tpl, err := newPanelTemplate()
	if err != nil {
		t.Fatal(err)
	}
	ingress, egress := 100.0, 0.0
	for _, lang := range []string{"en", "fa"} {
		for _, human := range []bool{false, true} {
			page := panelPage{Page: "connections", Lang: lang, Human: human,
				HumanView: &panelHumanView{Selected: &controller.HumanAccount{}},
				Ops: &panelOperations{ReadComplete: true, Connections: []controller.ConnectionSummary{{
					Kind: "group", ID: "fixture", Name: "Example", Traffic: []controller.ConnectionListTraffic{
						{Node: "alpha", Resource: "stl:one", State: "observed", Ingress: &ingress, Egress: &egress, ReceivedAt: time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)},
						{Node: "beta", Resource: "stl:two", State: "not_read"},
						{Node: "delta", Resource: "stl:four", State: "unavailable"},
					},
				}}},
			}
			var out bytes.Buffer
			if err := tpl.ExecuteTemplate(&out, "connections", page); err != nil {
				t.Fatal(err)
			}
			got := out.String()
			for _, want := range []string{"alpha", "stl:one", "800 bit/s", "0 bit/s", "2026-12-01 12:00:00 UTC", panelText(lang, "connection_list_not_read"), panelText(lang, "connection_list_traffic_unavailable"), panelText(lang, "connection_list_traffic_notice")} {
				if !strings.Contains(got, want) {
					t.Fatalf("%s human=%v: missing %q", lang, human, want)
				}
			}
		}
	}
}
