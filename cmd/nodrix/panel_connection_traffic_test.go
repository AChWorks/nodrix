package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/evidence"
)

func TestConnectionTrafficRequiresExactNativeRevision(t *testing.T) {
	fence1, fence2 := int64(1), int64(2)
	digest := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	expected := evidence.RuntimeExpectation{Node: "alpha", Epoch: "epoch", Resource: "stl:lnk_11111111111111111111111111111111", Fence: fence2, SpecSHA256: digest}
	old := &controller.MonitoringLinkIdentity{Node: expected.Node, Epoch: expected.Epoch, Resource: expected.Resource, Fence: &fence1, SpecSHA256: digest}
	current := &controller.MonitoringLinkIdentity{Node: expected.Node, Epoch: expected.Epoch, Resource: expected.Resource, Fence: &fence2, SpecSHA256: digest}
	interval := &controller.MonitoringRateInterval[evidence.LinkCounterInterval]{From: &controller.CounterObservationRef{}, Reading: &evidence.LinkCounterInterval{}}
	rates := controller.MonitoringRates{State: "historical", Rows: []controller.MonitoringRateRow{{LinkIdentity: old, LinkPreviousIdentity: old, Link: interval}}}
	if connectionTrafficRates(&rates, expected) || len(rates.Rows) != 0 {
		t.Fatal("previous revision was attributed to the selected member")
	}
	rates.Rows = []controller.MonitoringRateRow{{LinkIdentity: current, LinkPreviousIdentity: old, Link: interval}, {LinkIdentity: current, LinkPreviousIdentity: current, Link: interval}}
	if !connectionTrafficRates(&rates, expected) || rates.Rows[0].Link.Reading != nil || rates.Rows[1].Link.Reading == nil {
		t.Fatal("interval endpoints were not bound to the exact selected revision")
	}
	changed := *current
	changed.SpecSHA256 = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	rates.Rows = []controller.MonitoringRateRow{{LinkIdentity: &changed, LinkPreviousIdentity: &changed, Link: interval}}
	if connectionTrafficRates(&rates, expected) {
		t.Fatal("different native specification accepted")
	}
}

func TestConnectionTrafficSelection(t *testing.T) {
	resource := "stl:lnk_11111111111111111111111111111111"
	member := controller.CreationEvidenceMember{CreationPairMember: controller.CreationPairMember{
		Selection: controller.InspectSelection{Node: "alpha", Resource: resource}, RecordState: "retained_match",
	}}
	d := &controller.ConnectionDetail{
		ConnectionSummary: controller.ConnectionSummary{Kind: "group", ID: "fixture", Revision: 2},
		CurrentRevision:   2, Group: &controller.ConnectionRecord{},
		Evidence: controller.CreationEvidenceReport{Members: []controller.CreationEvidenceMember{member}},
	}
	if !connectionTrafficSelection(d, "alpha", resource) {
		t.Fatal("current exact member denied")
	}
	for _, selection := range [][2]string{{"beta", resource}, {"alpha", "backhaul:fixture"}, {"alpha", ""}} {
		if connectionTrafficSelection(d, selection[0], selection[1]) {
			t.Fatalf("unselected scope accepted: %v", selection)
		}
	}
	d.Evidence.Members[0].RecordState = "selection_changed"
	if connectionTrafficSelection(d, "alpha", resource) {
		t.Fatal("replaced record accepted")
	}
	d.Evidence.Members[0].RecordState = "retained_match"
	d.Revision = 1
	if connectionTrafficSelection(d, "alpha", resource) {
		t.Fatal("historical group revision accepted")
	}
}

func TestConnectionSelectedTrafficPresentation(t *testing.T) {
	tpl, err := newPanelTemplate()
	if err != nil {
		t.Fatal(err)
	}
	for _, lang := range []string{"en", "fa"} {
		rates := monitoringRatesPresentationFixture(true)
		detail := &controller.ConnectionDetail{
			ConnectionSummary: controller.ConnectionSummary{Kind: "workflow", ID: "fixture"},
			Evidence: controller.CreationEvidenceReport{Members: []controller.CreationEvidenceMember{{
				CreationPairMember: controller.CreationPairMember{Selection: controller.InspectSelection{Node: "alpha", Resource: rates.Resource}, RecordState: "retained_match"},
				RuntimeState:       "unknown", PeerState: "unmeasured", PayloadState: "unmeasured",
			}}},
		}
		account := &controller.HumanAccount{Grants: []controller.AccessGrant{{Operation: "history", Node: "alpha", Resource: rates.Resource}}}
		page := panelPage{Page: "connection_detail", Lang: lang, Human: true,
			HumanView: &panelHumanView{Selected: account},
			Ops:       &panelOperations{Connection: detail, MonitoringRates: rates, ConnectionTrafficNode: "alpha"}}
		var out bytes.Buffer
		if err := tpl.ExecuteTemplate(&out, "connections", page); err != nil {
			t.Fatal(err)
		}
		got := out.String()
		for _, want := range []string{"traffic_node=alpha", "traffic_resource=", "data-monitoring-rates", "800 bit/s", "0 bit/s", panelText(lang, "connection_member_rates_snapshot"), panelText(lang, "monitoring_rates_notice")} {
			if !strings.Contains(got, want) {
				t.Fatalf("%s: missing %q", lang, want)
			}
		}
		account.Grants = nil
		page.Ops.MonitoringRates = nil
		page.Ops.ConnectionTrafficUnavailable = true
		out.Reset()
		if err := tpl.ExecuteTemplate(&out, "connections", page); err != nil {
			t.Fatal(err)
		}
		got = out.String()
		if strings.Contains(got, "traffic_node=alpha") || strings.Contains(got, "data-monitoring-rates") || !strings.Contains(got, panelText(lang, "connection_member_rates_unavailable")) {
			t.Fatalf("%s: unauthorized or unavailable history was shown", lang)
		}
	}
}
