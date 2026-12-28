package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"html"
	"strings"
	"testing"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/protocol"
)

func TestNativePresentationModeValues(t *testing.T) {
	tpl, err := newPanelTemplate()
	if err != nil {
		t.Fatal(err)
	}
	for _, lang := range []string{"en", "fa"} {
		p := panelPresentationFixture(lang, "connection_new")
		var out bytes.Buffer
		if err = tpl.ExecuteTemplate(&out, "panel.html", p); err != nil {
			t.Fatal(err)
		}
		s := out.String()
		for _, mode := range connectionSTLModes() {
			label := nativeEngineModeLabel("stl", mode)
			if !strings.Contains(s, fmt.Sprintf("value=\"%s\"", mode)) || !strings.Contains(s, html.EscapeString(label)+"</option>") {
				t.Fatalf("%s: missing mode %s / %s", lang, mode, label)
			}
		}
		for _, mode := range protocol.NativeBackhaulTransports() {
			if !strings.Contains(s, fmt.Sprintf("value=\"backhaul:%s\"", mode)) || !strings.Contains(s, nativeEngineModeLabel("backhaul", mode)+"</option>") {
				t.Fatalf("%s: missing transport %s", lang, mode)
			}
		}
	}
	for _, x := range []struct{ engine, mode, want string }{
		{"stl", "gre", "STL: GRE"},
		{"stl", "l2tpv3", "STL: L2TPv3"},
		{"stl", "wireguard-wss", "STL: WireGuard WSS"},
		{"stl", "ipsec-nat-t", "STL: IPsec NAT-T"},
		{"backhaul", "tcp", "Backhaul: TCP"},
		{"backhaul", "future-mode", "Backhaul: future-mode"},
		{"frp", "", "FRP"},
	} {
		if got := nativeEngineModeLabel(x.engine, x.mode); got != x.want {
			t.Errorf("%s: %q, want %q", x.mode, got, x.want)
		}
	}
}

func connectionReviewFixture() (controller.CreationOwnerReview, error) {
	q := connectionFixtureForm()
	d, err := connectionFormDraft(q)
	if err != nil {
		return controller.CreationOwnerReview{}, err
	}
	review := controller.CreationOwnerReview{Plan: controller.CreationPlanRecord{WorkflowID: d.WorkflowID, Pair: &d.Pair}}
	for _, endpoints := range [][]controller.PairEndpoint{d.Connectivity, d.Transfer} {
		stage := controller.CreationPlannedStage{ID: "fixture-stage"}
		for _, e := range endpoints {
			stage.Commands = append(stage.Commands, protocol.Command{Node: e.Node, Resource: e.Resource, Action: "ensure"})
		}
		review.Plan.Stages = append(review.Plan.Stages, stage)
	}
	// FRP dynamic remote port is an explicit native request, not an
	// observed port or a hidden default selected by the manager.
	review.Plan.Stages = append(review.Plan.Stages, controller.CreationPlannedStage{ID: "fixture-frp", Commands: []protocol.Command{
		{Node: d.Pair.NodeB, Action: "ensure", Resource: protocol.Resource{Engine: "frp", Instance: "fixture", FRP: &protocol.FRP{Client: &protocol.FRPClient{Server: "192.0.2.11:7000", Proxies: []protocol.FRPProxy{{Name: "fixture-proxy", Protocol: "tcp", Backend: "127.0.0.1:8080"}}}}}},
	}})
	q.Set("mode", protocol.STLModeWireGuard)
	q.Set("udp_port_a", "51820")
	q.Set("udp_port_b", "51821")
	pair, err := connectionFormDraft(q)
	if err != nil {
		return controller.CreationOwnerReview{}, err
	}
	p := pair.QuickPairings[0]
	review.Plan.Stages = append(review.Plan.Stages, controller.CreationPlannedStage{ID: "fixture-protected", Commands: []protocol.Command{
		{Node: p.Handoff.Recipient, Action: "ensure", Resource: protocol.Resource{Engine: "stl", Instance: p.Handoff.LinkID}, QuickPairing: &protocol.STLQuickPairingOperation{Selection: p}},
	}})
	return review, nil
}

func TestConnectionReviewProjection(t *testing.T) {
	review, err := connectionReviewFixture()
	if err != nil {
		t.Fatal(err)
	}
	review.Plan.Stages[0].Commands[0].ID = "fixture-retained-verified"
	review.Plan.Stages[0].Commands[1].ID = "fixture-retained-pending"
	review.RetainedJobs = map[string]string{"fixture-retained-verified": "verified", "fixture-retained-pending": "pending"}
	raw, err := json.Marshal(review)
	if err != nil {
		t.Fatal(err)
	}
	tpl, err := newPanelTemplate()
	if err != nil {
		t.Fatal(err)
	}
	for _, lang := range []string{"en", "fa"} {
		for _, human := range []bool{false, true} {
			page := panelPresentationFixture(lang, "connection_new")
			page.Human = human
			if human {
				page.HumanView = &panelHumanView{CanConnectionNew: true}
			}
			page.Ops.ConnectionDraft.Review = &review
			page.Ops.ConnectionDraft.Raw = string(raw)
			page.Ops.ConnectionDraft.Signature = "fixture-exact-review"
			var out bytes.Buffer
			if err = tpl.ExecuteTemplate(&out, "panel.html", page); err != nil {
				t.Fatal(err)
			}
			s := out.String()
			for _, expected := range []string{
				"STL: GRE", "Backhaul: TCP", "STL: WireGuard", "fixture-node-a", "fixture-node-b", "192.0.2.11",
				"10.211.0.1:19941", "127.0.0.1:18888", "fixture-proxy", "127.0.0.1:8080",
				panelText(lang, "connection_review_dynamic_port"), panelText(lang, "connection_review_recipient"),
				panelText(lang, "link_queue_create"), panelText(lang, "link_review_create"), panelText(lang, "link_entry"), panelText(lang, "link_exit"),
				panelText(lang, "connection_review_planned_notice"), panelText(lang, "connection_enable_udp_forwarding"),
				"51821", "51820", "fixture-exact-review", "name=\"prepared\"", "name=\"signature\"",
			} {
				if !strings.Contains(s, expected) {
					t.Errorf("%s/human=%t: missing %q", lang, human, expected)
				}
			}
			for _, state := range []string{"verified", "pending"} {
				if label := connectionReviewDisposition(lang, state); strings.Count(s, label) != 1 {
					t.Errorf("%s/human=%t: expected exactly one retained label for %s", lang, human, state)
				}
			}
			if !strings.Contains(s, html.EscapeString(string(raw))) {
				t.Error("reviewed JSON was not retained unchanged")
			}
		}
	}
	correction := review
	correction.Plan.Revision = 2
	page := panelPresentationFixture("en", "connection_new")
	page.Ops.ConnectionDraft.Review = &correction
	var corrected bytes.Buffer
	if err := tpl.ExecuteTemplate(&corrected, "panel.html", page); err != nil {
		t.Fatal(err)
	}
	summary, _, found := strings.Cut(corrected.String(), `<article class="record">`)
	if !found || !strings.Contains(summary, "127.0.0.1:18888") || !strings.Contains(summary, panelText("en", "link_review_correct")) || !strings.Contains(corrected.String(), panelText("en", "link_queue_correct")) {
		t.Error("missing reviewed route or correction intent")
	}
	after, err := json.Marshal(review)
	if err != nil || !bytes.Equal(raw, after) {
		t.Fatal("presentation changed reviewed selection", err)
	}
}
