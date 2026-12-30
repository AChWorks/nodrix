package main

import (
	"bytes"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/evidence"
)

func TestConnectionListDetailLinksRespectGrant(t *testing.T) {
	tpl, err := newPanelTemplate()
	if err != nil {
		t.Fatal(err)
	}
	for _, lang := range []string{"en", "fa"} {
		for _, kind := range []string{"group", "workflow"} {
			for _, human := range []bool{false, true} {
				for _, allowed := range []bool{false, true} {
					page := panelPage{Page: "connections", Lang: lang, Human: human,
						HumanView: &panelHumanView{}, Ops: &panelOperations{ReadComplete: true,
							Connections: []controller.ConnectionSummary{{Kind: kind, ID: "fixture", Name: "Fixture connection", ManageAllowed: allowed}}}}
					var out bytes.Buffer
					if err := tpl.ExecuteTemplate(&out, "connections", page); err != nil {
						t.Fatal(err)
					}
					link := `href="` + connectionLink(human, kind, "fixture") + `"`
					want := 0
					if !human || allowed {
						want = 2
					}
					if got := strings.Count(out.String(), link); got != want || !strings.Contains(out.String(), "Fixture connection") {
						t.Fatalf("%s/%s human=%v allowed=%v: got %d detail links, want %d", lang, kind, human, allowed, got, want)
					}
				}
			}
		}
	}
}

func TestConnectionPresentationStepsAndEvidence(t *testing.T) {
	tpl, err := newPanelTemplate()
	if err != nil {
		t.Fatal(err)
	}
	render := func(t *testing.T, page panelPage) string {
		t.Helper()
		var out bytes.Buffer
		if err := tpl.ExecuteTemplate(&out, "connections", page); err != nil {
			t.Fatal(err)
		}
		return out.String()
	}
	for _, lang := range []string{"en", "fa"} {
		t.Run(lang, func(t *testing.T) {
			values := url.Values{"node_a": {"alpha"}, "node_b": {"beta"}, "connectivity": {"direct"}, "transfer": {"none"}}
			draft := newPanelConnectionDraft(values)
			page := panelPage{Page: "connection_new", Lang: lang, CSRF: "fixture", Ops: &panelOperations{ConnectionDraft: draft}}
			configure := render(t, page)
			if !strings.Contains(configure, `<li aria-current="step"><span>1</span>`) || !strings.Contains(configure, `name="csrf"`) {
				t.Fatal("configure step or CSRF missing")
			}
			for _, goal := range []string{"direct", "private", "composed", "existing", "logical"} {
				if !strings.Contains(configure, `data-link-goal="`+goal+`"`) {
					t.Errorf("missing shortcut %q", goal)
				}
			}
			for _, engine := range []string{"frp", "backhaul:tcp"} {
				mapped := url.Values{"node_a": {"alpha"}, "node_b": {"beta"}, "connectivity": {"direct"}, "transfer": {engine}, "server_side": {"b"}}
				page.Ops.ConnectionDraft = newPanelConnectionDraft(mapped)
				route := render(t, page)
				for _, value := range []string{`data-map-node="client">alpha`, `data-map-node="server">beta`, "127.0.0.1", panelText(lang, "link_destination_address")} {
					if !strings.Contains(route, value) {
						t.Errorf("%s missing %q", engine, value)
					}
				}
			}
			page.Ops.ConnectionDraft = draft
			draft.Review = &controller.CreationOwnerReview{}
			review := render(t, page)
			if !strings.Contains(review, `<li aria-current="step"><span>2</span>`) || !strings.Contains(review, `name="prepared"`) || !strings.Contains(review, `name="edit_draft"`) {
				t.Fatal("review step, signed confirmation or back-to-edit missing")
			}
			// Correction reviews have no original creation draft and should
			// not masquerade as the beginning of a new connection.
			draft.Values = nil
			if strings.Contains(render(t, page), `class="connection-steps"`) {
				t.Fatal("correction presented as new connection")
			}

			now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
			member := controller.CreationEvidenceMember{
				CreationPairMember: controller.CreationPairMember{Selection: controller.InspectSelection{Node: "alpha", Resource: "backhaul:fixture"}, Admission: "verified", RecordState: "current", Current: &controller.CreationPairCurrentRecord{Selection: controller.InspectSelection{Node: "alpha", Resource: "backhaul:fixture"}}},
				CurrentMode:        "tcp", CurrentRole: "server",
				RuntimeState: "unknown", RuntimeReason: "receipt_freshness_unqualified", PeerState: "unmeasured", PayloadState: "unmeasured",
				Management: &evidence.ManagementHealth{State: "recent", LastContact: &now},
				Runtime: &controller.RuntimeSelection{
					Expectation: evidence.RuntimeExpectation{BackhaulRole: "server", BackhaulTransport: "tcp"},
					Candidate: &controller.RuntimeObservationHealth{SourceObservationAssessment: controller.SourceObservationAssessment{
						Source: evidence.SourceFreshness{State: "stale"}, Receipt: evidence.ReceiptFreshness{State: "recent", ReceivedAt: now},
					}},
				},
			}
			detail := &controller.ConnectionDetail{
				ConnectionSummary: controller.ConnectionSummary{Kind: "workflow", ID: "fixture", Name: "Fixture", Revision: 1},
				Evidence:          controller.CreationEvidenceReport{AsOf: now, Members: []controller.CreationEvidenceMember{member}},
			}
			page = panelPage{Page: "connection_detail", Lang: lang, CSRF: "fixture", Notice: panelText(lang, "connection_confirmed"), Ops: &panelOperations{Connection: detail}}
			got := render(t, page)
			for _, want := range []string{`<li aria-current="step"><span>3</span>`, panelText(lang, "connection_expected_role"), "Backhaul: TCP", panelText(lang, "connection_freshness_stale"), panelText(lang, "connection_freshness_recent"), "2026-12-01 12:00:00 UTC", panelText(lang, "unmeasured"), panelText(lang, "connection_traffic_notice")} {
				if !strings.Contains(got, want) {
					t.Fatalf("missing %q", want)
				}
			}
			detail.Revision = 2
			if strings.Contains(render(t, page), `class="connection-steps"`) {
				t.Fatal("correction result presented as initial creation")
			}
			detail.Evidence.Members[0].Runtime.Candidate = nil
			got = render(t, page)
			// Management contact remains valid independently of a missing runtime observation.
			if !strings.Contains(got, panelText(lang, "node_contact_recent")) {
				t.Fatal("lost management contact without runtime observation")
			}
			if strings.Contains(got, "<dt>"+panelText(lang, "connection_source_freshness")+"</dt>") ||
				strings.Contains(got, "<dt>"+panelText(lang, "connection_receipt_freshness")+"</dt>") ||
				strings.Contains(got, "<dd>"+panelText(lang, "connection_freshness_recent")+"</dd>") {
				t.Fatal("invented freshness without an observation")
			}
			for _, state := range []string{"revoked", "not_enrolled", "unknown", "stale"} {
				detail.Evidence.Members[0].Management = &evidence.ManagementHealth{State: state, LastContact: &now}
				key := state
				if state == "stale" || state == "unknown" {
					key = "node_contact_" + state
				}
				html := render(t, page)
				if strings.Contains(html, "node_contact_"+state) || !strings.Contains(html, "<dd>"+panelText(lang, key)+" · <bdi>2026-12-01 12:00:00 UTC</bdi></dd>") {
					t.Fatalf("missing member contact label for %s/%s", lang, state)
				}
			}
		})
	}
}

func TestConnectionRetainedModeDoesNotImplyRuntime(t *testing.T) {
	tpl, err := newPanelTemplate()
	if err != nil {
		t.Fatal(err)
	}
	for _, lang := range []string{"en", "fa"} {
		member := controller.CreationEvidenceMember{
			CreationPairMember: controller.CreationPairMember{
				Selection:   controller.InspectSelection{Node: "alpha", Resource: "stl:old"},
				RecordState: "selection_changed",
				Current: &controller.CreationPairCurrentRecord{
					Selection:        controller.InspectSelection{Node: "alpha", Resource: "stl:current"},
					DesiredLifecycle: "stopped",
				},
			},
			CurrentMode: "gre", RuntimeState: "unknown", RuntimeReason: "intentionally_stopped", PeerState: "unmeasured", PayloadState: "unmeasured",
		}
		page := panelPage{Page: "connection_detail", Lang: lang, Ops: &panelOperations{Connection: &controller.ConnectionDetail{
			ConnectionSummary: controller.ConnectionSummary{Kind: "workflow", ID: "fixture"},
			Evidence:          controller.CreationEvidenceReport{Members: []controller.CreationEvidenceMember{member}},
		}}}
		var out bytes.Buffer
		if err := tpl.ExecuteTemplate(&out, "connections", page); err != nil {
			t.Fatal(err)
		}
		got := out.String()
		for _, want := range []string{"STL: GRE", panelText(lang, "connection_expected_mode"), panelText(lang, "connection_current_changed_notice"), panelText(lang, "intentionally_stopped"), panelText(lang, "unmeasured")} {
			if !strings.Contains(got, want) {
				t.Fatalf("%s: missing %q", lang, want)
			}
		}
		if strings.Contains(got, panelText(lang, "connection_source_freshness")) || strings.Contains(got, "rates=1") {
			t.Fatalf("%s: fabricated observation or linked replaced resource history", lang)
		}
	}
}

func TestConnectionReceiptWithoutReadback(t *testing.T) {
	tpl, err := newPanelTemplate()
	if err != nil {
		t.Fatal(err)
	}
	for _, lang := range []string{"en", "fa"} {
		for _, canList := range []bool{false, true} {
			page := panelPage{Page: "connection_new", Lang: lang, Human: true,
				HumanView: &panelHumanView{CanConnections: canList, CanConnectionNew: true},
				Ops:       &panelOperations{ConnectionReceipt: true, ConnectionReceiptInitial: true}}
			var out bytes.Buffer
			if err := tpl.ExecuteTemplate(&out, "connections", page); err != nil {
				t.Fatal(err)
			}
			got := out.String()
			for _, want := range []string{`<li aria-current="step"><span>3</span>`, panelText(lang, "connection_receipt_read_unavailable"), `href="/human/connections/new"`} {
				if !strings.Contains(got, want) {
					t.Fatalf("%s: missing %q", lang, want)
				}
			}
			if strings.Contains(got, `href="/human/connections"`) != canList {
				t.Fatalf("%s: list link does not match grant", lang)
			}
			if strings.Contains(got, `name="prepared"`) || strings.Contains(got, `name="confirm"`) {
				t.Fatalf("%s: receipt offered a repeated submission", lang)
			}
			page.Ops.ConnectionReceiptInitial = false
			out.Reset()
			if err := tpl.ExecuteTemplate(&out, "connections", page); err != nil {
				t.Fatal(err)
			}
			if strings.Contains(out.String(), `class="connection-steps"`) {
				t.Fatalf("%s: edit receipt presented as initial creation", lang)
			}
		}
	}
}

func TestConnectionListSeparatesProgressAndUnknownTraffic(t *testing.T) {
	tpl, err := newPanelTemplate()
	if err != nil {
		t.Fatal(err)
	}
	for _, lang := range []string{"en", "fa"} {
		page := panelPage{Page: "connections", Lang: lang, Ops: &panelOperations{
			ReadComplete: true,
			Connections:  []controller.ConnectionSummary{{Kind: "workflow", ID: "fixture", Name: "Fixture", Nodes: []string{"alpha", "beta"}, Engines: []string{"backhaul"}, Members: 2, Progress: &controller.CreationPlanProgress{State: "verified"}}},
		}}
		var out bytes.Buffer
		if err := tpl.ExecuteTemplate(&out, "connections", page); err != nil {
			t.Fatal(err)
		}
		got := out.String()
		for _, want := range []string{panelText(lang, "connection_list_progress"), panelText(lang, "connection_list_health"), panelText(lang, "connection_list_detail_required"), panelText(lang, "connection_list_traffic_unavailable"), `href="/connectivity/connections/workflow/fixture"`, panelText(lang, "connection_evidence_notice")} {
			if !strings.Contains(got, want) {
				t.Fatalf("%s: missing %q", lang, want)
			}
		}
	}
}

func TestConnectionListNativeEvidencePresentation(t *testing.T) {
	tpl, err := newPanelTemplate()
	if err != nil {
		t.Fatal(err)
	}
	for _, lang := range []string{"en", "fa"} {
		members := []controller.ConnectionListMember{
			{Node: "alpha", Resource: "backhaul:one", Mode: "tcp", Role: "client", State: "local_not_ready", Reason: "unobserved", SourceFreshness: "stale", ReceiptFreshness: "recent", ReceivedAt: time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)},
			{Node: "beta", Resource: "frp:two", State: "not_read", Reason: "monitoring_diagnosis_scope"},
			{Node: "gamma", Resource: "stl:three", State: "unknown", Reason: "selection_changed"},
			{Node: "delta", Resource: "frp:four", State: "unknown", Reason: "no_retained_observation"},
			{Node: "revoked-node", Resource: "frp:five", State: "unknown", Reason: "node_revoked"},
		}
		page := panelPage{Page: "connections", Lang: lang, Ops: &panelOperations{ReadComplete: true, Connections: []controller.ConnectionSummary{{Kind: "group", ID: "one", Name: "Example", Members: 5, NativeEvidence: members}}}}
		var out bytes.Buffer
		if err := tpl.ExecuteTemplate(&out, "connections", page); err != nil {
			t.Fatal(err)
		}
		got := out.String()
		for _, want := range []string{panelText(lang, "node_revoked"), "/monitoring/nodes/delta/collection", panelText(lang, "no_retained_observation"), "Backhaul: TCP", "client", panelText(lang, "doctor_state_local_not_ready"), panelText(lang, "connection_freshness_stale"), panelText(lang, "connection_freshness_recent"), "2026-12-01 12:00:00 UTC", panelText(lang, "connection_list_not_read"), panelText(lang, "selection_changed"), panelText(lang, "connection_list_unavailable"), panelText(lang, "connection_list_native_notice"), panelText(lang, "connection_list_traffic_unavailable")} {
			if !strings.Contains(got, want) {
				t.Fatalf("%s: missing %q", lang, want)
			}
		}
		if strings.Contains(got, "/monitoring/nodes/revoked-node/collection") || strings.Contains(got, "no_retained_observation") || strings.Contains(got, "/monitoring/nodes/beta/collection") || strings.Contains(got, "rates=1") || strings.Contains(got, "doctor_state_local_ready") {
			t.Fatalf("%s: invented traffic or readiness", lang)
		}
	}
}

func TestConnectionMemberTrafficLinkScope(t *testing.T) {
	tpl, err := newPanelTemplate()
	if err != nil {
		t.Fatal(err)
	}
	resource := "stl:lnk_0123456789abcdef0123456789abcdef"
	detail := &controller.ConnectionDetail{
		ConnectionSummary: controller.ConnectionSummary{Kind: "group", ID: "fixture", Name: "Fixture", Revision: 2},
		CurrentRevision:   2,
		Group:             &controller.ConnectionRecord{ID: "fixture", Revision: 2},
		Evidence: controller.CreationEvidenceReport{Members: []controller.CreationEvidenceMember{{
			CreationPairMember: controller.CreationPairMember{Selection: controller.InspectSelection{Node: "alpha", Resource: resource}, RecordState: "retained_match"},
			RuntimeState:       "unknown", PeerState: "unmeasured", PayloadState: "unmeasured",
		}}},
	}
	account := &controller.HumanAccount{}
	page := panelPage{Page: "connection_detail", Lang: "en", Human: true, HumanView: &panelHumanView{Selected: account}, Ops: &panelOperations{Connection: detail}}
	render := func() string {
		var out bytes.Buffer
		if err := tpl.ExecuteTemplate(&out, "connections", page); err != nil {
			t.Fatal(err)
		}
		return out.String()
	}
	if strings.Contains(render(), "rates=1") {
		t.Fatal("traffic link shown without independent history grant")
	}
	account.Grants = []controller.AccessGrant{{Operation: "history", Node: "alpha", Resource: resource}}
	got := render()
	if !strings.Contains(got, "/human/monitoring?") || !strings.Contains(got, "rates=1") || !strings.Contains(got, panelText("en", "connection_member_rates")) {
		t.Fatal("authorized exact member traffic link missing")
	}
	detail.Evidence.Members[0].RecordState = "selection_changed"
	if strings.Contains(render(), "rates=1") {
		t.Fatal("current history linked to a replaced selection")
	}
	detail.Evidence.Members[0].RecordState = "retained_match"
	detail.Revision = 1
	if strings.Contains(render(), "rates=1") {
		t.Fatal("current history linked from historical group revision")
	}
}
