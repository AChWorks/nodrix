package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/protocol"
)

func TestConnectionRefreshPreservesHistoricalRevision(t *testing.T) {
	tpl, err := newPanelTemplate()
	if err != nil {
		t.Fatal(err)
	}
	for _, lang := range []string{"en", "fa"} {
		for _, human := range []bool{false, true} {
			detail := &controller.ConnectionDetail{
				ConnectionSummary: controller.ConnectionSummary{Kind: "group", ID: "fixture", Revision: 1},
				Group:             &controller.ConnectionRecord{ID: "fixture", Revision: 1},
				CurrentRevision:   2,
			}
			page := panelPage{Page: "connection_detail", Lang: lang, Human: human, CSRF: "fixture",
				Ops: &panelOperations{Connection: detail}}
			if human {
				page.HumanView = &panelHumanView{Selected: &controller.HumanAccount{}}
			}
			render := func() string {
				t.Helper()
				var out bytes.Buffer
				if err := tpl.ExecuteTemplate(&out, "connections", page); err != nil {
					t.Fatal(err)
				}
				return out.String()
			}
			base := connectionLink(human, "group", "fixture")
			got := render()
			if n := strings.Count(got, `href="`+base+`?revision=1"`); n != 2 {
				t.Fatalf("%s human=%v: historical refresh links = %d", lang, human, n)
			}
			if strings.Contains(got, `action="`+connectionBase(human)+`/group/save"`) {
				t.Fatalf("%s human=%v: historical revision offered as editable current metadata", lang, human)
			}
			detail.Revision = detail.CurrentRevision
			detail.Group.Revision = detail.CurrentRevision
			if strings.Contains(render(), `?revision=1`) {
				t.Fatalf("%s human=%v: current selection retained a historical revision", lang, human)
			}
		}
	}
}

func TestHistoricalConnectionMemberActionsFollowSelectedRevision(t *testing.T) {
	tpl, err := newPanelTemplate()
	if err != nil {
		t.Fatal(err)
	}
	current := controller.InspectSelection{Node: "node-a", Resource: "frp:one", Source: "central", OperationID: "current-op"}
	old := current
	old.OperationID = "old-op"
	for _, lang := range []string{"en", "fa"} {
		for _, human := range []bool{false, true} {
			for _, replaced := range []bool{false, true} {
				for _, historical := range []bool{false, true} {
					sel, state := current, "retained_match"
					if replaced {
						sel, state = old, "selection_changed"
					}
					member := controller.CreationEvidenceMember{
						CreationPairMember: controller.CreationPairMember{Selection: sel, RecordState: state, Current: &controller.CreationPairCurrentRecord{Selection: current}},
						Inspection:         &controller.ConnectionMemberInspection{ID: "inspection-one", State: "verified", ConfigurationAvailable: true},
						RuntimeState:       "unknown", RuntimeReason: "receipt_freshness_unqualified", PeerState: "unmeasured", PayloadState: "unmeasured",
					}
					detail := &controller.ConnectionDetail{ConnectionSummary: controller.ConnectionSummary{Kind: "group", ID: "fixture", Revision: 2}, Group: &controller.ConnectionRecord{ID: "fixture", Revision: 2}, CurrentRevision: 2, Evidence: controller.CreationEvidenceReport{Members: []controller.CreationEvidenceMember{member}}}
					if historical {
						detail.Revision, detail.Group.Revision = 1, 1
					}
					account := &controller.HumanAccount{Grants: []controller.AccessGrant{
						{Operation: "inspect", Node: current.Node, Resource: current.Resource},
						{Operation: "operation_preview", Node: current.Node, Resource: current.Resource, Action: protocol.NativeConfigurationAction},
					}}
					page := panelPage{Page: "connection_detail", Lang: lang, Human: human, HumanView: &panelHumanView{Selected: account}, CSRF: "fixture", Ops: &panelOperations{Connection: detail}}
					var out bytes.Buffer
					if err := tpl.ExecuteTemplate(&out, "connections", page); err != nil {
						t.Fatal(err)
					}
					raw := out.String()
					inspect := "/connectivity/inspect"
					if human {
						inspect = "/human/resources/inspect"
					}
					for _, action := range []string{"/inspection-one#native-configuration-edit", `data-member-inspection`, `name="lifecycle"`, `action="` + inspect + `"`} {
						if strings.Contains(raw, action) == historical {
							t.Fatalf("%s human=%v replaced=%v historical=%v: action %q", lang, human, replaced, historical, action)
						}
					}
					if historical && !strings.Contains(raw, `href="`+connectionLink(human, "group", "fixture")+`"`) {
						t.Fatal("historical view lacks current navigation")
					}
				}
			}
		}
	}
}
