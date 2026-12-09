package main

import (
	"encoding/json"
	"net/url"
	"reflect"
	"strings"
	"testing"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/protocol"
)

func correctionFixture(t *testing.T) (controller.CreationOwnerStatus, protocol.Command, protocol.Command, protocol.Command) {
	t.Helper()
	v := connectionFixtureForm()
	v.Set("transfer", "frp")
	v.Set("proxy_name", "fixture-proxy")
	v.Set("proxy_protocol", "tcp")
	v.Set("proxy_backend", "127.0.0.1:9999")
	v.Set("proxy_port", "19943")
	d, err := connectionFormDraft(v)
	if err != nil {
		t.Fatal(err)
	}
	good := protocol.Command{ID: "good", Node: d.Connectivity[0].Node, Action: "ensure", Resource: d.Connectivity[0].Resource}
	bad := protocol.Command{ID: "bad", Node: d.Transfer[0].Node, Action: "ensure", Resource: d.Transfer[0].Resource}
	future := protocol.Command{ID: "future", Node: d.Transfer[1].Node, Action: "ensure", Resource: d.Transfer[1].Resource}
	if bad.Resource.FRP.Server == nil {
		t.Fatal("fixture missing server")
	}
	stage := controller.CreationPlannedStage{ID: "first", Commands: []protocol.Command{good, bad}}
	s := controller.CreationOwnerStatus{CreationPlanView: controller.CreationPlanView{
		Plan: controller.CreationPlanRecord{WorkflowID: "fixture", Revision: 1, Stages: []controller.CreationPlannedStage{stage, {ID: "second", Commands: []protocol.Command{future}}}},
		History: controller.CreationWorkflowView{ID: "fixture", Revision: 1, Stages: []controller.CreationStageView{{EffectState: "partial", Children: []controller.CreationStageChild{
			{Reference: controller.CreationOperationRef{ID: good.ID}, Job: &controller.Job{Command: good, State: "verified"}},
			{Reference: controller.CreationOperationRef{ID: bad.ID}, Job: &controller.Job{Command: bad, State: "rejected"}},
		}}}},
		Progress: controller.CreationPlanProgress{State: "partial"},
	}}
	return s, good, bad, future
}

func TestConnectionCorrectionTypedFields(t *testing.T) {
	s, good, bad, future := correctionFixture(t)
	members := correctionMembers(&s)
	if len(members) != 2 || members[0].Command.ID != bad.ID || !members[0].Rejected || members[1].Command.ID != future.ID || members[1].Rejected {
		t.Fatal("incorrect edit eligibility", members)
	}
	newDraft := func() controller.CreationCorrectionDraft {
		return controller.CreationCorrectionDraft{WorkflowID: s.Plan.WorkflowID, ExpectedPlanRevision: 1, ExpectedStageRevision: 1, Operations: []controller.CreationOperationChange{{OperationID: bad.ID}}}
	}
	all := url.Values{}
	for _, m := range members {
		for _, f := range m.Fields {
			all.Set(f.Name, f.Value)
		}
	}
	d := newDraft()
	if e := applyCorrectionFields(&s, &d, all); e != nil || len(d.Operations) != 1 || d.Operations[0].Resource != nil {
		t.Fatal("unchanged form modified intent", e, d)
	}
	rawBefore, _ := json.Marshal(s)
	selected := url.Values{correctionFieldName(bad.ID, "frp_control", 0): {"10.211.0.1:29941"}, correctionFieldName(future.ID, "frp_server", 0): {"10.211.0.1:29941"}}
	d = newDraft()
	if e := applyCorrectionFields(&s, &d, selected); e != nil {
		t.Fatal(e)
	}
	if len(d.Operations) != 2 || d.Operations[0].OperationID != bad.ID || d.Operations[1].OperationID != future.ID {
		t.Fatal("incorrect changes", d)
	}
	wantBad := bad.Resource
	f := *bad.Resource.FRP
	b := *f.Server
	b.Control = "10.211.0.1:29941"
	f.Server = &b
	wantBad.FRP = &f
	wantFuture := future.Resource
	fc := *future.Resource.FRP
	c := *fc.Client
	c.Server = "10.211.0.1:29941"
	fc.Client = &c
	wantFuture.FRP = &fc
	if !reflect.DeepEqual(*d.Operations[0].Resource, wantBad) || !reflect.DeepEqual(*d.Operations[1].Resource, wantFuture) {
		t.Fatal("other retained settings changed")
	}
	rawAfter, _ := json.Marshal(s)
	if string(rawBefore) != string(rawAfter) {
		t.Fatal("retained source mutated")
	}
	for _, tc := range []struct {
		name   string
		values url.Values
		mutate func(*controller.CreationCorrectionDraft)
	}{
		{"verified", url.Values{correctionFieldName(good.ID, "local", 0): {"10.0.1.1/30"}}, nil},
		{"unknown-field", url.Values{correctionFieldName(bad.ID, "credential", 0): {"other"}}, nil},
		{"duplicate", url.Values{correctionFieldName(bad.ID, "frp_control", 0): {"10.211.0.1:29941", "10.211.0.1:29942"}}, nil},
		{"invalid", url.Values{correctionFieldName(bad.ID, "frp_control", 0): {"bad"}}, nil},
		{"invalid-port", url.Values{correctionFieldName(future.ID, "frp_proxy_port", 1): {"65536"}}, nil},
		{"unselected", selected, func(d *controller.CreationCorrectionDraft) { d.Operations = nil }},
		{"stale", selected, func(d *controller.CreationCorrectionDraft) { d.ExpectedPlanRevision = 2 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := newDraft()
			if tc.mutate != nil {
				tc.mutate(&d)
			}
			if err := applyCorrectionFields(&s, &d, tc.values); err == nil {
				t.Fatal("accepted invalid edit")
			}
		})
	}
	s.Progress.State = "failed"
	d = newDraft()
	if len(correctionMembers(&s)) != 0 || applyCorrectionFields(&s, &d, selected) == nil {
		t.Fatal("terminal edit accepted")
	}
}

func TestConnectionCorrectionTemplateFields(t *testing.T) {
	s, good, bad, future := correctionFixture(t)
	s.Plan.Origin = "panel-owner"
	s.Plan.Actor = "panel-owner:fixture"
	tmpl, e := newPanelTemplate()
	if e != nil {
		t.Fatal(e)
	}
	for _, lang := range []string{"en", "fa"} {
		var out strings.Builder
		page := panelPage{Page: "connection_detail", Lang: lang, CSRF: "fixture", Ops: &panelOperations{ConnectionStatus: &s, ConnectionOwner: "fixture", CorrectionValues: url.Values{correctionFieldName(bad.ID, "frp_control", 0): {"attempted-invalid"}}}}
		setCorrectionView(panelSession{ViewKey: "fixture"}, page.Ops)
		if e = tmpl.ExecuteTemplate(&out, "panel.html", page); e != nil {
			t.Fatal(e)
		}
		for _, x := range []string{correctionFieldName(bad.ID, "frp_control", 0), correctionFieldName(future.ID, "frp_server", 0), "attempted-invalid"} {
			if !strings.Contains(out.String(), x) {
				t.Fatal("missing", x)
			}
		}
		if strings.Contains(out.String(), correctionFieldPrefix+good.ID+".") {
			t.Fatal("verified fields exposed")
		}
	}
}

func TestSignedCorrectionProjection(t *testing.T) {
	s, _, bad, _ := correctionFixture(t)
	o := &panelOperations{ConnectionStatus: &s}
	session := panelSession{ViewKey: "fixture"}
	setCorrectionView(session, o)
	v := url.Values{"correction_view": {o.CorrectionView}, "correction_signature": {o.CorrectionSignature}, correctionFieldName(bad.ID, "frp_control", 0): {"10.211.0.1:29941"}}
	draft := func() controller.CreationCorrectionDraft {
		return controller.CreationCorrectionDraft{WorkflowID: s.Plan.WorkflowID, ExpectedPlanRevision: 1, ExpectedStageRevision: 1, Operations: []controller.CreationOperationChange{{OperationID: bad.ID}}}
	}
	d := draft()
	if err := applySignedCorrectionFields(session, &d, v); err != nil || d.Operations[0].Resource == nil {
		t.Fatal("signed correction failed", err)
	}
	d = draft()
	if err := applySignedCorrectionFields(panelSession{ViewKey: "other"}, &d, v); err == nil {
		t.Fatal("accepted foreign session")
	}
	d = draft()
	d.ExpectedPlanRevision = 2
	if err := applySignedCorrectionFields(session, &d, v); err == nil {
		t.Fatal("accepted stale revision")
	}
	v.Set("correction_view", o.CorrectionView+" ")
	d = draft()
	if err := applySignedCorrectionFields(session, &d, v); err == nil {
		t.Fatal("accepted modified base")
	}
}
