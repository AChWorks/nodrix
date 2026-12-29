package main

import (
	"bufio"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/AChWorks/nodrix/internal/controller"
)

func TestConnectionCorrectionEligibility(t *testing.T) {
	s, _, _, _ := correctionFixture(t)
	s.Plan.Origin, s.Plan.Actor = "panel-owner", "panel-owner:fixture"
	human := &panelHumanView{Selected: &controller.HumanAccount{ID: "viewer"}, CanConnectionCorrect: true}
	check := func(want bool) {
		t.Helper()
		if got := connectionCanRetry(&s, "fixture"); got != want {
			t.Fatalf("panel state=%s effect=%s eligible=%t want=%t", s.Progress.State, s.History.Stages[0].EffectState, got, want)
		}
		if connectionCanRetry(&s, "other") || humanConnectionCanCorrect(human, &s) {
			t.Fatal("foreign workflow offered for correction")
		}
	}
	check(true)
	s.Progress.State = "historical"
	stage := &s.History.Stages[0]
	stage.WriterState = "historical"
	check(true)
	s.History.Deletion = &controller.ConnectionDeleteRecord{}
	check(false)
	s.History.Deletion = nil
	s.History.Retirement = &controller.ConnectionRetirementRecord{}
	check(false)
	s.History.Retirement = nil
	s.Plan.Origin = "local-owner"
	check(false)
	s.Plan.Origin = "panel-owner"
	stage.Children = stage.Children[1:]
	stage.EffectState = "rejected"
	check(true)
	s.Progress.State = "rejected"
	check(true)
	s.Plan.Stages[1].Dependencies = []controller.InspectSelection{{OperationID: "dep"}}
	for _, state := range []string{"pending", "uncertain", "history_missing"} {
		stage.EffectState = state
		s.Progress.State = "historical"
		check(false)
		s.Progress.State = state
		check(false)
	}
	stage.EffectState, stage.Children[0].Job.State = "verified", "verified"
	s.Progress.State = "ready"
	check(true)
	s.Progress.State = "historical"
	check(true)
	s.Plan.Stages = s.Plan.Stages[:1]
	check(false)
	for _, state := range []string{"complete", "failed", "retired", "deleting", "delete_blocked"} {
		s.Progress.State = state
		check(false)
	}
}

func TestConnectionCorrectionHistoricalHuman(t *testing.T) {
	s, _, _, _ := correctionFixture(t)
	s.Progress.State = "historical"
	s.History.Stages[0].WriterState = "historical"
	s.Plan.Origin, s.Plan.Actor = "human-account", "human:viewer"
	s.Plan.HumanAuthority = &controller.HumanAuthorityBinding{Account: "viewer"}
	v := &panelHumanView{Selected: &controller.HumanAccount{ID: "viewer"}, CanConnectionCorrect: true}
	if !humanConnectionCanCorrect(v, &s) || connectionCanRetry(&s, "viewer") {
		t.Fatal("incorrect human correction eligibility")
	}
	v.CanConnectionCorrect = false
	if humanConnectionCanCorrect(v, &s) {
		t.Fatal("missing correction grant")
	}
	v.CanConnectionCorrect = true
	v.Selected.ID = "other"
	if humanConnectionCanCorrect(v, &s) {
		t.Fatal("wrong account")
	}
	v.Selected.ID = "viewer"
	s.History.Deletion = &controller.ConnectionDeleteRecord{}
	if humanConnectionCanCorrect(v, &s) {
		t.Fatal("withdrawn workflow")
	}
}

func TestHistoricalConsoleCorrection(t *testing.T) {
	s, _, bad, _ := correctionFixture(t)
	s.Progress.State = "historical"
	s.History.Stages[0].WriterState = "historical"
	s.Plan.Origin, s.Plan.Actor = "local-owner", "local-uid:"+strconv.Itoa(os.Geteuid())
	var previews atomic.Int32
	socket := operatorTestSocket(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.Path {
		case "GET /v1/creation-plans/fixture":
			if err := json.NewEncoder(w).Encode(s); err != nil {
				t.Error(err)
			}
		case "POST /v1/creation-plans/correction-preview":
			var draft controller.CreationCorrectionDraft
			if err := json.NewDecoder(r.Body).Decode(&draft); err != nil ||
				draft.WorkflowID != s.Plan.WorkflowID || draft.ExpectedPlanRevision != s.Plan.Revision ||
				draft.ExpectedStageRevision != s.History.Revision || len(draft.Operations) != 1 ||
				draft.Operations[0].OperationID != bad.ID || draft.Operations[0].Resource != nil {
				t.Errorf("unexpected draft %+v: %v", draft, err)
			}
			previews.Add(1)
			// Stop before confirmation.
			w.WriteHeader(http.StatusConflict)
		default:
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	})
	c := operatorConsole{ctx: t.Context(), in: bufio.NewReader(strings.NewReader("fixture\n\n")), out: io.Discard, lang: "en", socket: socket}
	if err := c.guidedConnectionCorrection(); err == nil || previews.Load() != 1 {
		t.Fatalf("expected one preview of rejected child, got %d: %v", previews.Load(), err)
	}
}
