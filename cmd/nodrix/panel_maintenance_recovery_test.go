package main

import (
	"bytes"
	"encoding/json"
	"html"
	"regexp"
	"testing"

	"github.com/AChWorks/nodrix/internal/protocol"
)

// A newly reviewed maintenance change can follow a completed earlier
// change. Recovery must use this review's exact previous selection,
// not the previous selection of the unrelated retained operation.
func maintenanceTextArea(t *testing.T, raw []byte, id string) (string, bool) {
	t.Helper()
	m := regexp.MustCompile(`(?s)<textarea id="` + regexp.QuoteMeta(id) + `"[^>]*>(.*?)</textarea>`).FindSubmatch(raw)
	if len(m) != 2 {
		return "", false
	}
	return html.UnescapeString(string(m[1])), true
}

func TestMaintenanceRecoveryUsesExactReview(t *testing.T) {
	tpl, err := newPanelTemplate()
	if err != nil {
		t.Fatal(err)
	}
	render := func(t *testing.T, page panelPage) []byte {
		t.Helper()
		// The language switch serializes only the signed view model.
		// Recovery must still derive from the same review after that round trip.
		state, err := json.Marshal(languageView{Page: page.Page, Ops: page.Ops, Status: 200})
		if err != nil {
			t.Fatal(err)
		}
		var restored languageView
		if err = json.Unmarshal(state, &restored); err != nil {
			t.Fatal(err)
		}
		page.Ops = restored.Ops
		var b bytes.Buffer
		if err := tpl.ExecuteTemplate(&b, "panel.html", page); err != nil {
			t.Fatal(err)
		}
		return b.Bytes()
	}
	for _, lang := range []string{"en", "fa"} {
		t.Run(lang+"/management", func(t *testing.T) {
			page := panelPresentationFixture(lang, "node_management_pending")
			view := page.Ops.ManagementPaths
			view.Operation.State = "verified"
			old := view.Operation.Request
			current := old.ManagementChange.Desired
			desired := current
			desired.Primary, desired.Alternates = "", nil
			// Viewing the exact old operation still gives its own recovery.
			raw := render(t, page)
			if got, ok := maintenanceTextArea(t, raw, "management-restore"); !ok || got != managementRecoveryCommand(old.ManagementChange.Previous) {
				t.Fatal("missing original operation recovery")
			}
			if _, ok := maintenanceTextArea(t, raw, "management-request"); !ok {
				t.Fatal("missing exact original request")
			}
			sel := old.AgentUpdateSelection
			sel.ID = "new-management-review"
			sel.ManagementChange = &protocol.ManagementPathChange{Previous: current, Desired: desired}
			view.Review = &sel
			// Exercise both a pre-admission review and a lost response.
			for _, uncertain := range []bool{false, true} {
				view.Uncertain = uncertain
				if uncertain {
					view.AttemptID = sel.ID
				}
				raw = render(t, page)
				if got, ok := maintenanceTextArea(t, raw, "management-restore"); !ok || got != managementRecoveryCommand(current) {
					t.Fatalf("wrong reviewed recovery (uncertain=%v): %q", uncertain, got)
				}
				if _, ok := maintenanceTextArea(t, raw, "management-request"); ok {
					t.Fatal("unrelated retained operation request attached to new review")
				}
			}
		})
		t.Run(lang+"/telemetry", func(t *testing.T) {
			page := panelPresentationFixture(lang, "monitoring_collection_pending")
			view := page.Ops.TelemetryConfiguration
			view.Operation.State = "verified"
			old := view.Operation.Request
			current := old.TelemetryChange.Desired
			desired := current.Clone()
			desired.Override = nil
			raw := render(t, page)
			var prior protocol.TelemetryConfiguration
			got, ok := maintenanceTextArea(t, raw, "telemetry-selection")
			if !ok || json.Unmarshal([]byte(got), &prior) != nil || prior.Fingerprint() != old.TelemetryChange.Previous.Fingerprint() {
				t.Fatal("missing original collection recovery")
			}
			if _, ok := maintenanceTextArea(t, raw, "telemetry-request"); !ok {
				t.Fatal("missing exact original request")
			}
			sel := old.AgentUpdateSelection
			sel.ID = "new-collection-review"
			sel.TelemetryChange = &protocol.TelemetryConfigurationChange{Previous: current, Desired: desired}
			view.Review = &sel
			for _, uncertain := range []bool{false, true} {
				view.Uncertain = uncertain
				if uncertain {
					view.AttemptID = sel.ID
				}
				raw = render(t, page)
				got, ok = maintenanceTextArea(t, raw, "telemetry-selection")
				prior = protocol.TelemetryConfiguration{}
				if !ok || json.Unmarshal([]byte(got), &prior) != nil || prior.Fingerprint() != current.Fingerprint() {
					t.Fatalf("wrong collection recovery (uncertain=%v): %q", uncertain, got)
				}
				if _, ok := maintenanceTextArea(t, raw, "telemetry-request"); ok {
					t.Fatal("unrelated retained collection request attached to new review")
				}
			}
		})
	}
}
