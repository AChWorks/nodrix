package main

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/evidence"
)

// Parser-only synthetic examples. No provider or target is contacted.
func TestExternalCheckForm(t *testing.T) {
	r := httptest.NewRequest(http.MethodPost, "/connectivity/connections/workflow/path-a/external-check?confirm_public=yes", nil)
	r.SetPathValue("kind", "workflow")
	r.SetPathValue("id", "path-a")
	id := diagnostic.NewRequestID()
	valid := func() url.Values {
		return url.Values{
			"address": {"1.1.1.1"}, "check_method": {"ping"}, "confirm_public": {"yes"}, "revision": {"2"},
			"request_id": {id}, "writer_generation": {""},
		}
	}
	r.PostForm = valid()
	got, ok := publicCheckForm(r)
	if !ok || got.Kind != "workflow" || got.ID != "path-a" || got.Revision != 2 || got.RequestID != id || !got.ConfirmPublic || got.Provider != "check_host" || got.Port != 0 || got.WriterGeneration != "" {
		t.Fatal("incorrect form mapping", got)
	}
	r.PostForm.Set("check_method", "tcp")
	r.PostForm.Set("address", "2606:4700:4700::1111")
	r.PostForm.Set("port", "443")
	r.PostForm.Set("writer_generation", "marked")
	got, ok = publicCheckForm(r)
	if !ok || got.Port != 443 || got.WriterGeneration != "marked" || externalTarget(got.Address, got.Port) != "[2606:4700:4700::1111]:443" {
		t.Fatal("incorrect TCP selection", got)
	}
	for _, change := range []func(url.Values){
		func(v url.Values) { v.Del("confirm_public") },
		func(v url.Values) { v.Add("confirm_public", "no") },
		func(v url.Values) { v.Del("writer_generation") },
		func(v url.Values) { v.Set("request_id", "") },
		func(v url.Values) { v.Set("revision", "0") },
		func(v url.Values) { v.Set("address", "127.0.0.1") },
		func(v url.Values) { v.Set("address", "https://example.com/?k=private") },
		func(v url.Values) { v.Add("address", "8.8.8.8") },
		func(v url.Values) { v.Set("port", "443") },
		func(v url.Values) { v.Set("check_method", "http") },
		func(v url.Values) { v.Set("check_method", "tcp") },
		func(v url.Values) { v.Set("check_method", "tcp"); v.Set("port", "65536") },
	} {
		r.PostForm = valid()
		change(r.PostForm)
		if _, valid := publicCheckForm(r); valid {
			t.Fatalf("accepted invalid form %v", r.PostForm)
		}
	}
	w := httptest.NewRecorder()
	new(panel).externalCheck(w, r, panelSession{CSRF: "not-submitted"})
	if w.Code != http.StatusForbidden {
		t.Fatal("missing CSRF accepted")
	}
}

func TestExternalCheckPresentation(t *testing.T) {
	tpl, err := newPanelTemplate()
	if err != nil {
		t.Fatal(err)
	}
	for _, lang := range []string{"en", "fa"} {
		for _, surface := range []string{"connection_detail", "monitoring_connection_detail", "connections_populated", "monitoring_connections"} {
			t.Run(lang+"/"+surface, func(t *testing.T) {
				page := panelPresentationFixture(lang, surface)
				var row *controller.ConnectionSummary
				detail := page.Ops.Connection
				if detail != nil {
					row = &detail.ConnectionSummary
					detail.CurrentWriterGeneration = "generation-a"
				} else {
					row = &page.Ops.Connections[0]
				}
				row.Health = &controller.ConnectionHealth{Application: "issue", Endpoint: "observed", Overlay: "unmeasured", Public: "mixed"}
				lat := 0.0
				row.External = &controller.ExternalReport{
					Provider: "check_host", Method: "tcp", Address: "2001:db8::1", Port: 443,
					Freshness: "recent", Iran: "issue", Other: "observed", Signal: "mixed", CompletedAt: time.Date(2026, 12, 10, 10, 11, 12, 0, time.UTC),
					ExternalMeasurement: evidence.ExternalMeasurement{State: "partial", Observations: []evidence.ExternalObservation{
						{ID: "example-ir", Location: evidence.ProbeLocation{Country: "ir", Group: "Tehran", ASN: 64496, Network: "Example"}, Outcome: "issue", Reason: "tcp_refused"},
						{ID: "example-other", Location: evidence.ProbeLocation{Country: "nl"}, Outcome: "observed", Reason: "tcp_connected", LatencyMS: &lat},
					}},
				}
				render := func() string {
					t.Helper()
					var b bytes.Buffer
					name := "connections"
					if strings.HasPrefix(surface, "monitoring_") {
						name = "monitoring_catalog"
					}
					if err := tpl.ExecuteTemplate(&b, name, page); err != nil {
						t.Fatal(err)
					}
					return b.String()
				}
				for _, human := range []bool{false, true} {
					page.Human = human
					if human {
						page.HumanView = panelPresentationFixture(lang, "human_connection_detail").HumanView
					}
					row.CanExternalCheck = false
					body := render()
					if !strings.Contains(body, `data-layer="public" data-state="mixed"`) || !strings.Contains(body, `data-layer="application" data-state="issue"`) || strings.Contains(body, "data-external-check") {
						t.Fatal("summary, scope or write grant mismatch")
					}
					if detail == nil {
						if strings.Contains(body, "example-ir") {
							t.Fatal("list should not expand observations")
						}
						continue
					}
					for _, value := range []string{"data-external-report", "[2001:db8::1]:443", "example-ir", "AS64496", "0.0 ms", panelText(lang, "external_reason_tcp_refused"), panelText(lang, "external_scope"), "2026-12-10 10:11:12 UTC"} {
						if !strings.Contains(body, value) {
							t.Fatal("missing", value)
						}
					}
					row.External.State = "inconclusive"
					empty := render()
					if !strings.Contains(empty, panelText(lang, "external_state_inconclusive")) || strings.Contains(empty, panelText(lang, "external_state_unavailable")) {
						t.Fatal("observer errors labeled as provider outage")
					}
					row.External.State = "partial"
					row.CanExternalCheck = true
					body = render()
					start := strings.Index(body, `<form method="post" action="`+connectionLink(human, row.Kind, row.ID)+`/external-check"`)
					if start < 0 {
						t.Fatal("authorized launch missing")
					}
					if strings.LastIndex(body[:start], "data-connection-live=") > strings.LastIndex(body[:start], "<details data-external-section>") {
						t.Fatal("live region inside form")
					}
					form := body[start:][:strings.Index(body[start:], "</form>")]
					for _, want := range []string{`name="csrf"`, `name="writer_generation" value="generation-a"`, `name="revision" value="1"`, `name="confirm_public" value="yes" required`, panelText(lang, "external_consent"), `name="address" required`, `name="check_method" required`, `data-operation-when="check_method:tcp"`} {
						if !strings.Contains(form, want) {
							t.Fatal("missing consent or selection", want)
						}
					}
					if strings.Contains(form, " checked") || strings.Contains(form, "2001:db8") || strings.Contains(form, "example-ir") {
						t.Fatal("public disclosure preselected")
					}
					request := opsValue(t, []byte(form), "request_id")
					if !diagnostic.ValidRequestID(request) || strings.Contains(render(), request) {
						t.Fatal("request identity must be fresh per form")
					}
					if strings.Contains(form, `name="return_to" value="monitoring"`) != strings.HasPrefix(surface, "monitoring_") {
						t.Fatal("wrong return context")
					}
					detail.CurrentRevision++
					if strings.Contains(render(), "data-external-check") || strings.Contains(render(), "example-ir") {
						t.Fatal("historical public controls or stale report")
					}
					detail.CurrentRevision--
					row.Retired = true
					if strings.Contains(render(), "data-external-check") {
						t.Fatal("retired controls")
					}
					row.Retired = false
				}
			})
		}
	}
}
