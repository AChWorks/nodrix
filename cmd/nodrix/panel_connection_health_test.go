package main

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/evidence"
)

func TestConnectionHealthProjection(t *testing.T) {
	tpl, err := newPanelTemplate()
	if err != nil {
		t.Fatal(err)
	}
	failure := time.Date(2026, 12, 10, 10, 11, 12, 0, time.UTC)
	recovery := failure.Add(time.Minute)
	for _, lang := range []string{"en", "fa"} {
		for _, surface := range []string{"connection_detail", "monitoring_connection_detail", "connections_populated", "monitoring_connections"} {
			t.Run(lang+"/"+surface, func(t *testing.T) {
				page := panelPresentationFixture(lang, surface)
				var row *controller.ConnectionSummary
				detail := page.Ops.Connection != nil
				if detail {
					row = &page.Ops.Connection.ConnectionSummary
					page.Ops.Connection.Evidence.Members[0].Management = &evidence.ManagementHealth{State: "recent", LastContact: &recovery}
				} else {
					row = &page.Ops.Connections[0]
				}
				row.Nodes = []string{"fixture-node", "fixture-peer"}
				row.Health = &controller.ConnectionHealth{Application: "mixed", Endpoint: "observed", Overlay: "unmeasured", Public: "unmeasured"}
				row.Checks = []controller.ConnectionCheck{
					{Node: row.Nodes[0], ID: "failed-http", SourceLocation: evidence.ProbeLocation{Country: "IR", Network: "fixture-provider", ASN: 64512}, TargetLocation: evidence.ProbeLocation{Group: "fixture-exit"}, Kind: "https", Target: "[2001:db8::1]:443", Layer: "application", State: "delivery_issue", Reason: "unexpected_response", HTTPStatus: 503, ObserverState: "recent", ObservedAt: failure, LastFailureAt: &failure, Editable: true},
					{Node: row.Nodes[1], ID: "recovered-http", Kind: "http", Target: "192.0.2.2:8080", Layer: "application", State: "delivery_reply", Reason: "success", ObserverState: "recent", ObservedAt: recovery, LastFailureAt: &failure, RecoveredAt: &recovery},
					{Node: row.Nodes[1], ID: "observer-missing", Kind: "http", Target: "192.0.2.2:8888", Layer: "application", State: "delivery_unknown", Reason: "contact_unverified", ObserverState: "stale"},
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
				check := func(body string, parts ...string) {
					t.Helper()
					for _, p := range parts {
						if !strings.Contains(body, p) {
							t.Errorf("missing %q", p)
						}
					}
				}
				for _, human := range []bool{false, true} {
					page.Human = human
					if human {
						page.HumanView = panelPresentationFixture(lang, "human_connection_detail").HumanView
					}
					body := render()
					check(body, "data-check-error", "data-connection-live=", "data-path-summary", `data-layer="application" data-state="mixed"`, panelText(lang, "path_result_mixed"), "failed-http", "recovered-http")
					if !detail {
						check(body, `data-connection-live="list-`)
						continue
					}
					check(body, `data-connection-live="checks-`, "data-path-diagnosis", "[2001:db8::1]:443", "HTTP 503", "🇮🇷", map[string]string{"en": "Iran", "fa": "ایران"}[lang], "fixture-provider AS64512", "fixture-exit", "2026-12-10 10:11:12 UTC", "2026-12-10 10:12:12 UTC", panelText(lang, "path_reason_contact_unverified"), panelText(lang, "path_agent_contact"), panelText(lang, "path_public"))
					saved := row.Checks[2]
					for _, rc := range []struct{ why, state string }{{"observer_binding_failed", "delivery_unknown"}, {"observer_tool_unavailable", "delivery_unknown"}, {"measurement_unavailable", "delivery_unknown"}, {"stale", "delivery_stale"}} {
						row.Checks[2].Reason, row.Checks[2].State, row.Checks[2].ObserverState = rc.why, rc.state, "recent"
						actual := render()
						check(actual, panelText(lang, "path_reason_"+rc.why))
						if strings.Contains(actual, panelText(lang, "path_reason_contact_unverified")) || strings.Count(actual, "data-last-failure") != 2 || strings.Count(actual, "data-recovered") != 1 {
							t.Fatal("observer failure treated as contact or target failure")
						}
					}
					row.Checks[2] = saved
					if strings.Count(body, "data-last-failure") != 2 || strings.Count(body, "data-recovered") != 1 || strings.Count(body, "data-path-check") != 3 {
						t.Fatal("check timestamps or scope changed")
					}
					if human {
						if strings.Contains(body, "/monitoring/reachability/definitions/") {
							t.Fatal("owner controls exposed to a scoped reader")
						}
					} else {
						check(body, "data-monitor-edit", "data-monitor-add")
					}
				}
				row.Health = nil
				if body := render(); strings.Contains(body, "failed-http") || strings.Contains(body, "data-path-summary") || strings.Contains(body, "data-last-failure") {
					t.Fatal("no authorized check projection")
				}
			})
		}
	}
}

func TestConnectionHealthVocabulary(t *testing.T) {
	for prefix, states := range map[string]string{
		"path_result_":     "unmeasured observed issue unconfirmed unknown mixed paused stale",
		"external_state_":  "running interrupted complete partial inconclusive unavailable rate_limited timeout",
		"external_reason_": "ping_reply tcp_connected ping_partial tcp_refused ping_timeout tcp_timeout observer_error invalid_result no_result",
		"path_reason_":     "contact_unverified observer_binding_failed observer_tool_unavailable configuration_unqualified dependency_changed stale measurement_unavailable response_absent refused unexpected_response no_reply timeout paused canceled unavailable",
	} {
		for _, state := range strings.Fields(states) {
			key := prefix + state
			for _, lang := range []string{"en", "fa"} {
				if v := panelText(lang, key); v == "" || v == key {
					t.Error(lang, key)
				}
			}
		}
	}
}
