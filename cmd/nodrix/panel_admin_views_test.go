package main

import (
	"bytes"
	"net/url"
	"strings"
	"testing"

	"github.com/AChWorks/nodrix/internal/controller"
)

func TestJobListSwitchPreservesScope(t *testing.T) {
	source := controller.BrowseQuery{
		Node: "edge-1", Engine: "address", Search: "id+one & more", Limit: 2, State: "attention", Cursor: "old",
		Since: "2026-11-30T00:00:00+03:30", Until: "2026-12-02T00:00:00Z",
	}
	for _, human := range []bool{true, false} {
		path := "/operations"
		if human {
			path = "/human/jobs"
		}
		p := panelPage{Human: human}
		for _, state := range []string{"", "follow_up", "uncertain"} {
			target, err := url.Parse(p.JobListURL(source, state))
			if err != nil || target.Path != path {
				t.Fatalf("bad list URL %v %v", target, err)
			}
			expected := source.Values()
			expected.Del("cursor")
			if state == "" {
				expected.Del("state")
			} else {
				expected.Set("state", state)
			}
			if target.RawQuery != expected.Encode() {
				t.Fatalf("filter switch: got %s, want %s", target.RawQuery, expected.Encode())
			}
		}
		if got := p.JobListURL(controller.BrowseQuery{Limit: 25, Cursor: "old"}, ""); got != path {
			t.Errorf("default list: %s", got)
		}
	}
	if _, err := parseOperationQuery(url.Values{"engine": {""}, "state": {"follow_up"}}, nil, "jobs"); err != nil {
		t.Fatal(err)
	}
	if _, err := parseOperationQuery(url.Values{"engine": {"", "address"}}, nil, "jobs"); err == nil {
		t.Error("accepted ambiguous engine filter")
	}
}

func TestAdminViewsAndFallbacks(t *testing.T) {
	tpl, err := newPanelTemplate()
	if err != nil {
		t.Fatal(err)
	}
	for _, lang := range []string{"en", "fa"} {
		render := func(name string, p panelPage) string {
			t.Helper()
			p.Lang = lang
			var out bytes.Buffer
			if err := tpl.ExecuteTemplate(&out, name, p); err != nil {
				t.Fatal(err)
			}
			return out.String()
		}
		for name, path := range map[string]string{"settings": "/settings", "settings_updates": "/settings/updates", "settings_alerts": "/settings/alerts", "settings_management": "/settings/management", "human_settings": "/settings/users", "settings_access": "/settings/access"} {
			raw := render("settings_tabs", panelPage{Page: name})
			if strings.Count(raw, `aria-current="page"`) != 1 || !strings.Contains(raw, `href="`+path+`" aria-current="page"`) {
				t.Errorf("%s invalid current settings tab for %s", lang, path)
			}
		}
		session := panelPage{Error: "invalid", SessionInput: "<wrong>", LanguageEN: "/settings?lang=en#sessions", LanguageFA: "/settings?lang=fa#sessions"}
		raw := render("settings_general", session)
		if !strings.Contains(raw, `#sessions"`) || !strings.Contains(raw, `value="&lt;wrong&gt;" aria-invalid="true"`) || !strings.Contains(raw, `href="/overview#customize-overview"`) {
			t.Error("session correction must retain safe input and canonical navigation")
		}
		session.Offline = true
		if strings.Contains(render("settings_general", session), "/overview") {
			t.Error("live-only customization offered during recovery")
		}

		p := panelReviewFixture(lang, "schedules")
		p.Schedules = []panelScheduleView{{ID: "nightly", Catalog: "/catalog-a"}, {ID: "paused", Catalog: "/catalog-b", Paused: true}}
		p.Destinations = []panelDestinationView{{ID: "channel-a", Schedule: "nightly", Chat: "fixture"}}
		p.PolicyAttempt = &panelPolicyAttempt{Section: "backup_deliveries", ID: "channel-a"}
		p.ConfigWritable = false
		raw = render("bk_schedules", p)
		for _, want := range []string{`href="#destinations"`, `data-detail-initial="destinations"`, `id="schedule-list"`, `id="destinations"`, "nightly", "channel-a"} {
			if !strings.Contains(raw, want) {
				t.Errorf("schedule fallback omitted %s", want)
			}
		}
		if strings.Contains(raw, `method="post"`) {
			t.Error("read-only schedule exposed mutation form")
		}
		if count := p.EnabledSchedules(); count != 1 {
			t.Errorf("enabled schedules: %d", count)
		}
		p = panelPresentationFixture(lang, "settings_alerts")
		p.DailyAlerts.Policies = []probeHealthScheduleConfig{{Policy: controller.ProbeHealthPolicy{ID: "check", Revision: "current"}}}
		p.DailyAlerts.Config.Routing.Routes = []controller.AlertRoute{
			{Channel: "active-route", Match: controller.AlertMatch{Policy: "check", Revision: "current"}},
			{Channel: "stale-route", Match: controller.AlertMatch{Policy: "check", Revision: "previous"}},
		}
		raw = render("daily_alerts", p)
		_, rows, _ := strings.Cut(raw, `id="rules"`)
		first, _, _ := strings.Cut(rows, `</tbody>`)
		if !strings.Contains(first, "active-route") || strings.Contains(first, "stale-route") {
			t.Error("channel summary did not respect policy revision")
		}
		p.ConfigWritable = false
		if strings.Contains(render("daily_alerts", p), `href="#new-rule"`) {
			t.Error("read-only alerts offered a new rule")
		}
	}
}
