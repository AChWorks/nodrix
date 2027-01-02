package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/AChWorks/nodrix/internal/controller"
)

func TestPanelAdminNavigation(t *testing.T) {
	tpl, err := newPanelTemplate()
	if err != nil {
		t.Fatal(err)
	}
	for _, lang := range []string{"en", "fa"} {
		render := func(v panelPage) string {
			t.Helper()
			v.Lang = lang
			var b bytes.Buffer
			if err := tpl.ExecuteTemplate(&b, "panel.html", v); err != nil {
				t.Fatal(err)
			}
			return b.String()
		}
		check := func(doc string, want ...string) {
			t.Helper()
			for _, value := range want {
				if !strings.Contains(doc, value) {
					t.Errorf("%s missing %q", lang, value)
				}
			}
		}
		for _, c := range []struct{ page, anchor string }{
			{"backups", "create-backup"}, {"schedules", "new-schedule"}, {"storage", "cleanup-preview"}, {"settings_access", "add-client"},
		} {
			v := panelPage{Page: c.page, ConfigWritable: true}
			if c.page == "settings_access" {
				v.Access = &panelAccessView{Draft: &panelAccessDraft{Action: "issue"}, ListObserved: true}
			}
			body := render(v)
			link, target := strings.Index(body, `href="#`+c.anchor+`"`), strings.Index(body, `id="`+c.anchor+`"`)
			// Header actions precede their forms. A missing destination also links back to the schedule.
			if link < 0 || target < 0 || link > target {
				t.Errorf("%s missing or misplaced shortcut for %s", lang, c.anchor)
			}
			if v.Access != nil {
				check(body, panelText(lang, "search_client_id"), panelText(lang, "access_before_issue"), `type="datetime-local"`, `name="expires_at"`)
			}
		}
		if strings.Contains(render(panelPage{Page: "backups", Uncertain: true}), `href="#create-backup"`) || strings.Contains(render(panelPage{Page: "schedules"}), `href="#new-schedule"`) {
			t.Fatal("unavailable action shortcut")
		}
		check(render(panelPage{Page: "human_settings", HumanView: &panelHumanView{Observed: true}}), panelText(lang, "search_user_id"), panelText(lang, "review_user_account"))
		check(render(panelPage{Page: "human_settings", HumanView: &panelHumanView{Observed: true, Selected: &controller.HumanAccount{ID: "account"}}}), panelText(lang, "review_user_account"), panelText(lang, "review_user_connection"))
		check(render(panelReviewFixture(lang, "backup")), panelText(lang, "retry_warning"), panelText(lang, "check_status"), `name="resume"`)
		backup := panelReviewFixture(lang, "backup")
		backup.Backup.ArtifactState = controller.BackupArtifactVerified
		backup.DeliveriesObserved = true
		backup.Catalog = "active"
		path := "/backups/" + backup.Backup.ID
		check(render(backup), `href="`+path+`?catalog=active">`+panelText(lang, "check_status"), `href="`+path+`/download?catalog=active"`, `action="`+path+`/restore"`, `action="`+path+`/deliver"`)

		plan := render(panelReviewFixture(lang, "plan"))
		check(plan, panelText(lang, "restore_impact"), `href="#finding-`, `id="finding-`, `name="confirm"`)
		native := panelPresentationFixture(lang, "native_actions")
		doc := render(native)
		check(doc, `data-native-actions`, `href="/operations/new?node="`, `href="/operations/new/inspect?node=fixture-node&amp;engine=stl&amp;q=stl`)
		if strings.Contains(doc, `action="/connectivity/inspect"`) || strings.Contains(doc, `action="/operations/submit"`) {
			t.Fatal("native inventory bypasses target review")
		}
		native.Ops.MonitoringInstances = nil
		native.InventoryInstancesFailed = true
		check(render(native), panelText(lang, "read_unavailable"), `action="/operations/new/inspect"`)
		follow := panelPresentationFixture(lang, "operations_empty")
		follow.Ops.Query.State = "follow_up"
		check(render(follow), panelText(lang, "admin_no_follow"))
		for _, test := range []struct {
			complete bool
			query    string
		}{{false, ""}, {true, "fixture"}} {
			follow.Ops.ReadComplete = test.complete
			follow.Ops.Query.Search = test.query
			doc := render(follow)
			if strings.Contains(doc, panelText(lang, "admin_no_follow")) {
				t.Fatal("partial or filtered read claimed no follow-up is needed")
			}
			check(doc, `class="inline-form network-filters admin-job-filters"`)
		}
		u := &controller.BackupStorageUsage{Partial: true, Categories: []controller.BackupStorageCategory{{Kind: "archives"}}}
		summary := func() string {
			doc := render(panelPage{Page: "storage", BackupStorage: u})
			_, archives, _ := strings.Cut(doc, panelText(lang, "ui_archives")+" · "+panelText(lang, "apparent"))
			card, _, _ := strings.Cut(archives, "</div>")
			return card
		}
		check(summary(), `<strong>`+panelText(lang, "unknown")+`</strong>`)
		u.Partial = false
		check(summary(), `<strong><bdi>0 B</bdi></strong>`)
	}
}

func TestStorageSegmentsUseOnlyObservedCategoryTotals(t *testing.T) {
	database := int64(128)
	categories := []controller.ControllerStorageCategory{
		{Category: "operational_data", ObservedRelations: 1, ObservedBytes: 6},
		{Category: "telemetry_history", ObservedRelations: 1, ObservedBytes: 2},
	}
	v := panelPage{DatabaseStorage: &controller.ControllerStorageUsage{Categories: categories, DatabaseBytes: &database}}
	segments := v.StorageSegments()
	if len(segments) != 2 || segments[0].Width != .75 || segments[1].Start != .75 || segments[1].Width != .25 {
		t.Fatalf("unexpected category shares: %#v", segments)
	}
	categories[1].UnobservedRelations = 1
	if v.StorageSegments() != nil {
		t.Fatal("partial measurements represented as a complete distribution")
	}
	categories[1].UnobservedRelations = 0
	categories[0].ObservedBytes, categories[1].ObservedBytes = 0, 0
	if v.StorageSegments() != nil {
		t.Fatal("empty database has no category distribution")
	}
}
