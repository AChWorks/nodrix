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
			// Destinations link back to the schedule above. The other shortcuts precede their forms.
			if link < 0 || target < 0 || (c.page == "schedules") != (link > target) {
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
