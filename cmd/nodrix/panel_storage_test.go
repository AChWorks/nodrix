package main

import (
	"bytes"
	"context"
	"github.com/AChWorks/nodrix/internal/controller"
	"html"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestRetentionAge(t *testing.T) {
	for input, want := range map[string]time.Duration{"30d": 720 * time.Hour, " 0d ": 0, "0": 0, "48h": 48 * time.Hour, "1h30m": 90 * time.Minute, "30ms": 30 * time.Millisecond, "106751d": 106751 * 24 * time.Hour} {
		got, err := retentionAge(input)
		if err != nil || got != want {
			t.Errorf("%q: got %v, %v", input, got, err)
		}
		if d, e := retentionAge(retentionAgeLabel(got)); e != nil || d != want {
			t.Errorf("round trip: %q", input)
		}
	}
	for _, input := range []string{"-1d", "1.5d", "-1h", "d", "106752d", "18446744073709551616d", "1dd", "30"} {
		if _, err := retentionAge(input); err == nil {
			t.Errorf("accepted %q", input)
		}
	}
}

func TestPanelStoragePreviewLanguage(t *testing.T) {
	p := openPanelTestClient(t, context.Background(), panelTestConfig(t, t.TempDir()), nil, "")
	p.login()
	field := func(b []byte, name string) string {
		t.Helper()
		m := regexp.MustCompile(`name="` + name + `" value="([^"]*)"`).FindSubmatch(b)
		if m == nil {
			t.Fatal("missing", name)
		}
		return html.UnescapeString(string(m[1]))
	}
	for _, tc := range []struct {
		age    string
		status int
	}{{"30d", 200}, {"invalid", 422}} {
		raw, _ := p.post("/storage/preview?lang=en", url.Values{"age": {tc.age}, "count": {"0"}}, tc.status)
		translated, _ := p.post("/view-language?lang=fa", url.Values{"view_state": {field(raw, "view_state")}, "view_signature": {field(raw, "view_signature")}}, tc.status)
		for _, b := range [][]byte{raw, translated} {
			requirePanelText(t, b, `data-storage-scope="backup"`)
			requirePanelText(t, b, tc.age)
			if tc.status == 422 {
				requirePanelText(t, b, `<select name="catalog" dir="ltr">`)
			}
			if bytes.Contains(b, []byte(`action="/storage/apply"`)) {
				t.Fatal("apply offered on empty or invalid preview")
			}
		}
		if tc.status == 200 {
			requirePanelText(t, translated, panelText("fa", "ds_none"))
			if field(raw, "view_state") != field(translated, "view_state") {
				t.Fatal("language change replaced preview cutoff or identity")
			}
		} else if !bytes.Contains(translated, []byte(panelText("fa", "ds_bad_age"))) {
			t.Fatal("age validation lacked localized correction")
		} else if field(translated, "age") != tc.age || field(translated, "count") != "0" {
			t.Fatal("lost invalid draft")
		}
	}
}

func TestPanelStorageAttemptSeparateFromHistory(t *testing.T) {
	tpl, err := newPanelTemplate()
	if err != nil {
		t.Fatal(err)
	}
	for _, lang := range []string{"en", "fa"} {
		v := panelReviewFixture(lang, "storage")
		v.RetentionOperations = []controller.BackupRetentionOperation{{ID: "prior-run", State: controller.RetentionCompleted}}
		v.CleanupAttempt = &panelCleanupAttempt{ID: "attempt-id", State: controller.RetentionPreparing}
		for _, publication := range []bool{false, true} {
			if publication {
				v.CleanupAttempt.ObservedItem = &controller.BackupRetentionItem{BackupID: "observed-file", State: controller.RetentionRemoved}
			}
			var b bytes.Buffer
			if err := tpl.ExecuteTemplate(&b, "panel.html", v); err != nil {
				t.Fatal(err)
			}
			attempt, history, found := strings.Cut(b.String(), panelText(lang, "cleanup_activity"))
			if !found || !strings.Contains(attempt, "attempt-id") || strings.Contains(attempt, "observed-file") != publication || strings.Contains(history, "attempt-id") || !strings.Contains(history, "prior-run") {
				t.Error("failed attempt replaced durable activity or lost observed result")
			}
		}
		if panelFailureGuidance(lang, "panel.settings/panel.retention.age", "configuration") != panelText(lang, "ds_bad_age") {
			t.Error("wrong policy guidance")
		}
	}
}
