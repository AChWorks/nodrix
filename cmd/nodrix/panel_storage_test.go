package main

import (
	"bytes"
	"context"
	"html"
	"net/url"
	"regexp"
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
			if bytes.Contains(b, []byte(`action="/storage/apply"`)) {
				t.Fatal("apply offered on empty or invalid preview")
			}
		}
		if tc.status == 200 {
			requirePanelText(t, translated, panelText("fa", "ds_none"))
			if field(raw, "view_state") != field(translated, "view_state") {
				t.Fatal("language change replaced preview cutoff or identity")
			}
		} else if field(translated, "age") != tc.age || field(translated, "count") != "0" {
			t.Fatal("lost invalid draft")
		}
	}
}
