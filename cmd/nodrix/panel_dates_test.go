package main

import (
	"net/http/httptest"
	"net/url"
	"testing"
	"time"
)

func TestPanelPresetInstants(t *testing.T) {
	now := time.Date(2028, 2, 28, 23, 59, 20, 0, time.UTC)
	options := dateOptionsAt("registration", now)
	if len(options) != 4 || options[0].Value != "at:2028-02-29T00:59:20Z" {
		t.Fatal(options)
	}
	for _, o := range options {
		for range 2 {
			got, err := onboardingRegistrationExpiry(o.Value, "old draft")
			if err != nil || got != o.Value[3:] {
				t.Fatal(got, err)
			}
			form := registrationExpiryForm(o.Value, "old draft")
			if form.Mode != "date" || form.Date+"Z" != got {
				t.Fatal(form)
			}
		}
	}
	for _, mode := range []string{"never", "date", "at:", "unknown"} {
		v := certificateFormValue(url.Values{"certificate_expiry_mode": {mode}})
		if _, err := onboardingUTC(v); err == nil || v == "" || v == "issuer" {
			t.Fatal(mode, v)
		}
	}
	if certificateFormValue(url.Values{"certificate_expiry_mode": {"issuer"}}) != "issuer" {
		t.Fatal("issuer expiry lost")
	}
}

func TestPanelAccessExpiryDraft(t *testing.T) {
	r := httptest.NewRequest("POST", "/", nil)
	r.PostForm = url.Values{"access_expiry_mode": {"date"}, "grant_operation": {"node"}, "grant_node": {"n"}, "grant_resource": {"*"}, "grant_action": {""}}
	d, err := parsePanelAccessDraft(r)
	if err == nil || !d.CustomExpiry || len(d.Grants) != 1 || d.Grants[0].Node != "n" {
		t.Fatal(d, err)
	}
	r.PostForm.Set("expires_at", "2028-03-12T08:03:00.123+03:30")
	d, err = parsePanelAccessDraft(r)
	if err != nil || d.Expiry != r.PostForm.Get("expires_at") {
		t.Fatal(d, err)
	}
	r.PostForm.Set("access_expiry_mode", "never")
	d, err = parsePanelAccessDraft(r)
	if err != nil || d.Expiry != "" || d.CustomExpiry {
		t.Fatal(d, err)
	}
}
func TestPanelHistoryPreset(t *testing.T) {
	q := url.Values{"node": {"n"}, "history_window": {"past_hour"}, "until": {"2020-01-01T00:00"}}
	r := httptest.NewRequest("GET", "/?"+q.Encode(), nil)
	v, err := monitoringQuery(r, &panelOperations{})
	for _, values := range []url.Values{v, func() url.Values {
		ov, _, _, e := overviewTimeQuery(r)
		if e != nil {
			t.Fatal(e)
		}
		return ov
	}()} {
		start, _ := time.Parse(time.RFC3339, values.Get("from"))
		end, _ := time.Parse(time.RFC3339, values.Get("until"))
		if err != nil || values.Has("history_window") || end.Sub(start) != time.Hour || time.Since(end) > time.Minute {
			t.Fatal(values, err)
		}
	}
	q.Set("history_window", "all")
	if err := applyHistoryWindow(q); err != nil || q.Has("from") || q.Has("until") {
		t.Fatal(q, err)
	}
}
