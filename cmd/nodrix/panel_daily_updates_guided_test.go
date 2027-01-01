package main

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"
)

func guidedPresentationFixture(size int, scene string) *guidedPanel {
	now := time.Date(2027, 1, 2, 14, 28, 0, 0, time.UTC)
	c := guidedUpdateNode{ID: "Controller", Version: "v1.0.0-dev.1", State: "eligible", Seen: now, OS: "linux", Arch: "amd64", SHA256: strings.Repeat("a", 64), Bytes: 55000000}
	v := guidedUpdateView{Controller: c, Source: "github", Channel: "preview", Release: "v1.0.0-dev.2", Notes: "Changes to the sample <script> element", Sources: []string{"github", "trusted-mirror", "offline"}, Local: []string{"offline"}, Checked: now, Auto: true, Backup: "/fixture/controller/backup"}
	for i := 0; i < size; i++ {
		n := c
		n.ID = fmt.Sprintf("node-%03d", i+1)
		n.Group = []string{"Core", "Edge", "Remote"}[i%3]
		n.Location = []string{"Frankfurt, Germany", "هلند، آمستردام", "London, UK", "Unknown"}[i%4]
		n.CountryCode = []string{"DE", "NL", "GB", ""}[i%4]
		n.Address = fmt.Sprintf("192.0.2.%d", i+1)
		if i%4 == 0 {
			n.Keywords = "آلمان فرانکفورت"
		}
		if i%5 == 3 {
			n.State = "current"
			n.Version = v.Release
		}
		if i%11 == 7 {
			n.State, n.Reason = "offline", "no_runtime"
		}
		v.Nodes = append(v.Nodes, n)
	}
	d := &guidedPanel{guidedUpdateView: v}
	if scene == "" {
		return d
	}
	if scene == "failure" {
		d.CheckError = "source_unavailable"
		return d
	}
	targets := []guidedUpdateNode{c}
	if size >= 3 && scene != "controller" {
		targets = slices.Clone(v.Nodes[:3])
	}
	r := &guidedUpdateRun{Operation: "example-update", State: "active", Phase: "activate", Controller: scene == "controller", Source: v.Source, Release: v.Release, Nodes: targets, Revision: 3, Batch: 5}
	d.Detail, d.Run = true, r
	switch scene {
	case "review", "controller":
		d.Review = "fixture <intent>"
		if scene == "review" {
			r.Outside = []string{targets[0].ID}
			r.Excluded = []guidedUpdateNode{v.Nodes[3]}
		}
	case "paused":
		r.Nodes[0].State = "verified"
		r.Nodes[1].State = "rolled_back"
		r.Nodes[1].Reason = "verification_failed"
		r.Nodes[2].State = "queued"
		r.State, r.CanRetry, r.CanStop = "paused", true, true
	case "verified":
		r.State = "verified"
		for i := range r.Nodes {
			r.Nodes[i].State = "verified"
		}
	default:
		r.Nodes[0].State = "active"
		r.CanPause = true
	}
	return d
}

func TestGuidedUpdatesViews(t *testing.T) {
	tpl, err := newPanelTemplate()
	if err != nil {
		t.Fatal(err)
	}
	for _, lang := range []string{"en", "fa"} {
		for _, scene := range []string{"", "failure", "controller", "review", "active", "paused", "verified"} {
			v := panelPresentationFixture(lang, "settings_updates")
			v.Ops.Updates.Guided = guidedPresentationFixture(100, scene)
			var b bytes.Buffer
			if err := tpl.ExecuteTemplate(&b, "panel.html", v); err != nil {
				t.Fatal(err)
			}
			html := b.String()
			if strings.Contains(html, "<script>") || strings.Contains(html, "fixture <intent>") {
				t.Error("unsafe view")
			}
			if strings.Contains(html, `value="apply"`) != (scene == "review" || scene == "controller") {
				t.Errorf("confirmation boundary %s", scene)
			}
			if scene == "review" {
				requirePanelText(t, b.Bytes(), panelText(lang, "gu_outside"))
				requirePanelText(t, b.Bytes(), "node-004")
			}
			if scene == "failure" && strings.Contains(html, `value="review-controller"`) {
				t.Error("cached check appeared actionable")
			}
			if scene == "paused" {
				requirePanelText(t, b.Bytes(), panelText(lang, "gu_retry"))
				requirePanelText(t, b.Bytes(), panelText(lang, "gu_rolled_back"))
			}
		}
	}
}

func TestGuidedUpdateForms(t *testing.T) {
	// Only the update adapter is synthetic. Real signed forms, CSRF checks
	// and the owner-only route remain in the request path.
	was := guidedUpdates
	t.Cleanup(func() { guidedUpdates = was })
	var actions []guidedUpdateRequest
	guidedUpdates = func(ctx context.Context, p *panel, s panelSession, q guidedUpdateRequest) (guidedUpdateView, error) {
		actions = append(actions, q)
		scene := ""
		if q.Operation != "" {
			scene = "paused"
		}
		if q.Action == "review-agents" {
			scene = "review"
		}
		if q.Action == "review-controller" {
			scene = "controller"
		}
		return guidedPresentationFixture(30, scene).guidedUpdateView, nil
	}
	tpl, err := newPanelTemplate()
	if err != nil {
		t.Fatal(err)
	}
	p := &panel{template: tpl}
	s := panelSession{CSRF: "fixture-csrf", ViewKey: "session"}
	send := func(values url.Values, status int) []byte {
		t.Helper()
		req := httptest.NewRequest("POST", guidedPath, strings.NewReader(values.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		if panelForm(w, req, s) {
			v := panelPage{Lang: "en", Page: "settings_updates", CSRF: s.CSRF, Ops: &panelOperations{Updates: &panelUpdates{}}}
			p.guidedPage(context.Background(), w, req, s, v)
		}
		if w.Code != status {
			t.Fatalf("%s got %d want %d", values.Get("guided"), w.Code, status)
		}
		return w.Body.Bytes()
	}
	send(url.Values{"guided": {"apply"}}, 403)
	if len(actions) != 0 {
		t.Fatal("missing CSRF reached adapter")
	}
	review := send(url.Values{"csrf": {s.CSRF}, "guided": {"review-agents"}, "group": {"Edge"}, "picked": {"node-001", "node-002", "node-003"}}, 200)
	q := actions[len(actions)-1]
	if q.Scope != "selected" || len(q.Nodes) != 3 || slices.Contains(q.Visible, "node-001") || !slices.Contains(q.Visible, "node-002") {
		t.Fatal("incorrect selection", q)
	}
	form := url.Values{"csrf": {s.CSRF}, "guided": {"apply"}, "proof": {opsValue(t, review, "proof")}, "intent": {opsValue(t, review, "intent")}, "update": {"other"}, "batch": {"3"}}
	calls := len(actions)
	send(form, 422)
	form.Set("update", "example-update")
	s.ViewKey = "other"
	send(form, 422)
	s.ViewKey = "session"
	if len(actions) != calls {
		t.Fatal("forged request reached adapter")
	}
	send(form, 303)
	q = actions[len(actions)-1]
	if q.Action != "apply" || q.Review != "fixture <intent>" || q.Batch != 3 {
		t.Fatal(q)
	}
	form = url.Values{"csrf": {s.CSRF}, "guided": {"retry"}, "update": {q.Operation}, "revision": {"4"}, "proof": {guidedControlsSignature(s, q.Operation, 3)}}
	send(form, 422)
	form.Set("revision", "3")
	send(form, 303)
	if actions[len(actions)-1].Revision != 3 {
		t.Fatal("lost revision")
	}
}

func TestGuidedLoginReturn(t *testing.T) {
	c := openPanelTestClient(t, context.Background(), panelTestConfig(t, t.TempDir()), nil, "")
	path := guidedOperationURL("update-1")
	_, login, _ := c.request(http.MethodGet, path, "", nil, 303)
	if login != "/login?update=update-1" {
		t.Fatal(login)
	}
	requirePanelText(t, c.get(login, 200), `action="/login?update=update-1"`)
	_, loc := c.post(login, url.Values{"owner": {"fixture-owner"}, "password": {panelTestPassword}}, 303)
	if loc != path {
		t.Fatal(loc)
	}
	if guidedOperationURL("//example.invalid") != guidedPath {
		t.Fatal("open redirect")
	}
}
