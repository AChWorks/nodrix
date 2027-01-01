package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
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
	if size >= 3 && scene != "controller" && scene != "restored" && scene != "recovery" {
		targets = slices.Clone(v.Nodes[:3])
	}
	r := &guidedUpdateRun{Operation: "example-update", State: "active", Phase: "activate", Controller: scene == "controller" || scene == "restored" || scene == "recovery", Source: v.Source, Release: v.Release, Nodes: targets, Revision: 3, Batch: 5}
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
		r.State, r.CanRetry, r.CanStop, r.CanResume = "paused", true, true, true
	case "rejected":
		r.Nodes[0].State, r.Nodes[0].Reason = "rejected", "source_profile"
		r.Nodes[1].State = "verified"
		r.Nodes[2].State = "queued"
		r.State, r.CanRetry = "rejected", true
	case "restored":
		r.State, r.CanRetry = "rolled_back", true
		r.Nodes[0].State, r.RecoveryOperation = "rolled_back", "recovery-001"
	case "recovery":
		r.State, r.CanReconcile = "recovery", true
		r.Nodes[0].State, r.RecoveryOperation = "recovery", "recovery-001"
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
		for _, scene := range []string{"", "failure", "controller", "review", "active", "paused", "verified", "restored", "recovery", "rejected"} {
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
			if scene == "verified" {
				requirePanelText(t, b.Bytes(), "v1.0.0-dev.1 → v1.0.0-dev.2")
			}
			if scene == "review" {
				requirePanelText(t, b.Bytes(), panelText(lang, "gu_outside"))
				requirePanelText(t, b.Bytes(), "node-004")
			}
			if scene == "failure" && strings.Contains(html, `value="review-controller"`) {
				t.Error("cached check appeared actionable")
			}
			if scene == "rejected" {
				requirePanelText(t, b.Bytes(), panelText(lang, "gu_rejected_help"))
				requirePanelText(t, b.Bytes(), panelText(lang, "gu_source_profile"))
				if !slices.Equal(v.Ops.Updates.Guided.Run.RetryTargets(), []string{"node-001"}) {
					t.Fatal("incorrect retry scope")
				}
			}
			if scene == "restored" || scene == "recovery" {
				requirePanelText(t, b.Bytes(), "recovery-001")
				if strings.Contains(html, `value="review-controller"`) != (scene == "restored") {
					t.Error("Controller retry available before recovery")
				}
			}
			if scene == "paused" {
				if ids := v.Ops.Updates.Guided.Run.RetryTargets(); !slices.Equal(ids, []string{"node-002"}) {
					t.Fatalf("retry included unaffected Agents: %q", ids)
				}
				for _, key := range []string{"gu_retry_continue", "gu_retry_first", "gu_skip_failed"} {
					requirePanelText(t, b.Bytes(), panelText(lang, key))
				}
				if strings.Contains(html, panelText(lang, "gu_retry_targets")) {
					t.Error("concealed automatic queue continuation")
				}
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
	client := openPanelTestClient(t, context.Background(), panelTestConfig(t, t.TempDir()), &backupManager{store: &controller.Store{}}, "")
	client.get(guidedPath, 303)
	client.login()
	client.request("POST", guidedPath, "application/x-www-form-urlencoded", strings.NewReader("guided=apply"), 403)
	if len(actions) != 0 {
		t.Fatal("missing CSRF reached adapter")
	}
	overview := client.get(guidedPath, 200)
	requirePanelText(t, overview, controllerBuild().Artifact.SHA256)
	requirePanelText(t, overview, `href="/settings/updates?node=node-002"`)
	client.post(guidedPath, url.Values{"guided": {"check"}}, 303)
	client.post(guidedPath, url.Values{"guided": {"preferences"}, "source": {"trusted-mirror"}, "channel": {"preview"}, "auto": {"yes"}}, 303)
	if q := actions[len(actions)-1]; q.Action != "preferences" || q.Source != "trusted-mirror" || q.Channel != "preview" || !q.Auto {
		t.Fatal(q)
	}
	raw, _ := client.post(guidedPath, url.Values{"guided": {"review-controller"}, "release": {"v1.0.0-dev.2"}}, 200)
	requirePanelText(t, raw, "/fixture/controller/backup")
	requirePanelText(t, raw, panelText("en", "gu_confirm"))
	if strings.Contains(opsValue(t, raw, "view_state"), "node-030") {
		t.Fatal("unrelated fleet leaked into Controller review")
	}
	client.post(guidedPath, url.Values{"one": {"node-003"}, "picked": {"node-004"}}, 200)
	if q := actions[len(actions)-1]; q.Scope != "one" || !slices.Equal(q.Nodes, []string{"node-003"}) {
		t.Fatal("single target expanded", q)
	}
	for _, scope := range []string{"all", "group", "filtered"} {
		input := url.Values{"guided": {"review-agents"}}
		if scope == "group" {
			input.Set("group", "Core")
		}
		if scope == "filtered" {
			input.Set("search", "آلمان")
		}
		client.post(guidedPath, input, 200)
		q := actions[len(actions)-1]
		if scope != q.Scope || len(q.Nodes) == 0 || len(q.Nodes) >= len(q.Visible) || slices.Contains(q.Nodes, "node-004") || slices.Contains(q.Nodes, "node-008") {
			t.Fatalf("%s included unavailable members or lost exclusions: %+v", scope, q)
		}
	}
	review, _ := client.post(guidedPath, url.Values{"guided": {"review-agents"}, "group": {"Edge"}, "picked": {"node-001", "node-002", "node-003"}}, 200)
	q := actions[len(actions)-1]
	if q.Scope != "selected" || len(q.Nodes) != 3 || slices.Contains(q.Visible, "node-001") || !slices.Contains(q.Visible, "node-002") {
		t.Fatal("incorrect selection", q)
	}
	translated := switchFixtureView(t, client, review, "fa", 200)
	requirePanelText(t, translated, panelText("fa", "gu_outside"))
	if opsValue(t, translated, "proof") != opsValue(t, review, "proof") || opsValue(t, translated, "intent") != opsValue(t, review, "intent") {
		t.Fatal("language switch changed reviewed intent")
	}
	form := url.Values{"guided": {"apply"}, "proof": {opsValue(t, review, "proof")}, "intent": {opsValue(t, review, "intent")}, "update": {"other"}, "batch": {"3"}}
	calls := len(actions)
	client.post(guidedPath, form, 422)
	form.Set("update", "example-update")
	form.Set("batch", "0")
	client.post(guidedPath, form, 422)
	form.Set("batch", "3")
	other := panelClientAt(t, client.server)
	other.login()
	other.post(guidedPath, form, 422)
	if len(actions) != calls {
		t.Fatal("forged request reached adapter")
	}
	_, loc := client.post(guidedPath, form, 303)
	q = actions[len(actions)-1]
	if q.Action != "apply" || q.Review != "fixture <intent>" || q.Batch != 3 || loc != guidedOperationURL(q.Operation) {
		t.Fatal(q, loc)
	}
	run := client.get(loc, 200)
	form = url.Values{"guided": {"retry"}, "update": {q.Operation}, "revision": {"4"}, "proof": {opsValue(t, run, "proof")}}
	client.post(guidedPath, form, 422)
	form.Set("revision", "3")
	client.post(guidedPath, form, 303)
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

func TestGuidedUpdateOwnerOnly(t *testing.T) {
	const cookie = "fixture-limited"
	limited := panelSession{Human: &controller.HumanAccessSession{}, HumanID: "restricted", Expires: time.Now().Add(time.Minute), CSRF: "fixture-csrf", ViewKey: "fixture-key"}
	p := &panel{sessions: map[[32]byte]panelSession{sha256.Sum256([]byte(cookie)): limited}}
	for _, method := range []string{"GET", "POST"} {
		req := httptest.NewRequest(method, guidedOperationURL("update-1"), strings.NewReader("guided=check&csrf="+limited.CSRF))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.AddCookie(&http.Cookie{Name: "nodrix-session", Value: cookie})
		out := httptest.NewRecorder()
		p.withOwner(p.updatesPage).ServeHTTP(out, req)
		if out.Code != http.StatusForbidden || bytes.Contains(out.Body.Bytes(), []byte("data-guided-updates")) {
			t.Fatalf("restricted %s status %d", method, out.Code)
		}
	}
}
