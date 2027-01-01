package main

import (
	"bytes"
	"context"
	"encoding/json"
	"html"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/protocol"
)

func testAccessCredential(t *testing.T, b []byte) string {
	t.Helper()
	m := regexp.MustCompile(`id="access-credential"[^>]* value="([^"]+)"`).FindSubmatch(b)
	if len(m) != 2 {
		t.Fatal("new credential not displayed")
	}
	return html.UnescapeString(string(m[1]))
}
func testPanelAccessLifecycle(t *testing.T, ctx context.Context, p *panelTestClient, store *controller.Store) {
	t.Helper()
	p.get("/settings?lang=en", 200)
	first := p.get("/settings/access?lang=en", 200)
	for _, want := range []string{"API / MCP access", "recovery_catalog", "Add client"} {
		requirePanelText(t, first, want)
	}
	form := url.Values{"id": {"web-fixture"}, "action": {"issue"}, "grant_operation": {"nodes", "resources"}, "grant_node": {"*", "fixture-node-a"}, "grant_resource": {"*", "address:fixture"}, "grant_action": {"", ""}}
	// Exercise the script-free controls before creating any credential.
	requirePanelText(t, first, "name=\"grant_intent\" value=\"add\"")
	form.Set("grant_intent", "add")
	form.Set("access_expiry_mode", "date")
	added, _ := p.post("/settings/access/preview?lang=en", form, 200)
	if bytes.Count(added, []byte("name=\"grant_operation\"")) != 4 || bytes.Contains(added, []byte("id=\"access-credential\"")) {
		t.Fatal("add must append one blank row beside two rows and a template without issuing a credential")
	}
	requirePanelText(t, added, "value=\"address:fixture\"")
	requirePanelText(t, added, "value=\"date\" selected")
	form.Set("grant_intent", "search")
	form.Set("grant_lookup", "fixture-node-a")
	choices, _ := p.post("/settings/access/preview?lang=en", form, 200)
	requirePanelText(t, choices, "<option value=\"fixture-node-a\">")
	form.Set("grant_intent", "test")
	form.Set("test_operation", "resources")
	form.Set("test_node", "fixture-node-a")
	form.Set("test_resource", "address:fixture")
	match, _ := p.post("/settings/access/preview?lang=fa", form, 200)
	requirePanelText(t, match, panelText("fa", "access_test_match"))
	form.Set("test_node", "fixture-node-b")
	miss, _ := p.post("/settings/access/preview?lang=en", form, 200)
	requirePanelText(t, miss, panelText("en", "access_test_miss"))
	for _, body := range [][]byte{added, choices, match, miss} {
		if bytes.Contains(body, []byte("name=\"prepared\"")) || bytes.Contains(body, []byte("id=\"access-credential\"")) {
			t.Fatal("draft prepared credential")
		}
	}
	form.Add("grant_intent", "add")
	p.post("/settings/access/preview", form, 422)
	form.Del("grant_intent")
	form.Del("access_expiry_mode")
	b, _ := p.post("/settings/access/preview", form, 200)
	token := testAccessCredential(t, b)
	raw, sig := opsValue(t, b, "prepared"), opsValue(t, b, "signature")
	var selected panelAccessPrepared
	if err := json.Unmarshal([]byte(raw), &selected); err != nil || selected.Change == nil || selected.Change.CredentialSHA256 != protocol.Digest([]byte(token)) {
		t.Fatal("prepared credential identity")
	}
	if strings.Contains(raw, token) || strings.Contains(opsValue(t, b, "view_state"), token) {
		t.Fatal("bearer included in signed view or submit")
	}
	if _, err := store.AccessClient(ctx, "web-fixture"); err == nil {
		t.Fatal("preview admitted credential")
	}
	// Cross-session signature / tamper and CSRF are rejected before effects.
	altered := strings.Replace(raw, "web-fixture", "foreign-fixture", 1)
	p.post("/settings/access/submit", url.Values{"prepared": {altered}, "signature": {sig}, "confirm": {"yes"}}, 422)
	p.request("POST", "/settings/access/submit", "application/x-www-form-urlencoded", strings.NewReader(url.Values{"prepared": {raw}, "signature": {sig}, "confirm": {"yes"}, "csrf": {"wrong"}}.Encode()), 403)
	fa := switchFixtureView(t, p, b, "fa", 200)
	if bytes.Contains(fa, []byte(token)) || opsValue(t, fa, "prepared") != raw {
		t.Fatal("language view changed intent or repeated bearer")
	}
	p.post("/settings/access/submit", url.Values{"prepared": {raw}, "signature": {sig}}, 422)
	exact := url.Values{"prepared": {raw}, "signature": {sig}, "confirm": {"yes"}}
	_, loc := p.post("/settings/access/submit", exact, 303)
	if loc != "/settings/access/web-fixture" {
		t.Fatal("wrong readback destination", loc)
	}
	p.post("/settings/access/submit", exact, 303)
	client, err := store.AccessClient(ctx, "web-fixture")
	if err != nil || client.Revision != selected.Change.Revision || client.UpdatedBy != "panel-owner:fixture-owner" || len(client.Grants) != 2 {
		t.Fatal("client readback mismatch", err)
	}
	search := p.get("/settings/access?q=WEB-FIXTURE&lang=en", 200)
	requirePanelText(t, search, "web-fixture")
	none := p.get("/settings/access?q=unmatched-fixture&lang=en", 200)
	if bytes.Contains(none, []byte("/settings/access/web-fixture")) {
		t.Fatal("unmatched client rendered")
	}
	clients, err := store.SearchAccessClients(ctx, 1, "", "WEB-FIXTURE")
	if err != nil || len(clients.Clients) != 1 || clients.Clients[0].ID != "web-fixture" {
		t.Fatal("filtered clients mismatch", err)
	}
	detail := p.get(loc+"?lang=fa", 200)
	if bytes.Contains(detail, []byte(token)) || bytes.Contains(detail, []byte(selected.Change.CredentialSHA256)) {
		t.Fatal("retained credential leaked")
	}
	// Edit without creating a replacement token. Then rotate exact revision.
	form.Set("expected_revision", client.Revision)
	form.Set("action", "edit")
	form["grant_operation"] = []string{"nodes"}
	form["grant_node"] = []string{"fixture-node-b"}
	form["grant_resource"] = []string{"*"}
	form["grant_action"] = []string{""}
	edited, _ := p.post("/settings/access/preview?lang=en", form, 200)
	if bytes.Contains(edited, []byte("id=\"access-credential\"")) {
		t.Fatal("edit generated bearer")
	}
	editRaw, editSig := opsValue(t, edited, "prepared"), opsValue(t, edited, "signature")
	p.post("/settings/access/submit", url.Values{"prepared": {editRaw}, "signature": {editSig}, "confirm": {"yes"}}, 303)
	client, err = store.AccessClient(ctx, client.ID)
	if err != nil || len(client.Grants) != 1 || client.Grants[0].Node != "fixture-node-b" {
		t.Fatal("grant edit failed", err)
	}
	p.post("/settings/access/submit", exact, 422)
	form.Set("expected_revision", client.Revision)
	form.Set("action", "issue")
	rotated, _ := p.post("/settings/access/preview", form, 200)
	nextToken := testAccessCredential(t, rotated)
	if nextToken == token {
		t.Fatal("rotation reused credential")
	}
	p.post("/settings/access/submit", url.Values{"prepared": {opsValue(t, rotated, "prepared")}, "signature": {opsValue(t, rotated, "signature")}, "confirm": {"yes"}}, 303)
	noticerotated := p.get(loc+"?lang=en", 200)
	requirePanelText(t, noticerotated, panelText("en", "access_rotated"))
	if bytes.Contains(noticerotated, []byte(nextToken)) || bytes.Contains(noticerotated, []byte(token)) {
		t.Fatal("credential recalled")
	}
	client, err = store.AccessClient(ctx, client.ID)
	if err != nil || client.State != "active" {
		t.Fatal("rotation failed", err)
	}
	revoked, _ := p.post("/settings/access/preview", url.Values{"id": {client.ID}, "expected_revision": {client.Revision}, "action": {"revoke"}}, 200)
	p.post("/settings/access/submit", url.Values{"prepared": {opsValue(t, revoked, "prepared")}, "signature": {opsValue(t, revoked, "signature")}, "confirm": {"yes"}}, 303)
	noticerevoked := p.get(loc+"?lang=en", 200)
	requirePanelText(t, noticerevoked, panelText("en", "access_revoked"))
	if bytes.Contains(noticerevoked, []byte(nextToken)) || bytes.Contains(noticerevoked, []byte(token)) {
		t.Fatal("credential recalled")
	}
	client, err = store.AccessClient(ctx, client.ID)
	if err != nil || client.State != "revoked" {
		t.Fatal("revocation failed", err)
	}
	// An empty grant list is deliberate, not wildcard authority.
	t.Log("PANEL_ACCESS_LIFECYCLE_PASS actual owner session, grant preparation, CSRF/tamper, bilingual secret-free exact view, issue/replay/edit/rotation/revocation and metadata readback")
}

func TestPanelAccessPresentation(t *testing.T) {
	tpl, err := newPanelTemplate()
	if err != nil {
		t.Fatal(err)
	}
	for _, lang := range []string{"en", "fa"} {
		for _, v := range []*panelAccessView{
			{ListObserved: true, Draft: &panelAccessDraft{Action: "issue", Grants: []controller.AccessGrant{{}}}},
			{Selected: &controller.AccessClient{ID: "fixture", Grants: []controller.AccessGrant{}}, Draft: &panelAccessDraft{ID: "fixture", ExpectedRevision: "fixture", Action: "edit"}},
			{Prepared: &panelAccessPrepared{Action: "issue", Change: &controller.AccessChange{ID: "fixture", Grants: []controller.AccessGrant{{Operation: "nodes", Node: "*", Resource: "*"}}}}, Credential: "synthetic-only"},
		} {
			var b bytes.Buffer
			dir := "ltr"
			if lang == "fa" {
				dir = "rtl"
			}
			if err = tpl.ExecuteTemplate(&b, "panel.html", panelPage{Page: "settings_access", Lang: lang, Dir: dir, Access: v, CSRF: "fixture"}); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(b.String(), `dir="`+dir+`"`) || !strings.Contains(b.String(), panelText(lang, "settings_access")) {
				t.Fatal("access presentation not localized")
			}
		}
	}
	// Offline owner mode must not show a live machine management action.
	root := t.TempDir()
	p := openPanelTestClient(t, context.Background(), panelTestConfig(t, root), nil, "")
	p.get("/settings/access", 303)
	p.login()
	if b := p.get("/settings", 200); bytes.Contains(b, []byte("/settings/access")) {
		t.Fatal("offline live action")
	}
	p.get("/settings/access", 422)
	// Unauthenticated POST does not enter the owner handler.
	p.client.Jar = nil
	p.request(http.MethodPost, "/settings/access/submit", "application/x-www-form-urlencoded", strings.NewReader("confirm=yes"), 401)
}

func TestDraftScopeMatch(t *testing.T) {
	d := panelAccessDraft{Action: "issue", Grants: []controller.AccessGrant{{Operation: "operation_preview", Node: "alpha", Resource: "address:one", Action: "ensure"}, {Operation: "operation_preview", Node: "beta", Resource: "address:two", Action: "*"}, {}}}
	d.Scope = controller.AccessGrant{Operation: "operation_preview", Node: "alpha", Resource: "address:two", Action: "ensure"}
	if d.testScope() != "access_test_miss" {
		t.Fatal("scopes combined across grants")
	}
	d.Scope.Node = "beta"
	if d.testScope() != "access_test_match" {
		t.Fatal("wildcard action")
	}
	d.Scope.Action = "*"
	if d.testScope() != "access_test_invalid" {
		t.Fatal("non-concrete test")
	}
	d.Action = "revoke"
	if d.testScope() != "access_test_revoke" {
		t.Fatal("ignored revocation")
	}
}

func TestGrantLabels(t *testing.T) {
	names, err := (&controller.Store{}).AccessOperationNames()
	if err != nil {
		t.Fatal(err)
	}
	for _, lang := range []string{"fa", "en"} {
		for _, op := range names {
			if got := panelAccessOperationLabel(lang, op); got == op || got == "" {
				t.Errorf("missing grant label %s %s", lang, op)
			}
		}
		if got := panelAccessOperationLabel(lang, "future_command"); got != "future_command" {
			t.Error(got)
		}
	}
}
