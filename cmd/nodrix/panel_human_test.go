package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/localapi"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

// Dedicated disposable PostgreSQL only; never an existing installation.
func TestNativeHumanPanel(t *testing.T) {
	dsn := os.Getenv("NODRIX_TEST_HUMAN_PANEL_DSN")
	if dsn == "" {
		t.Skip("requires dedicated private PostgreSQL human panel fixture")
	}
	cfg, e := pgx.ParseConfig(dsn)
	if e != nil || cfg.Database != "nodrix_stage_b_test_human_panel" || !filepath.IsAbs(cfg.Host) || cfg.Password != "" {
		t.Fatal("select private empty human panel fixture")
	}
	browserMode := os.Getenv("NODRIX_HUMAN_PANEL_BROWSER")
	browser := browserMode == "1" || browserMode == "monitoring" || browserMode == "connections" || browserMode == "connection-reuse"
	timeout := 2 * time.Minute
	if browser {
		timeout = 8 * time.Minute
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	must := func(e error) {
		t.Helper()
		if e != nil {
			t.Fatal(e)
		}
	}
	conn, e := pgx.ConnectConfig(ctx, cfg)
	must(e)
	var count int
	must(conn.QueryRow(ctx, "SELECT count(*) FROM pg_catalog.pg_tables WHERE schemaname='public'").Scan(&count))
	must(conn.Close(ctx))
	if count != 0 {
		t.Fatal("fixture not empty")
	}
	store, e := controller.Open(ctx, dsn, "human-panel-fixture")
	must(e)
	defer store.Close()
	// Populate only retained management records in the disposable Store.
	// No Agent, engine execution, external endpoint or real network effect.
	for _, suffix := range []string{"a", "b"} {
		name := "fixture-node-" + suffix
		secret := strings.Repeat("fixture-join-"+suffix+"-", 4)
		cert := protocol.Digest([]byte(name))
		must(store.Register(ctx, protocol.NodeRegistration{Node: name, CertificateSHA256: cert, JoinSHA256: protocol.Digest([]byte(secret)), ExpiresAt: time.Now().Add(time.Hour).Format(time.RFC3339)}))
		inv, err := store.Inventory(ctx, name)
		must(err)
		_, err = store.Join(ctx, cert, protocol.Join{Version: protocol.Version, Node: name, Epoch: "human-panel-fixture", WriterGeneration: inv.WriterGeneration, Secret: secret})
		must(err)
		for _, resource := range []string{"visible-one", "visible-two", "hidden"} {
			must(store.Enqueue(ctx, protocol.Command{ID: "fixture-job-" + suffix + "-" + resource, Node: name, Action: "ensure", Resource: protocol.Resource{Engine: "address", Instance: resource, Address: &protocol.LogicalAddress{IP: "192.0.2.1"}}}, "fixture-owner"))
		}
		// Synthetic retained receipt only. No native execution or live Agent.
		polled, err := store.Poll(ctx, name, protocol.PollRequest{Version: protocol.Version, Node: name, Epoch: "human-panel-fixture", WriterGeneration: inv.WriterGeneration, ConfiguredAdapters: []string{"address"}})
		must(err)
		found := false
		for _, command := range polled.Commands {
			if command.ID == "fixture-job-"+suffix+"-visible-one" {
				receipt := protocol.NewReceipt(command, "verified", "synthetic retained fixture")
				receipt.Observed = "present"
				must(store.AcceptReceipt(ctx, name, receipt))
				found = true
			}
		}
		if !found {
			t.Fatal("missing synthetic retained receipt fixture")
		}
		page, err := store.ListResources(ctx, controller.BrowseQuery{Node: name, Engine: "address", Search: "visible-one"})
		must(err)
		if len(page.Items) != 1 || page.Items[0].CentralDesired == nil || !page.Items[0].CentralDesired.Present || page.Items[0].ReturnedState != nil {
			t.Fatal("fixture lacks independent verified intent and unknown returned state")
		}
	}
	populateHumanServiceCatalog(t, ctx, store)
	populateHumanConnections(t, ctx, store)
	testHumanLocalCLI(t, ctx, store)
	c := panelTestConfig(t, t.TempDir())
	m := &backupManager{store: store}
	owner := openPanelTestClient(t, ctx, c, m, "")
	owner.post("/login", url.Values{"owner": {c.Owner}, "password": {panelTestPassword}}, 303)
	owner.csrf = opsValue(t, owner.get("/settings/users?lang=en", 200), "csrf")
	ownerResources := owner.get("/connectivity?lang=en", 200)
	requirePanelText(t, ownerResources, ">Present</span>")
	requirePanelText(t, ownerResources, "No handback recorded")
	requirePanelText(t, ownerResources, `action="/connectivity/inspect"`)
	// Reuse the existing Owner-native catalog regression because both
	// Owner and human now consume the same metadata/form components.
	ownerCatalogPage, err := store.ListResources(ctx, controller.BrowseQuery{Node: "fixture-node-b", Search: "visible-one"})
	must(err)
	testPanelCatalog(t, ctx, owner, store, ownerCatalogPage)
	const pass = "fixture-human-password-only"
	form := func(id, node, rev, password string, enabled bool) url.Values {
		f := url.Values{"kind": {"account"}, "account": {id}, "expected_revision": {rev}, "password": {password}, "api_enabled": {"yes"}, "mcp_enabled": {"yes"}, "grant_operation": {"nodes", "node", "node_metadata_save", "resources", "resources", "jobs", "jobs", "job"}, "grant_node": {node, node, node, node, node, node, node, node}, "grant_resource": {"*", "*", "*", "address:visible-one", "address:visible-two", "address:visible-one", "address:visible-two", "address:visible-one"}, "grant_action": {"", "", "", "", "", "", "", ""}}
		if enabled {
			f.Set("enabled", "yes")
		}
		appendHumanServiceGrants(f, id, node)
		appendHumanConnectionGrants(f, node)
		return f
	}
	invalid := form("invalid account", "fixture-node-a", "", pass, false)
	retry, _ := owner.post("/settings/users/preview", invalid, 422)
	for _, want := range []string{`name="account" dir="ltr" value="invalid account"`, `name="grant_node" dir="ltr" value="fixture-node-a"`, panelText("en", "account_retry"), panelText("en", "account_invalid_id"), `aria-invalid="true"`, `aria-describedby="account-id-help"`} {
		requirePanelText(t, retry, want)
	}
	for _, bad := range []string{pass, "$argon2id$", `name="prepared"`, `name="enabled" value="yes" checked`, panelText("en", "human_no_accounts")} {
		if strings.Contains(string(retry), bad) {
			t.Fatal("failed account draft returned secret, changed scope or implied stored state")
		}
	}
	submit := func(p *panelTestClient, base, rev string, want int) {
		t.Helper()
		p.post(base+"/submit", url.Values{"prepared": {rev}, "confirm": {"yes"}}, want)
	}
	create := func(id, node string) string {
		t.Helper()
		b, _ := owner.post("/settings/users/preview", form(id, node, "", pass, true), 200)
		if strings.Contains(string(b), pass) || strings.Contains(string(b), "$argon2id$") {
			t.Fatal("password material rendered")
		}
		rev := opsValue(t, b, "prepared")
		if _, e := store.ReadHumanAccount(ctx, id); e == nil {
			t.Fatal("preview admitted account")
		}
		submit(owner, "/settings/users", rev, 303)
		submit(owner, "/settings/users", rev, 303)
		a, e := store.ReadHumanAccount(ctx, id)
		must(e)
		if a.Revision != rev || len(a.Grants) != len(form(id, node, "", pass, true)["grant_operation"]) {
			t.Fatal("account mismatch")
		}
		return rev
	}
	create("operator-a", "fixture-node-a")
	create("operator-b", "fixture-node-b")
	// The test client does not follow the save redirect. Its pending flash
	// names operator-b even though the filtered account table must not.
	pendingSearch := owner.get("/settings/users?q=OPERATOR-A&lang=en", 200)
	requirePanelText(t, pendingSearch, `id="operation-notice"`)
	requirePanelText(t, pendingSearch, `<bdi class="mono">operator-b</bdi>`)
	requirePanelText(t, pendingSearch, `href="/settings/users/operator-a"`)
	excludeConnectionText(t, pendingSearch, `href="/settings/users/operator-b"`)
	searchPage := owner.get("/settings/users?q=OPERATOR-A&lang=en", 200)
	requirePanelText(t, searchPage, "operator-a")
	requirePanelText(t, searchPage, `href="/settings/users/operator-a"`)
	excludeConnectionText(t, searchPage, "operator-b")
	filtered, err := store.SearchHumanAccounts(ctx, 0, "", "OPERATOR-A")
	must(err)
	if len(filtered.Accounts) != 1 || filtered.Accounts[0].ID != "operator-a" || filtered.NextCursor != "" {
		t.Fatal("case-insensitive account search returned incorrect rows")
	}
	cursorPage := owner.get("/settings/users?cursor=operator-a&q=OPERATOR-A&lang=en", 200)
	excludeConnectionText(t, cursorPage, `href="/settings/users/operator-a"`, `href="/settings/users/operator-b"`)
	nextSearchPage := owner.get("/settings/users?cursor=operator-a&q=OPERATOR-&lang=en", 200)
	requirePanelText(t, nextSearchPage, `href="/settings/users/operator-b"`)
	excludeConnectionText(t, nextSearchPage, `href="/settings/users/operator-a"`)
	found, err := store.SearchHumanAccounts(ctx, 1, "", "operator-")
	must(err)
	if len(found.Accounts) != 1 || found.NextCursor == "" {
		t.Fatal("filtered account pagination missing")
	}
	foundNext, err := store.SearchHumanAccounts(ctx, 1, found.NextCursor, "operator-")
	must(err)
	if len(foundNext.Accounts) != 1 || foundNext.Accounts[0].ID != "operator-b" {
		t.Fatal("filtered account pagination incorrect")
	}
	testHumanAccountCorrection(t, ctx, owner, store)
	saveOnly := form("operator-c", "fixture-node-a", "", pass, true)
	saveOnly["grant_operation"] = []string{"service_save", "node_metadata_save"}
	saveOnly["grant_node"] = []string{"*", "fixture-node-a"}
	saveOnly["grant_resource"] = []string{"service:fixture-save-only", "*"}
	saveOnly["grant_action"] = []string{"", ""}
	saveOnlyPreview, _ := owner.post("/settings/users/preview", saveOnly, 200)
	submit(owner, "/settings/users", opsValue(t, saveOnlyPreview, "prepared"), 303)
	requirePanelText(t, owner.get("/settings/users?lang=fa", 200), "operator-b")
	owner.get("/settings/users/operator-a?lang=en", 200)
	login := func(id string) *panelTestClient {
		t.Helper()
		p := panelClientAt(t, owner.server)
		p.post("/login", url.Values{"owner": {id}, "password": {pass}}, 303)
		b := p.get("/human/settings?lang=en", 200)
		p.csrf = opsValue(t, b, "csrf")
		return p
	}
	a, b := login("operator-a"), login("operator-b")
	resumed := openPanelTestClient(t, ctx, c, m, "")
	resumed.client.Jar = a.client.Jar
	resumed.get("/human/settings", 200)
	resumed.get("/settings", 403)
	resumed.csrf = opsValue(t, resumed.get("/human/settings", 200), "csrf")
	resumed.post("/settings/sessions", url.Values{"lifetime": {"720h"}}, 403)
	if a.csrf == b.csrf || a.csrf == owner.csrf || b.csrf == owner.csrf {
		t.Fatal("independent sessions have identical confirmation material")
	}
	const picker = "/human/connections/node-options"
	requirePanelText(t, a.get(picker+"?q=fixture-node", 200), "fixture-node-a")
	excludeConnectionText(t, a.get(picker+"?q=fixture-node", 200), "fixture-node-b")
	requirePanelText(t, b.get(picker+"?q=fixture-node", 200), "fixture-node-b")
	excludeConnectionText(t, b.get(picker+"?q=fixture-node", 200), "fixture-node-a")
	requirePanelText(t, a.get(picker+"?q=fixture-node-b", 200), `"items":[]`)
	login("operator-c").get(picker, 403)
	a.get("/connectivity/connections/node-options", 403)
	owner.get(picker, 403)
	panelClientAt(t, owner.server).get(picker, 303)
	owner.get("/connectivity/connections/node-options?q=a&q=b", 400)

	// A request with no confirmation material must not change account state.
	a.request("POST", "/human/settings/preview", "application/x-www-form-urlencoded", strings.NewReader("kind=channels"), http.StatusForbidden)
	// An independent account's valid confirmation material is not a substitute.
	a.request("POST", "/human/settings/preview", "application/x-www-form-urlencoded", strings.NewReader(url.Values{"csrf": {b.csrf}, "kind": {"channels"}}.Encode()), http.StatusForbidden)
	for _, path := range []string{"/settings", "/settings/management", "/settings/users", "/settings/access", "/restore", "/nodes", "/operations"} {
		a.get(path, 403)
	}
	a.post("/backups/"+strings.Repeat("a", 32)+"/restore", url.Values{"catalog": {"fixture"}}, 403)
	a.post("/settings/users/preview", form("operator-b", "fixture-node-a", "", pass, true), 403)
	body := a.get("/human/nodes?lang=fa", 200)
	requirePanelText(t, body, "fixture-node-a")
	if strings.Contains(string(body), "fixture-node-b") {
		t.Fatal("foreign node rendered")
	}
	a.get("/human/nodes/fixture-node-b", 403)
	detail := a.get("/human/nodes/fixture-node-a?lang=en", 200)
	metadata := url.Values{"writer_generation": {opsValue(t, detail, "writer_generation")}, "expected_revision": {opsValue(t, detail, "expected_revision")}, "group_id": {"fixture-group"}, "label_key": {"name"}, "label_value": {"fixture-label"}}
	a.post("/human/nodes/fixture-node-a/metadata", metadata, 303)
	a.post("/human/nodes/fixture-node-a/metadata", metadata, 303)
	a.post("/human/nodes/fixture-node-b/metadata", metadata, 403)
	requirePanelText(t, a.get("/human/nodes/fixture-node-a", 200), "fixture-label")
	fleet := a.get("/human/nodes?q=fixture-label&lang=en", 200)
	requirePanelText(t, fleet, "fixture-label")
	requirePanelText(t, fleet, `href="/human/nodes/fixture-node-a#node-metadata"`)
	excludeConnectionText(t, fleet, "fixture-node-b", `href="/nodes/fixture-node-a"`)
	requirePanelText(t, owner.get("/nodes?q=fixture-label&lang=en", 200), "fixture-label")

	requirePanelText(t, a.get(picker+"?q=fixture-label", 200), "fixture-node-a")
	requirePanelText(t, a.get(picker+"?q=fixture-group", 200), "fixture-node-a")

	stale := url.Values{}
	for key, vals := range metadata {
		stale[key] = append([]string(nil), vals...)
	}
	stale.Set("group_id", "uncommitted-node-group")
	failedMetadata, _ := a.post("/human/nodes/fixture-node-a/metadata", stale, 409)
	requirePanelText(t, failedMetadata, `name="group_id" dir="ltr" value="uncommitted-node-group"`)
	metaAttempt := humanCatalogViewValues(t, failedMetadata)
	localizedMetadata, _ := a.post("/human/catalog-language?lang=fa", metaAttempt, 409)
	requirePanelText(t, localizedMetadata, `lang="fa" dir="rtl"`)
	requirePanelText(t, localizedMetadata, "uncommitted-node-group")
	requirePanelText(t, localizedMetadata, `name="expected_revision" value="0"`)
	failedMetadata, _ = a.post("/human/nodes/fixture-node-a/metadata", url.Values{"writer_generation": metadata["writer_generation"], "expected_revision": {"1"}, "label_key": {"duplicate", "duplicate"}, "label_value": {"one", "two"}}, 422)
	requirePanelText(t, failedMetadata, `name="label_key" dir="auto" value="duplicate"`)
	nativeNode, err := store.Inventory(ctx, "fixture-node-a")
	must(err)
	if nativeNode.Metadata == nil || nativeNode.Metadata.Revision != 1 || nativeNode.Metadata.Groups[0] != "fixture-group" {
		t.Fatal("failed node metadata save changed record")
	}
	testHumanMonitoringCatalog(t, owner, a, b)
	connectionCursor := testHumanConnectionCatalog(t, owner, a, b)
	serviceCursor, serviceAttempt := testHumanLogicalCatalog(t, ctx, store, a, b)
	assertHumanCatalogAttemptNoObservation(t, serviceAttempt)
	saveOnlyClient := login("operator-c")
	testHumanSaveOnlyMetadata(t, ctx, store, saveOnlyClient, metadata.Get("writer_generation"))
	testHumanSaveOnlyCatalog(t, ctx, store, saveOnlyClient)
	t.Log("HUMAN_CATALOG_NODE_DRAFT_PASS")

	// Test actual scoped projections through the same human session, not
	// the Owner API. The same resource identifiers exist on both nodes.
	exclude := func(raw []byte, unwanted ...string) {
		t.Helper()
		for _, value := range unwanted {
			if bytes.Contains(raw, []byte(value)) {
				t.Fatalf("unexpected scoped record %q", value)
			}
		}
	}
	next := func(raw []byte) string {
		t.Helper()
		match := regexp.MustCompile(`href="(\?[^"]*cursor=[^"]*)"`).FindSubmatch(raw)
		if len(match) != 2 {
			t.Fatal("missing scoped continuation")
		}
		return html.UnescapeString(string(match[1]))
	}
	for _, lang := range []string{"en", "fa"} {
		resources := a.get("/human/resources?lang="+lang, 200)
		requirePanelText(t, resources, "address:visible-one")
		requirePanelText(t, resources, "address:visible-two")
		exclude(resources, "address:hidden", "fixture-node-b")
		if lang == "en" {
			requirePanelText(t, resources, "Controller verified intent")
			requirePanelText(t, resources, "Returned local state")
			requirePanelText(t, resources, ">Present</span>")
			requirePanelText(t, resources, "No handback recorded")
			exclude(resources, "/connectivity/inspect", "/connectivity/diagnosis", "/connectivity/services")
		}
		jobs := a.get("/human/jobs?lang="+lang, 200)
		requirePanelText(t, jobs, "fixture-job-a-visible-one")
		requirePanelText(t, jobs, "fixture-job-a-visible-two")
		requirePanelText(t, jobs, `href="/human/jobs/fixture-job-a-visible-one"`)
		exclude(jobs, `href="/human/jobs/fixture-job-a-visible-two"`, "fixture-job-a-hidden", "fixture-job-b-")
		requirePanelText(t, jobs, `href="/human/jobs?state=follow_up"`)
		pending := a.get("/human/jobs?state=follow_up&lang="+lang, 200)
		requirePanelText(t, pending, "fixture-job-a-visible-two")
		exclude(pending, "fixture-job-a-visible-one", `href="/human/jobs/fixture-job-a-visible-two"`, "fixture-job-a-hidden", "fixture-job-b-", "/operations/new")
		job := a.get("/human/jobs/fixture-job-a-visible-one?lang="+lang, 200)
		requirePanelText(t, job, "fixture-job-a-visible-one")
		requirePanelText(t, job, "address:visible-one")
		requirePanelText(t, job, `data-job-evidence`)
		requirePanelText(t, job, panelText(lang, "ops_recorded_progress"))
		exclude(job, "synthetic retained fixture")
		requirePanelText(t, job, panelText(lang, "receipt"))
		requirePanelText(t, job, panelText(lang, "ops_recorded_observation")+" · "+panelText(lang, "present"))
	}
	a.get("/human/jobs/fixture-job-a-visible-two", 403) // list != detail
	a.get("/human/jobs/fixture-job-a-hidden", 403)
	a.get("/human/jobs/fixture-job-b-visible-one", 403)
	a.get("/human/jobs/fixture-job-missing", 403)
	a.get("/human/resources?node=fixture-node-b", 403)
	a.get("/human/jobs?node=fixture-node-b", 403)
	resourcePage := a.get("/human/resources?limit=1&engine=address", 200)
	requirePanelText(t, resourcePage, "address:visible-one")
	exclude(resourcePage, "address:visible-two", "address:hidden", "fixture-node-b")
	resourceNext := next(resourcePage)
	resourcePage = a.get("/human/resources"+resourceNext, 200)
	requirePanelText(t, resourcePage, "address:visible-two")
	exclude(resourcePage, "address:visible-one", "address:hidden", "fixture-node-b")
	b.get("/human/resources"+resourceNext, 400)
	jobPage := a.get("/human/jobs?limit=1&q=visible", 200)
	requirePanelText(t, jobPage, "fixture-job-a-visible-two")
	exclude(jobPage, "fixture-job-a-visible-one", "fixture-job-a-hidden", "fixture-job-b-")
	jobNext := next(jobPage)
	jobPage = a.get("/human/jobs"+jobNext, 200)
	requirePanelText(t, jobPage, "fixture-job-a-visible-one")
	exclude(jobPage, "fixture-job-a-visible-two", "fixture-job-a-hidden", "fixture-job-b-")
	b.get("/human/jobs"+jobNext, 400)
	exclude(a.get("/human/resources?q=hidden", 200), "address:hidden")
	exclude(a.get("/human/jobs?q=hidden", 200), "fixture-job-a-hidden")
	credential := url.Values{"kind": {"connection"}, "account": {"operator-b"}, "id": {"fixture-linked"}, "channel": {"api"}, "action": {"issue"}}
	a.post("/human/settings/preview", credential, 403)
	credential.Set("account", "operator-a")
	body, _ = a.post("/human/settings/preview?lang=en", credential, 200)
	prep := opsValue(t, body, "prepared")
	match := regexp.MustCompile(`id="human-credential" value="([^"]+)"`).FindSubmatch(body)
	if len(match) != 2 {
		t.Fatal("missing one-time credential")
	}
	secret := string(match[1])
	body = a.get("/human/settings?lang=fa&prepared="+url.QueryEscape(prep), 200)
	if strings.Contains(string(body), secret) {
		t.Fatal("credential redisplayed")
	}
	if _, e := store.ReadLinkedConnection(ctx, "fixture-linked", "operator-a", "api"); e == nil {
		t.Fatal("preview admitted credential")
	}
	submit(b, "/human/settings", prep, 422)
	submit(a, "/human/settings", prep, 303)
	submit(a, "/human/settings", prep, 303)
	linked, e := store.ReadLinkedConnection(ctx, "fixture-linked", "operator-a", "api")
	must(e)
	if linked.Revision != prep || linked.EffectiveState != "active" {
		t.Fatalf("connection state: %s", linked.EffectiveState)
	}
	recorded := a.get("/human/settings?lang=en&prepared="+url.QueryEscape(prep), 200)
	requirePanelText(t, recorded, "This exact change was recorded.")
	if strings.Contains(string(recorded), "Prepared only.") || strings.Contains(string(recorded), secret) || strings.Contains(string(recorded), "name=\"confirm\"") {
		t.Fatal("completed change presented as unconfirmed or secret repeated")
	}
	// Human-controlled channels are checked against the current account revision.
	account, e := store.ReadHumanAccount(ctx, "operator-a")
	must(e)
	channels := url.Values{"kind": {"channels"}, "expected_revision": {account.Revision}, "mcp_enabled": {"yes"}}
	body, _ = a.post("/human/settings/preview?lang=en", channels, 200)
	channelRev := opsValue(t, body, "prepared")
	submit(a, "/human/settings", channelRev, 303)
	submit(a, "/human/settings", channelRev, 303)
	account, e = store.ReadHumanAccount(ctx, "operator-a")
	must(e)
	if account.APIEnabled || !account.MCPEnabled || account.Revision != channelRev {
		t.Fatal("channel controls not applied independently")
	}
	linked, e = store.ReadLinkedConnection(ctx, "fixture-linked", "operator-a", "api")
	must(e)
	if linked.EffectiveState != "channel_disabled" {
		t.Fatal("channel disabled state missing")
	}
	requirePanelText(t, a.get("/human/settings?lang=en", 200), "Channel disabled")
	channels.Set("expected_revision", channelRev)
	channels.Set("api_enabled", "yes")
	body, _ = a.post("/human/settings/preview", channels, 200)
	rev := opsValue(t, body, "prepared")
	submit(a, "/human/settings", rev, 303)
	linked, e = store.ReadLinkedConnection(ctx, "fixture-linked", "operator-a", "api")
	must(e)
	if linked.EffectiveState != "active" {
		t.Fatal("re-enabled channel did not show current state")
	}
	// Verify expiry and revoke through the actual existing browser form contract.
	edit := url.Values{"kind": {"connection"}, "account": {"operator-a"}, "id": {"fixture-linked"}, "channel": {"api"}, "action": {"edit"}, "expected_revision": {linked.Revision}, "expires_at": {time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)}}
	body, _ = a.post("/human/settings/preview?lang=en", edit, 200)
	editRev := opsValue(t, body, "prepared")
	submit(a, "/human/settings", editRev, 303)
	linked, e = store.ReadLinkedConnection(ctx, "fixture-linked", "operator-a", "api")
	must(e)
	if linked.State != "expired" || linked.Revision != editRev {
		t.Fatal("expiration readback mismatch", linked.State)
	}
	requirePanelText(t, a.get("/human/settings?lang=en", 200), "Expired")
	edit.Set("expected_revision", editRev)
	edit.Set("action", "revoke")
	body, _ = a.post("/human/settings/preview", edit, 200)
	revokeRev := opsValue(t, body, "prepared")
	submit(a, "/human/settings", revokeRev, 303)
	submit(a, "/human/settings", revokeRev, 303)
	linked, e = store.ReadLinkedConnection(ctx, "fixture-linked", "operator-a", "api")
	must(e)
	if linked.State != "revoked" || linked.Revision != revokeRev {
		t.Fatal("revocation readback mismatch", linked.State)
	}
	requirePanelText(t, a.get("/human/settings?lang=en", 200), "Revoked")
	body = a.get("/human/settings?lang=en", 200)
	if strings.Contains(string(body), secret) || strings.Contains(string(body), protocol.Digest([]byte(secret))) {
		t.Fatal("secret in readback")
	}
	requirePanelText(t, body, "fixture-linked")
	if strings.Contains(string(b.get("/human/settings", 200)), "fixture-linked") {
		t.Fatal("foreign connection rendered")
	}
	// Existing authenticated session sees revised grants without relogin.
	revisedForm := form("operator-a", "fixture-node-b", rev, "", true)
	revisedForm.Add("grant_operation", "job")
	revisedForm.Add("grant_node", "fixture-node-b")
	revisedForm.Add("grant_resource", "address:visible-two")
	revisedForm.Add("grant_action", "")
	body, _ = owner.post("/settings/users/preview", revisedForm, 200)
	rev = opsValue(t, body, "prepared")
	submit(owner, "/settings/users", rev, 303)
	body = a.get("/human/nodes?lang=en", 200)
	requirePanelText(t, body, "fixture-node-b")
	if strings.Contains(string(body), "fixture-node-a") {
		t.Fatal("stale grant rendered")
	}
	excludeConnectionText(t, a.get(picker, 200), "fixture-node-a")
	requirePanelText(t, a.get(picker, 200), "fixture-node-b")

	a.get("/human/nodes/fixture-node-a", 403)
	a.post("/human/nodes/fixture-node-a/metadata", metadata, 403)
	// Existing session sees only the newly granted node. Earlier cursors
	// are bound to the prior authority and cannot serve stale rows.
	a.get("/human/resources"+resourceNext, 400)
	a.get("/human/jobs"+jobNext, 400)
	a.get("/human/services"+serviceCursor, 400)
	a.get("/human/connections"+connectionCursor, 400)
	a.get("/human/connections/group/fixture-conn-a-one", 403)
	requirePanelText(t, a.get("/human/connections?lang=en", 200), "fixture-conn-b-one")
	a.get("/human/services/edit?id=fixture-service-a-one", 403)
	requirePanelText(t, a.get("/human/services?lang=en", 200), "fixture-service-b-one")
	revokedDraft, _ := a.post("/human/catalog-language?lang=en", serviceAttempt, 409)
	exclude(revokedDraft, "Uncommitted catalog draft", "Renamed logical fixture")
	revokedMetadata, _ := a.post("/human/catalog-language?lang=en", metaAttempt, 409)
	exclude(revokedMetadata, "uncommitted-node-group", "fixture-label")
	requirePanelText(t, a.get("/human/resources?lang=en", 200), "fixture-node-b")
	body = a.get("/human/jobs?lang=en", 200)
	requirePanelText(t, body, "fixture-job-b-visible-one")
	exclude(body, "fixture-job-a-", "fixture-job-b-hidden")
	a.get("/human/jobs/fixture-job-a-visible-one", 403)
	a.get("/human/jobs/fixture-job-b-visible-one", 200)
	pendingJob := a.get("/human/jobs/fixture-job-b-visible-two?lang=en", 200)
	requirePanelText(t, pendingJob, "No Agent receipt has been recorded.")
	requirePanelText(t, pendingJob, "address:visible-two")
	t.Log("HUMAN_POPULATED_SCOPED_READ_PASS: retained resources/jobs, exact detail, independent grants, filters, pagination, cross-account and stale cursor rejection, live permission edit")
	// Account disable invalidates the human session; installation owner remains independent.
	body, _ = owner.post("/settings/users/preview", form("operator-a", "fixture-node-b", rev, "", false), 200)
	submit(owner, "/settings/users", opsValue(t, body, "prepared"), 303)
	afterDisable := openPanelTestClient(t, ctx, c, m, "")
	afterDisable.client.Jar = a.client.Jar
	afterDisable.get("/human/settings", 303)
	a.get("/human/settings", 303)
	owner.get("/settings/users", 200)
	testPanelLoginAvailability(t, ctx, c, dsn, pass)
	t.Log("NATIVE_HUMAN_PANEL_PASS: shared panel independent sessions, CSRF, owner isolation, account retry, live grants, scoped read and metadata, private credential, channel change and linked expiry/revoke/retry, session invalidation, EN/FA")
	// The earlier catalog/read tests all use the original six records.
	// Add a separate retained workflow only for read-only status coverage.
	populateHumanWorkflowStatus(t, ctx, store)
	createReadAccount := func(id string, operations ...string) *panelTestClient {
		f := form(id, "fixture-node-a", "", pass, true)
		for _, key := range []string{"grant_operation", "grant_node", "grant_resource", "grant_action"} {
			delete(f, key)
		}
		for _, op := range operations {
			for _, node := range []string{"fixture-node-a", "fixture-node-b"} {
				addHumanServiceGrant(f, op, node, "address:fixture-reviewed")
			}
		}
		raw, _ := owner.post("/settings/users/preview", f, 200)
		submit(owner, "/settings/users", opsValue(t, raw, "prepared"), 303)
		return login(id)
	}
	fullRead := createReadAccount("operator-d", "connections", "connection_detail", "creation_status")
	historyOnly := createReadAccount("operator-e", "creation_status")
	detailOnly := createReadAccount("operator-f", "connection_detail")
	testHumanWorkflowStatus(t, ctx, store, b, fullRead, historyOnly, detailOnly)
	createMonitorAccount := func(id string, grants [][3]string) *panelTestClient {
		f := form(id, "fixture-node-a", "", pass, true)
		for _, key := range []string{"grant_operation", "grant_node", "grant_resource", "grant_action"} {
			delete(f, key)
		}
		for _, grant := range grants {
			addHumanServiceGrant(f, grant[0], grant[1], grant[2])
			if grant[0] == "creation_pair_preview" {
				f["grant_action"][len(f["grant_action"])-1] = "ensure"
			}
		}
		raw, _ := owner.post("/settings/users/preview", f, 200)
		submit(owner, "/settings/users", opsValue(t, raw, "prepared"), 303)
		return login(id)
	}
	testHumanMonitoring(t, ctx, store, owner, createMonitorAccount)
	testMonitoringExactAndPath(t, ctx, store, owner, createMonitorAccount)
	if !browser {
		setGrants := func(id string, grants []controller.AccessGrant) {
			t.Helper()
			prior, err := store.ReadHumanAccount(ctx, id)
			rev, password := "", pass
			if err == nil {
				rev, password = prior.Revision, ""
			}
			f := form(id, "fixture-node-a", rev, password, true)
			for _, key := range []string{"grant_operation", "grant_node", "grant_resource", "grant_action"} {
				delete(f, key)
			}
			for _, g := range grants {
				f["grant_operation"] = append(f["grant_operation"], g.Operation)
				f["grant_node"] = append(f["grant_node"], g.Node)
				f["grant_resource"] = append(f["grant_resource"], g.Resource)
				f["grant_action"] = append(f["grant_action"], g.Action)
			}
			raw, _ := owner.post("/settings/users/preview", f, 200)
			submit(owner, "/settings/users", opsValue(t, raw, "prepared"), 303)
		}
		testHumanNodeFleet(t, ctx, store, owner, login, setGrants)
		testHumanConnectionWorkflows(t, ctx, store, login, setGrants)
		testHumanConnectionReuse(t, ctx, store, login, setGrants)
		testHumanNativeMember(t, ctx, store, login, setGrants)
		// More than two default pages; no full inventory is embedded or
		// exposed to a restricted account. All rows remain discoverable.
		for i := 0; i < 61; i++ {
			id := fmt.Sprintf("fixture-picker-%03d", i)
			must(store.Register(ctx, protocol.NodeRegistration{Node: id, CertificateSHA256: protocol.Digest([]byte(id)), JoinSHA256: protocol.Digest([]byte("picker-" + id)), ExpiresAt: time.Now().Add(time.Hour).Format(time.RFC3339)}))
		}
		const ownerPicker = "/connectivity/connections/node-options"
		var count int
		seen := map[string]bool{}
		cursor := ""
		for {
			query := url.Values{"q": {"fixture-picker-"}}
			if cursor != "" {
				query.Set("cursor", cursor)
			}
			raw, _, headers := owner.request("GET", ownerPicker+"?"+query.Encode(), "", nil, 200)
			if headers.Get("Cache-Control") != "no-store" {
				t.Fatal("picker results can be cached")
			}
			var page struct {
				Items []string `json:"items"`
				Next  string   `json:"next_cursor"`
			}
			must(json.Unmarshal(raw, &page))
			for _, id := range page.Items {
				if seen[id] || !strings.HasPrefix(id, "fixture-picker-") {
					t.Fatal("duplicate/incorrect picker row", id)
				}
				seen[id] = true
				count++
			}
			if page.Next == "" {
				break
			}
			if page.Next == cursor || len(page.Items) == 0 {
				t.Fatal("picker cursor did not advance")
			}
			cursor = page.Next
		}
		if count != 61 {
			t.Fatal("picker failed to discover entire inventory", count)
		}
		requirePanelText(t, owner.get(ownerPicker+"?q=fixture-picker-060", 200), "fixture-picker-060")
		requirePanelText(t, b.get(picker+"?q=fixture-picker", 200), `"items":[]`)
		setGrants("operator-picker", []controller.AccessGrant{{Operation: "nodes", Node: "*", Resource: "*"}})
		reader := login("operator-picker")
		var first struct {
			Next string `json:"next_cursor"`
		}
		must(json.Unmarshal(reader.get(picker+"?q=fixture-picker-&limit=1", 200), &first))
		if first.Next == "" {
			t.Fatal("missing human picker cursor")
		}
		oldQuery := url.Values{"q": {"fixture-picker-"}, "limit": {"1"}, "cursor": {first.Next}}.Encode()
		b.get(picker+"?"+oldQuery, 400)
		setGrants("operator-picker", []controller.AccessGrant{{Operation: "nodes", Node: "fixture-picker-060", Resource: "*"}})
		reader.get(picker+"?"+oldQuery, 400)
		requirePanelText(t, reader.get(picker+"?q=fixture-picker-", 200), "fixture-picker-060")
		excludeConnectionText(t, reader.get(picker+"?q=fixture-picker-", 200), "fixture-picker-000")
		t.Log("CONNECTION_NODE_PICKER_SCOPED_PAGINATION_PASS")

	}
	if browserMode == "1" {
		// Place both enrolled path endpoints beyond the initial suggestions.
		for i := 0; i < 25; i++ {
			id := fmt.Sprintf("before-path-%03d", i)
			must(store.Register(ctx, protocol.NodeRegistration{Node: id, CertificateSHA256: protocol.Digest([]byte(id)), JoinSHA256: protocol.Digest([]byte("path-" + id)), ExpiresAt: time.Now().Add(time.Hour).Format(time.RFC3339)}))
		}

	}
	if browserMode == "connection-reuse" {
		createMonitorAccount("operator-connection-reuse", [][3]string{
			{"connection_save", "fixture-node-a", "address:visible-one"},
			{"connection_save", "fixture-node-b", "connection:browser-human-reuse"},
		})
	}
	if browserMode == "connections" {
		var grants [][3]string
		for _, node := range []string{"fixture-node-a", "fixture-node-b"} {
			for _, operation := range []string{"connection_save", "connection_detail", "connections", "creation_pair_preview"} {
				grants = append(grants, [3]string{operation, node, "*"})
			}
		}
		createMonitorAccount("operator-connection-browser", grants)
	}
	if browser {
		baselineJobs, err := store.ListJobs(ctx, controller.BrowseQuery{Limit: 25})
		must(err)
		if baselineJobs.NextCursor != "" {
			t.Fatal("unexpected fixture job continuation")
		}
		marker := filepath.Join(t.TempDir(), "browser-done")
		t.Logf("HUMAN_PANEL_BROWSER_READY url=%s marker=%s", owner.server.URL, marker)
		ticker := time.NewTicker(200 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				t.Fatal("human panel browser fixture expired")
			case <-ticker.C:
				if _, e := os.Stat(marker); e == nil {
					jobs, err := store.ListJobs(ctx, controller.BrowseQuery{Limit: 25})
					must(err)
					if !reflect.DeepEqual(baselineJobs.Items, jobs.Items) || jobs.NextCursor != "" {
						t.Fatal("browser read changed native queue")
					}
					verifyHumanWorkflowUnchanged(t, ctx, store, len(baselineJobs.Items))
					if browserMode == "connection-reuse" {
						detail, err := store.ReadConnectionDetail(ctx, controller.ConnectionSelection{Kind: "group", ID: "browser-human-reuse"})
						must(err)
						sel := humanFixtureSelection(t, ctx, store, "fixture-node-a")
						if detail.Group == nil || detail.Group.Revision != 1 || detail.Group.Name != "Browser selected association" || detail.Group.UpdatedBy != "human:operator-connection-reuse" || len(detail.Group.Members) != 1 || detail.Group.Members[0] != sel || detail.Group.Pair == nil || detail.Group.Pair.NodeA != "fixture-node-a" || detail.Group.Pair.NodeB != "fixture-node-b" {
							t.Fatal("browser exact authorized member readback mismatch")
						}
						t.Log("HUMAN_BROWSER_OPERATION_SCOPED_REUSE_PASS")
						return
					}
					if browserMode == "connections" {
						detail, err := store.ReadConnectionDetail(ctx, controller.ConnectionSelection{Kind: "group", ID: "browser-human-connection"})
						must(err)
						if detail.Group == nil || detail.Group.Revision != 2 || detail.Group.Name != "Browser association revised" || detail.Group.UpdatedBy != "human:operator-connection-browser" || len(detail.Group.Members) != 0 || detail.Group.Pair == nil || detail.Group.Pair.NodeA != "fixture-node-a" || detail.Group.Pair.NodeB != "fixture-node-b" {
							t.Fatal("browser connection readback changed")
						}
						t.Log("HUMAN_BROWSER_CONNECTION_WORKFLOWS_PASS")
						return
					}
					if browserMode == "monitoring" {
						t.Log("HUMAN_BROWSER_MONITORING_READBACK_PASS")
						return
					}
					current, err := store.ReadService(ctx, "fixture-service-b-one", 0)
					must(err)
					enterService, err := store.ReadService(ctx, "fixture-service-b-two", 0)
					must(err)
					created, err := store.ReadService(ctx, "fixture-service-new-operator-b", 0)
					must(err)
					saveOnlyService, err := store.ReadService(ctx, "fixture-save-only", 0)
					must(err)
					saveOnlyNode, err := store.Inventory(ctx, "fixture-node-a")
					must(err)
					if saveOnlyService.CurrentRevision != 2 || saveOnlyService.Record.Name != "Save-only current service" ||
						saveOnlyNode.Metadata == nil || saveOnlyNode.Metadata.Revision != 2 ||
						saveOnlyNode.Metadata.Labels["save-only-label"] != "save-only-current-label" {
						t.Fatal("save-only browser draft mutated current state")
					}
					if current.CurrentRevision != 2 || current.Record.Name != "Browser current logical fixture" ||
						enterService.CurrentRevision != 11 || enterService.Record.Name != "fixture-service-b-two" ||
						len(enterService.Record.Endpoints) != 1 || enterService.Record.Endpoints[0].Address != "example.invalid" ||
						enterService.Record.UpdatedBy != "human:operator-b" ||
						created.CurrentRevision != 1 || len(created.Record.Bindings) != 1 ||
						created.Record.UpdatedBy != "human:operator-b" {
						t.Fatal("browser catalog durable readback or native queue changed")
					}
					t.Log("HUMAN_BROWSER_LOGICAL_CATALOG_READBACK_PASS")
					t.Log("HUMAN_BROWSER_CONNECTION_READBACK_PASS")
					return
				}
			}
		}
	}
}

func TestHumanAccountSearchPaginationLink(t *testing.T) {
	tpl, err := newPanelTemplate()
	if err != nil {
		t.Fatal(err)
	}
	page := panelPage{Page: "human_settings", Lang: "en", Dir: "ltr", HumanView: &panelHumanView{
		Base: "/settings/users", Back: "/settings/users", Observed: true,
		Search: "OPERATOR- &+", Next: "operator-a",
		Accounts: []controller.HumanAccount{{ID: "operator-a"}},
	}}
	var rendered bytes.Buffer
	if err := tpl.ExecuteTemplate(&rendered, "panel.html", page); err != nil {
		t.Fatal(err)
	}
	link := regexp.MustCompile(`href="(/settings/users\?cursor=[^"]+)"`).FindStringSubmatch(rendered.String())
	if len(link) != 2 {
		t.Fatal("missing account search pagination link")
	}
	u, err := url.Parse(html.UnescapeString(link[1]))
	if err != nil || u.Query().Get("cursor") != "operator-a" || u.Query().Get("q") != "OPERATOR- &+" {
		t.Fatal("account pagination did not preserve search and cursor")
	}
}

// Use the same protected local document and verified Unix Owner API as
// the installed CLI/TUI, against the private fixture only.
func testHumanLocalCLI(t *testing.T, ctx context.Context, store *controller.Store) {
	t.Helper()
	root := t.TempDir()
	sock := filepath.Join(root, "api.sock")
	srv, l, e := localapi.Listen(sock, store.Local(10*time.Second), func(uid uint32) bool { return uid == uint32(os.Geteuid()) })
	if e != nil {
		t.Fatal(e)
	}
	done := make(chan struct{})
	go func() { defer close(done); _ = srv.Serve(l) }()
	defer func() { srv.Close(); l.Close(); <-done }()
	write := func(path string, v any) {
		t.Helper()
		raw, e := json.Marshal(v)
		if e != nil {
			t.Fatal(e)
		}
		if e = os.WriteFile(path, raw, 0600); e != nil {
			t.Fatal(e)
		}
	}
	read := func(path string) []byte {
		t.Helper()
		raw, e := os.ReadFile(path)
		if e != nil {
			t.Fatal(e)
		}
		return raw
	}
	run := func(action string, input []byte, args ...string) []byte {
		t.Helper()
		var out, errout bytes.Buffer
		argv := append([]string{"-socket", sock}, args...)
		if e := runOpsCommand(ctx, append(argv, action), bytes.NewReader(input), &out, &errout); e != nil {
			t.Fatal("local human CLI", action, e)
		}
		return out.Bytes()
	}
	secretFile := filepath.Join(root, "password")
	if e = os.WriteFile(secretFile, []byte("synthetic-local-owner-preparation"), 0600); e != nil {
		t.Fatal(e)
	}
	accountFile := filepath.Join(root, "selection.json")
	write(accountFile, humanAccountSelection{HumanAccountChange: controller.HumanAccountChange{HumanAccount: controller.HumanAccount{ID: "operator-local", Enabled: true, Grants: []controller.AccessGrant{}}}, PasswordFile: secretFile})
	prepared, e := prepareAccessRequest(ctx, "human-account", accountFile, filepath.Join(root, "prepared-account"))
	if e != nil {
		t.Fatal(e)
	}
	raw := read(prepared.Change)
	var account controller.HumanAccount
	for i := 0; i < 2; i++ {
		result := run("human-account-save", raw)
		if bytes.Contains(result, []byte("password_hash")) {
			t.Fatal("hash field returned")
		}
		if e = json.Unmarshal(result, &account); e != nil || account.Revision != prepared.Revision {
			t.Fatal("account readback", e)
		}
	}
	requirePanelText(t, run("human-accounts", nil), "operator-local")
	result := run("human-account", nil, "-id", account.ID)
	requirePanelText(t, result, account.Revision)
	connectionFile := filepath.Join(root, "connection.json")
	write(connectionFile, controller.LinkedConnectionChange{ID: "fixture-local-connection", Account: account.ID, Channel: "mcp"})
	prepared, e = prepareAccessRequest(ctx, "human-connection-issue", connectionFile, filepath.Join(root, "prepared-connection"))
	if e != nil {
		t.Fatal(e)
	}
	raw = read(prepared.Change)
	for i := 0; i < 2; i++ {
		result = run("human-connection-save", raw)
		if bytes.Contains(result, bytes.TrimSpace(read(prepared.Credential))) || bytes.Contains(result, []byte("credential_sha256")) {
			t.Fatal("credential material returned")
		}
		requirePanelText(t, result, prepared.Revision)
	}
	result = run("human-connections", nil, "-id", account.ID)
	requirePanelText(t, result, "fixture-local-connection")
	t.Log("HUMAN_LOCAL_CLI_PASS: exact protected preparation, Unix Owner submission/retry and scoped account/connection readback")
}

func testHumanAccountCorrection(t *testing.T, ctx context.Context, owner *panelTestClient, store *controller.Store) {
	t.Helper()
	const preview = "/settings/users/preview"
	const submit = "/settings/users/submit"
	const secret = "fixture-correction-only"
	for _, lang := range []string{"en", "fa"} {
		id := "correction-" + lang
		view := "/settings/users/" + id
		post := func(path string, f url.Values, status int) []byte {
			t.Helper()
			page, _ := owner.post(path+"?lang="+lang, f, status)
			excludeConnectionText(t, page, secret, "$argon2id$", "fixture-token-only")
			return page
		}
		confirm := func(rev string, status int) []byte {
			t.Helper()
			return post(submit, url.Values{"prepared": {rev}, "confirm": {"yes"}}, status)
		}
		read := func() controller.HumanAccount {
			t.Helper()
			a, err := store.ReadHumanAccount(ctx, id)
			if err != nil {
				t.Fatal(err)
			}
			return a
		}
		f := url.Values{"kind": {"account"}, "account": {id}, "expected_revision": {""}, "enabled": {"yes"}, "api_enabled": {"yes"},
			"grant_operation": {"nodes", "resources", "operation_preview"}, "grant_node": {"fixture-node-a", "fixture-node-a", "fixture-node-b"},
			"grant_resource": {"*", "invalid <resource>", "address:visible-one"}, "grant_action": {"", "", "inspect"}}
		retry := func(edit bool) url.Values {
			t.Helper()
			f.Set("password", secret)
			f.Set("credential", "fixture-token-only")
			f.Set("action", "revoke") // A standalone client control must never discard account grants.
			body := post(preview, f, 422)
			excludeConnectionText(t, body, `name="prepared"`, panelText(lang, "human_no_accounts"), panelText(lang, "human_no_connections"), `<input type="hidden" name="kind" value="connection"`)
			requirePanelText(t, body, panelText(lang, "account_invalid_grants"))
			requirePanelText(t, body, panelText(lang, "account_grant_resource"))
			requirePanelText(t, body, `name="grant_resource" dir="ltr" value="invalid &lt;resource&gt;" autocomplete="off" spellcheck="false" aria-invalid="true"`)
			if edit {
				requirePanelText(t, body, panelText(lang, "account_edit_retry"))
				requirePanelText(t, body, `value="`+id+`" required readonly`)
				requirePanelText(t, body, `href="`+view+`"`)
				excludeConnectionText(t, body, `id="add-user"`)
			} else {
				requirePanelText(t, body, `id="add-user"`)
				requirePanelText(t, body, panelText(lang, "account_retry"))
			}
			got := nativeConfigurationFormValues(t, body, preview)
			f.Set("password", "")
			f.Del("credential")
			f.Del("action")
			if !reflect.DeepEqual(got, f) {
				t.Fatal(lang, "failed preview changed submitted form fields")
			}
			return got
		}
		f = retry(false)
		if _, err := store.ReadHumanAccount(ctx, id); !errors.Is(err, pgx.ErrNoRows) {
			t.Fatal("unexpected account after invalid creation", err)
		}
		f["grant_resource"][1] = "address:visible-two"
		requirePanelText(t, post(preview, f, 422), panelText(lang, "account_password_required"))
		f.Set("password", secret)
		created := opsValue(t, post(preview, f, 200), "prepared")
		confirm(created, 303)
		original := read()
		duplicate := post(preview, f, 422)
		requirePanelText(t, duplicate, panelText(lang, "account_exists"))
		requirePanelText(t, duplicate, `id="add-user"`)
		f.Set("expected_revision", created)
		f.Del("enabled")
		f.Del("api_enabled")
		f.Set("mcp_enabled", "yes")
		f["grant_resource"][1] = "invalid <resource>"
		f = retry(true)
		f["grant_resource"][1] = "address:visible-one"
		review := opsValue(t, post(preview, f, 200), "prepared")
		if !reflect.DeepEqual(original, read()) {
			t.Fatal("account preview wrote changes")
		}

		// A second edit wins between review and confirmation.
		f.Set("enabled", "yes")
		f["grant_node"][0] = "fixture-node-b"
		winner := opsValue(t, post(preview, f, 200), "prepared")
		confirm(winner, 303)
		current := read()
		want := []controller.AccessGrant{
			{Operation: "nodes", Node: "fixture-node-b", Resource: "*"},
			{Operation: "resources", Node: "fixture-node-a", Resource: "address:visible-one"},
			{Operation: "operation_preview", Node: "fixture-node-b", Resource: "address:visible-one", Action: "inspect"},
		}
		if current.Revision != winner || !current.Enabled || current.APIEnabled || !current.MCPEnabled || !reflect.DeepEqual(current.Grants, want) {
			t.Fatal("corrected account did not save exact permissions")
		}
		f["grant_resource"][1] = "invalid <resource>"
		for _, stale := range [][]byte{confirm(review, 422), post(preview, f, 422)} {
			requirePanelText(t, stale, panelText(lang, "account_reload"))
			requirePanelText(t, stale, `href="`+view+`"`)
			excludeConnectionText(t, stale, `name="prepared"`, `name="expected_revision"`, `id="account-id"`)
		}
		f.Set("expected_revision", winner)
		f.Del("grant_action")
		incomplete := post(preview, f, 422)
		requirePanelText(t, incomplete, panelText(lang, "account_incomplete_rows"))
		excludeConnectionText(t, incomplete, `name="prepared"`, `id="account-id"`)
		if !reflect.DeepEqual(current, read()) {
			t.Fatal("stale correction changed account permissions")
		}
	}
	t.Log("HUMAN_ACCOUNT_CORRECTION_PASS: EN/FA create, edit, field error, blank secrets, exact grants, concurrent preview and submit")
}
