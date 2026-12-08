package main

import (
	"context"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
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
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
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
	for _, name := range []string{"fixture-node-a", "fixture-node-b"} {
		must(store.Register(ctx, protocol.NodeRegistration{Node: name, CertificateSHA256: protocol.Digest([]byte(name)), JoinSHA256: protocol.Digest([]byte("fixture-join-" + name)), ExpiresAt: time.Now().Add(time.Hour).Format(time.RFC3339)}))
	}
	c := panelTestConfig(t, t.TempDir())
	m := &backupManager{store: store}
	owner := openPanelTestClient(t, ctx, c, m, "")
	owner.post("/login", url.Values{"owner": {c.Owner}, "password": {panelTestPassword}}, 303)
	owner.csrf = opsValue(t, owner.get("/settings/users?lang=en", 200), "csrf")
	const pass = "fixture-human-password-only"
	form := func(id, node, rev, password string, enabled bool) url.Values {
		f := url.Values{"kind": {"account"}, "account": {id}, "expected_revision": {rev}, "password": {password}, "api_enabled": {"yes"}, "mcp_enabled": {"yes"}, "grant_operation": {"nodes", "node", "node_metadata_save"}, "grant_node": {node, node, node}, "grant_resource": {"*", "*", "*"}, "grant_action": {"", "", ""}}
		if enabled {
			f.Set("enabled", "yes")
		}
		return f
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
		if a.Revision != rev || len(a.Grants) != 3 {
			t.Fatal("account mismatch")
		}
		return rev
	}
	rev := create("operator-a", "fixture-node-a")
	create("operator-b", "fixture-node-b")
	requirePanelText(t, owner.get("/settings/users?lang=fa", 200), "operator-b")
	owner.get("/settings/users/operator-a?lang=en", 200)
	login := func(id string) *panelTestClient {
		t.Helper()
		p := openPanelTestClient(t, ctx, c, m, "")
		p.post("/login", url.Values{"owner": {id}, "password": {pass}}, 303)
		b := p.get("/human/settings?lang=en", 200)
		p.csrf = opsValue(t, b, "csrf")
		return p
	}
	a, b := login("operator-a"), login("operator-b")
	for _, path := range []string{"/settings", "/settings/users", "/settings/access", "/restore", "/nodes", "/operations"} {
		a.get(path, 403)
	}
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
	a.post("/human/nodes/fixture-node-b/metadata", metadata, 403)
	requirePanelText(t, a.get("/human/nodes/fixture-node-a", 200), "fixture-label")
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
	body = a.get("/human/settings?lang=en", 200)
	if strings.Contains(string(body), secret) || strings.Contains(string(body), protocol.Digest([]byte(secret))) {
		t.Fatal("secret in readback")
	}
	requirePanelText(t, body, "fixture-linked")
	if strings.Contains(string(b.get("/human/settings", 200)), "fixture-linked") {
		t.Fatal("foreign connection rendered")
	}
	// Existing authenticated session sees revised grants without relogin.
	body, _ = owner.post("/settings/users/preview", form("operator-a", "fixture-node-b", rev, "", true), 200)
	rev = opsValue(t, body, "prepared")
	submit(owner, "/settings/users", rev, 303)
	body = a.get("/human/nodes?lang=en", 200)
	requirePanelText(t, body, "fixture-node-b")
	if strings.Contains(string(body), "fixture-node-a") {
		t.Fatal("stale grant rendered")
	}
	a.get("/human/nodes/fixture-node-a", 403)
	a.post("/human/nodes/fixture-node-a/metadata", metadata, 403)
	// Account disable invalidates the human session; installation owner remains independent.
	body, _ = owner.post("/settings/users/preview", form("operator-a", "fixture-node-b", rev, "", false), 200)
	submit(owner, "/settings/users", opsValue(t, body, "prepared"), 303)
	a.get("/human/settings", 303)
	owner.get("/settings/users", 200)
	t.Log("NATIVE_HUMAN_PANEL_PASS: owner isolation, account retry, live grants, scoped read and metadata, private credential, linked retry, session invalidation, EN/FA")
}
