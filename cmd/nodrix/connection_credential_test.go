package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

func TestConnectionCredentialSelectionForm(t *testing.T) {
	for _, transfer := range []string{"backhaul:tcp", "frp"} {
		v := connectionFixtureForm()
		v.Set("transfer", transfer)
		v.Del("credential_a")
		v.Del("credential_b")
		if transfer == "frp" {
			v.Set("proxy_name", "fixture-proxy")
			v.Set("proxy_protocol", "tcp")
			v.Set("proxy_backend", "127.0.0.1:18888")
			v.Set("proxy_port", "19942")
		}
		for _, refs := range [][4]string{{"", "", "", ""}, {"ref-a", "", "ref-a", "ref-a"}, {"", "ref-b", "ref-b", "ref-b"}, {"ref-a", "ref-b", "ref-a", "ref-b"}} {
			v.Set("credential_a", refs[0])
			v.Set("credential_b", refs[1])
			d, err := connectionFormDraft(v)
			if err != nil {
				t.Fatal(transfer, err)
			}
			for _, ep := range d.Transfer {
				got := ""
				if ep.Resource.Backhaul != nil {
					got = ep.Resource.Backhaul.Credential
				} else {
					got = ep.Resource.FRP.Credential
				}
				want := refs[2]
				if ep.Node == v.Get("node_b") {
					want = refs[3]
				}
				if got != want {
					t.Fatalf("%s: %s got %q want %q", transfer, ep.Node, got, want)
				}
			}
		}
		tpl, err := newPanelTemplate()
		if err != nil {
			t.Fatal(err)
		}
		for _, lang := range []string{"en", "fa"} {
			var out bytes.Buffer
			p := panelPage{Page: "connection_new", Lang: lang, CSRF: "fixture", Ops: &panelOperations{ConnectionDraft: newPanelConnectionDraft(v)}}
			if err = tpl.ExecuteTemplate(&out, "panel.html", p); err != nil {
				t.Fatal(err)
			}
			body := out.String()
			engine := "frp"
			if isBackhaulTransfer(transfer) {
				engine = "backhaul"
			}
			for _, side := range []string{"a", "b"} {
				if strings.Count(body, `name="credential_`+side+`"`) != 1 || !strings.Contains(body, "credential-options?node=fixture-node-"+side+"&amp;engine="+engine) {
					t.Fatalf("missing exact %s %s picker or duplicate input", lang, side)
				}
			}
		}
	}
}

// Real PostgreSQL, ordinary authenticated Owner/Human HTTP and Unix
// operator reads. All native effects are synthetic retained fixtures.
func TestConnectionCredentialPickerPostgres(t *testing.T) {
	dsn := os.Getenv("NODRIX_TEST_CONNECTION_CREDENTIAL_DSN")
	if dsn == "" {
		t.Skip("requires empty private PostgreSQL database")
	}
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil || cfg.Database != "nodrix_stage_b_test_connection_credential" || !filepath.IsAbs(cfg.Host) || cfg.Password != "" {
		t.Fatal("select dedicated empty private socket database")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(diagnostic.Describe(err))
		}
	}
	conn, err := pgx.ConnectConfig(ctx, cfg)
	must(err)
	defer conn.Close(ctx)
	var count int
	must(conn.QueryRow(ctx, "SELECT count(*) FROM pg_catalog.pg_tables WHERE schemaname='public'").Scan(&count))
	if count != 0 {
		t.Fatal("fixture not empty")
	}
	const epoch = "credential-picker-fixture"
	s, err := controller.Open(ctx, dsn, epoch)
	must(err)
	defer s.Close()
	for _, node := range []string{"node-a", "node-b"} {
		secret := strings.Repeat("fixture-join-", 4)
		cert := protocol.Digest([]byte(node))
		must(s.Register(ctx, protocol.NodeRegistration{Node: node, CertificateSHA256: cert, JoinSHA256: protocol.Digest([]byte(secret)), ExpiresAt: time.Now().Add(time.Hour).Format(time.RFC3339)}))
		inv, err := s.Inventory(ctx, node)
		must(err)
		_, err = s.Join(ctx, cert, protocol.Join{Version: protocol.Version, Node: node, Epoch: epoch, WriterGeneration: inv.WriterGeneration, Secret: secret})
		must(err)
		names := []string{"allowed-one", "allowed-two", "hidden", "stale", "absent", "returned"}
		if node == "node-b" {
			names = []string{"foreign"}
		}
		for i, name := range names {
			spec := protocol.Resource{Engine: "frp", Instance: name, FRP: &protocol.FRP{Credential: "ref-" + name, Server: &protocol.FRPServer{Control: fmt.Sprintf("127.0.0.1:%d", 24100+i)}}}
			must(s.Enqueue(ctx, protocol.Command{ID: node + "-" + name, Node: node, Action: "ensure", Resource: spec}, "fixture-owner"))
		}
		if node == "node-a" {
			spec := protocol.Resource{Engine: "backhaul", Instance: "other-engine", Backhaul: &protocol.Backhaul{Role: "client", Transport: "tcp", Tunnel: "127.0.0.1:24600", Credential: "ref-backhaul"}}
			must(s.Enqueue(ctx, protocol.Command{ID: node + "-other-engine", Node: node, Action: "ensure", Resource: spec}, "fixture-owner"))
		}
		expected := len(names)
		if node == "node-a" {
			expected++
		}
		seen := map[string]bool{}
		for len(seen) < expected {
			polled, err := s.Poll(ctx, node, protocol.PollRequest{Version: protocol.Version, Node: node, Epoch: epoch, WriterGeneration: inv.WriterGeneration, ConfiguredAdapters: []string{"frp", "backhaul"}, ResourceFeatures: protocol.ResourceFeatures()})
			must(err)
			if len(polled.Commands) == 0 {
				t.Fatal("fixture dispatch incomplete")
			}
			for _, cmd := range polled.Commands {
				receipt := protocol.NewReceipt(cmd, "verified", "synthetic retained fixture")
				receipt.Observed = "present"
				must(s.AcceptReceipt(ctx, node, receipt))
				seen[cmd.ID] = true
			}
		}
	}
	// Deliberately synthesize stale/absent/current returned projections in
	// this disposable database to test exact read precedence, not effects.
	for _, sql := range []string{
		"UPDATE resource_authority SET fence=fence+1 WHERE node='node-a' AND resource IN ('frp:stale','frp:returned')",
		"UPDATE desired SET present=false WHERE node='node-a' AND resource='frp:absent'",
		"INSERT INTO local_evidence(node,id,command,receipt) SELECT node,id,command,receipt FROM jobs WHERE id IN ('node-a-returned','node-a-absent')",
		`INSERT INTO returned_state(node,resource,fence,spec,present,operation_id) SELECT d.node,d.resource,a.fence,jsonb_set(d.spec,'{frp,credential}','"ref-returned-current"'),true,d.operation_id FROM desired d JOIN resource_authority a USING(node,resource) WHERE d.node='node-a' AND d.resource='frp:returned'`,
		`INSERT INTO returned_state(node,resource,fence,spec,present,operation_id) SELECT d.node,d.resource,a.fence,jsonb_set(d.spec,'{frp,credential}','"ref-absent-returned"'),true,d.operation_id FROM desired d JOIN resource_authority a USING(node,resource) WHERE d.node='node-a' AND d.resource='frp:absent'`,
		"INSERT INTO creation_materials(reference,material) VALUES('ref-allowed-one',convert_to('synthetic-material-not-a-reference','UTF8'))",
	} {
		_, err = conn.Exec(ctx, sql)
		must(err)
	}
	c := panelTestConfig(t, t.TempDir())
	save := func(id, prior string, grants []controller.AccessGrant) controller.HumanAccount {
		ch := controller.HumanAccountChange{HumanAccount: controller.HumanAccount{ID: id, Revision: diagnostic.NewRequestID(), Enabled: true, Grants: grants}, ExpectedRevision: prior}
		if prior == "" {
			ch.PasswordHash = c.PasswordHash
		}
		a, err := s.SaveHumanAccount(ctx, ch, "fixture-owner")
		must(err)
		return a
	}
	scope := func(node string, resources ...string) []controller.AccessGrant {
		var out []controller.AccessGrant
		for _, resource := range resources {
			out = append(out, controller.AccessGrant{Operation: "authority", Node: node, Resource: resource})
		}
		return out
	}
	grants := append(scope("node-a", "frp:allowed-one", "frp:allowed-two"), controller.AccessGrant{Operation: "resources", Node: "node-a", Resource: "frp:hidden"})
	a := save("operator-a", "", grants)
	save("operator-b", "", scope("node-a", "frp:allowed-two"))
	save("operator-c", "", []controller.AccessGrant{{Operation: "creation_pair_preview", Node: "*", Resource: "*", Action: "ensure"}})
	owner := openPanelTestClient(t, ctx, c, &backupManager{store: s}, "")
	owner.post("/login", url.Values{"owner": {c.Owner}, "password": {panelTestPassword}}, 303)
	login := func(id string) *panelTestClient {
		p := panelClientAt(t, owner.server)
		p.post("/login", url.Values{"owner": {id}, "password": {panelTestPassword}}, 303)
		return p
	}
	pa, pb, pc := login("operator-a"), login("operator-b"), login("operator-c")
	op := "/connectivity/connections/credential-options?node=node-a&engine=frp"
	human := "/human/connections/credential-options?node=node-a&engine=frp"
	decode := func(raw []byte) controller.BrowsePage[controller.ConnectionCredentialReference] {
		t.Helper()
		var page controller.BrowsePage[controller.ConnectionCredentialReference]
		must(json.Unmarshal(raw, &page))
		excludeConnectionText(t, raw, "synthetic-material-not-a-reference", "ref-stale", "ref-absent", "ref-foreign", "ref-backhaul")
		return page
	}
	page := decode(owner.get(op, 200))
	if len(page.Items) != 4 || page.Items[3].Reference != "ref-returned-current" {
		t.Fatal("wrong exact retained references", page.Items)
	}
	if got := decode(owner.get(op+"&q=returned-current", 200)); len(got.Items) != 1 || got.Items[0].Resource != "frp:returned" {
		t.Fatal(got)
	}
	if got := decode(owner.get(op+"&q=ref-stale", 200)); len(got.Items) != 0 {
		t.Fatal(got)
	}
	requirePanelText(t, owner.get("/connectivity/connections/credential-options?node=node-a&engine=backhaul", 200), "ref-backhaul")
	first := decode(pa.get(human+"&limit=1", 200))
	if len(first.Items) != 1 || first.Items[0].Reference != "ref-allowed-one" || first.NextCursor == "" {
		t.Fatal(first)
	}
	cursor := "&limit=1&cursor=" + url.QueryEscape(first.NextCursor)
	second := decode(pa.get(human+cursor, 200))
	if len(second.Items) != 1 || second.Items[0].Reference != "ref-allowed-two" || second.NextCursor != "" {
		t.Fatal(second)
	}
	pb.get(human+cursor, 400)
	pc.get(human, 403)
	pa.get("/human/connections/credential-options?node=node-b&engine=frp", 403)
	pa.get(op, 403)
	owner.get(human, 403)
	panelClientAt(t, owner.server).get(op, 303)
	owner.get(op+"&engine=backhaul", 400)
	owner.get("/connectivity/connections/credential-options?node=node-a", 400)
	if got := decode(pa.get(human+"&q=hidden", 200)); len(got.Items) != 0 {
		t.Fatal("inventory grant exposed reference", got)
	}
	save(a.ID, a.Revision, scope("node-a", "frp:allowed-two"))
	pa.get(human+cursor, 400)
	if got := decode(pa.get(human, 200)); len(got.Items) != 1 || got.Items[0].Reference != "ref-allowed-two" {
		t.Fatal(got)
	}
	inventory, err := s.ListResources(ctx, controller.BrowseQuery{Node: "node-a", Engine: "frp", Search: "ref-allowed-one"})
	must(err)
	if len(inventory.Items) != 0 {
		t.Fatal("ordinary inventory search changed")
	}
	_, err = s.ListResources(ctx, controller.BrowseQuery{Node: "node-a", Engine: "frp", Limit: 1, Cursor: first.NextCursor})
	if err == nil {
		t.Fatal("task cursor accepted for ordinary inventory")
	}
	sock := operatorTestSocket(t, s.Local(5*time.Second).ServeHTTP)
	var out bytes.Buffer
	con := operatorConsole{ctx: ctx, in: bufio.NewReader(strings.NewReader("/1\nmanual-ref\n")), out: &out, lang: "en", role: "controller", socket: sock}
	values := url.Values{"node_a": {"node-a"}, "node_b": {"node-b"}}
	must(con.connectionCredential(values, "a", "frp"))
	must(con.connectionCredential(values, "b", "frp"))
	if values.Get("credential_a") != "ref-allowed-one" || values.Get("credential_b") != "manual-ref" {
		t.Fatal(values, out.String())
	}
	t.Log("CONNECTION_CREDENTIAL_PICKER_PASS real private PostgreSQL, current scoped read, pagination, cursor isolation, manual/automatic draft, Owner/Human HTTP, Unix TUI; synthetic native records only")
}
