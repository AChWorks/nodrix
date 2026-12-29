package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"html"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

// Extract the actual back-to-edit form, rather than reconstructing it from
// the submitted values. This also exercises HTML escaping and repeated rows.
func backEditValues(t *testing.T, page []byte, base string) url.Values {
	t.Helper()
	start := `<form method="post" action="` + base + `/preview" class="compact-form">`
	s := string(page)
	i := strings.Index(s, start)
	if i < 0 {
		t.Fatal("missing back-to-edit form")
	}
	s = s[i:]
	end := strings.Index(s, "</form>")
	if end < 0 {
		t.Fatal("unterminated back-to-edit form")
	}
	inputs := regexp.MustCompile(`<input type="hidden" name="([^"]*)" value="([^"]*)">`).FindAllStringSubmatch(s[:end], -1)
	values := url.Values{}
	for _, input := range inputs {
		values.Add(html.UnescapeString(input[1]), html.UnescapeString(input[2]))
	}
	if values.Get("edit_draft") != "yes" {
		t.Fatal("back-to-edit intent missing")
	}
	return values
}

func TestConnectionBackEditTemplateRoundTrip(t *testing.T) {
	tpl, err := newPanelTemplate()
	if err != nil {
		t.Fatal(err)
	}
	for _, human := range []bool{false, true} {
		for _, native := range []bool{false, true} {
			name := "owner"
			base := "/connectivity/connections"
			if human {
				name, base = "human", "/human/connections"
			}
			if native {
				name += "/native"
			} else {
				name += "/association"
			}
			t.Run(name, func(t *testing.T) {
				values := connectionFixtureForm()
				values.Set("name", `Name & "draft"`)
				values["entry"] = []string{"192.0.2.11:19942", "192.0.2.11:19943"}
				values["end_port"] = []string{"", ""}
				values["backend"] = []string{"127.0.0.1:18888", "127.0.0.1:18889"}
				if !native {
					values.Set("connectivity", "direct")
					values.Set("transfer", "none")
				}
				draft := newPanelConnectionDraft(values)
				session := panelSession{ViewKey: "back-edit-test-key"}
				if native {
					review := controller.CreationOwnerReview{}
					review.Plan.Name = values.Get("name")
					if human {
						err = prepareHumanConnection(draft, review, session, "account-revision")
					} else {
						err = preparePanelConnection(draft, review, session)
					}
					if err != nil {
						t.Fatal(err)
					}
				} else {
					selection, err := connectionFormDraft(values)
					if err != nil {
						t.Fatal(err)
					}
					group := connectionGroupDraft(selection, "writer")
					draft.Group = &group
				}
				page := panelPage{Page: "connection_new", Lang: "en", CSRF: "fixture-csrf", Human: human, Ops: &panelOperations{ConnectionDraft: draft}}
				if human {
					page.HumanView = &panelHumanView{CanConnectionNew: true, Selected: &controller.HumanAccount{ID: "fixture"}}
				}
				var rendered bytes.Buffer
				if err := tpl.ExecuteTemplate(&rendered, "panel.html", page); err != nil {
					t.Fatal(err)
				}
				back := backEditValues(t, rendered.Bytes(), base)
				if back.Get("name") != values.Get("name") || !reflect.DeepEqual(back["entry"], values["entry"]) || back.Has("prepared") || back.Has("signature") || back.Has("review_revision") {
					t.Fatal("back form changed the draft or carried review authority", back)
				}
				back.Del("csrf")
				back.Del("edit_draft")
				back.Set("name", "edited name")
				reopened := newPanelConnectionDraft(back)
				if reopened.Review != nil || reopened.Group != nil || reopened.Signature != "" {
					t.Fatal("editable draft inherited a review")
				}
				selection, err := connectionFormDraft(reopened.Values)
				if err != nil || selection.Name != "edited name" || connectionHasEffects(selection) != native {
					t.Fatal("re-preview draft changed", err)
				}
			})
		}
	}
}

// This fixture must be an empty, dedicated local database. It never invokes
// an Agent or native engine; queued jobs exist only after explicit confirmation.
func TestPanelConnectionBackEditPostgres(t *testing.T) {
	dsn := os.Getenv("NODRIX_TEST_CONNECTION_BACK_EDIT_DSN")
	if dsn == "" {
		t.Skip("requires dedicated private PostgreSQL connection back-edit fixture")
	}
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil || cfg.Database != "nodrix_stage_b_test_connection_back_edit" || !filepath.IsAbs(cfg.Host) || cfg.Password != "" {
		t.Fatal("select empty private socket database")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	conn, err := pgx.ConnectConfig(ctx, cfg)
	must(err)
	var tables int
	must(conn.QueryRow(ctx, "SELECT count(*) FROM pg_catalog.pg_tables WHERE schemaname='public'").Scan(&tables))
	must(conn.Close(ctx))
	if tables != 0 {
		t.Fatal("fixture not empty")
	}
	const epoch = "back-edit-fixture"
	store, err := controller.Open(ctx, dsn, epoch)
	must(err)
	defer store.Close()
	nodes := []string{"back-edit-node-a", "back-edit-node-b"}
	for _, node := range nodes {
		secret := "synthetic-back-edit-join-secret-" + node
		cert := protocol.Digest([]byte(node))
		must(store.Register(ctx, protocol.NodeRegistration{Node: node, CertificateSHA256: cert, JoinSHA256: protocol.Digest([]byte(secret)), ExpiresAt: time.Now().Add(time.Hour).Format(time.RFC3339)}))
		inv, err := store.Inventory(ctx, node)
		must(err)
		_, err = store.Join(ctx, cert, protocol.Join{Version: protocol.Version, Node: node, Epoch: epoch, WriterGeneration: inv.WriterGeneration, Secret: secret})
		must(err)
	}
	c := panelTestConfig(t, t.TempDir())
	owner := openPanelTestClient(t, ctx, c, &backupManager{store: store, requestTimeout: 5 * time.Second}, "")
	owner.login()
	otherOwner := panelClientAt(t, owner.server)
	otherOwner.login()
	const account, password = "back-edit-human", "synthetic-human-password-only"
	grants := func(native, save bool) {
		t.Helper()
		revision, pass := "", password
		if previous, err := store.ReadHumanAccount(ctx, account); err == nil {
			revision, pass = previous.Revision, ""
		}
		f := url.Values{"kind": {"account"}, "account": {account}, "expected_revision": {revision}, "password": {pass}, "enabled": {"yes"}, "api_enabled": {"yes"}, "mcp_enabled": {"yes"}}
		for _, node := range nodes {
			if native {
				for _, op := range []string{"creation_pair_preview", "creation_confirm"} {
					f["grant_operation"] = append(f["grant_operation"], op)
					f["grant_node"] = append(f["grant_node"], node)
					f["grant_resource"] = append(f["grant_resource"], "*")
					f["grant_action"] = append(f["grant_action"], "ensure")
				}
			}
			if save {
				f["grant_operation"] = append(f["grant_operation"], "connection_save")
				f["grant_node"] = append(f["grant_node"], node)
				f["grant_resource"] = append(f["grant_resource"], "*")
				f["grant_action"] = append(f["grant_action"], "")
			}
		}
		page, _ := owner.post("/settings/users/preview", f, 200)
		owner.post("/settings/users/submit", url.Values{"prepared": {opsValue(t, page, "prepared")}, "confirm": {"yes"}}, 303)
	}
	grants(true, true)
	human := panelClientAt(t, owner.server)
	human.post("/login", url.Values{"owner": {account}, "password": {password}}, 303)
	human.csrf = opsValue(t, human.get("/human/settings?lang=en", 200), "csrf")
	foreign := panelClientAt(t, owner.server)
	foreign.post("/login", url.Values{"owner": {account}, "password": {password}}, 303)
	foreign.csrf = opsValue(t, foreign.get("/human/settings?lang=en", 200), "csrf")

	noGroup := func(id string) {
		t.Helper()
		_, err := store.ReadConnectionDetail(ctx, controller.ConnectionSelection{Kind: "group", ID: id})
		if !errors.Is(err, pgx.ErrNoRows) {
			t.Fatal("association persisted before save", id, err)
		}
	}
	noPlan := func(review controller.CreationOwnerReview) {
		t.Helper()
		if _, err := store.ReadCreationPlan(ctx, review.Plan.WorkflowID); !errors.Is(err, pgx.ErrNoRows) {
			t.Fatal("workflow persisted before confirmation", err)
		}
		for _, stage := range review.Plan.Stages {
			for _, command := range stage.Commands {
				if _, err := store.Job(ctx, command.ID); !errors.Is(err, pgx.ErrNoRows) {
					t.Fatal("preview admitted job", command.ID, err)
				}
			}
		}
	}
	for _, role := range []struct {
		name, base string
		client     *panelTestClient
		human      bool
	}{
		{"owner", "/connectivity/connections", owner, false},
		{"human", "/human/connections", human, true},
	} {
		for _, lang := range []string{"en", "fa"} {
			for _, transfer := range []string{"backhaul:tcp", "frp"} {
				t.Run(role.name+"/rows/"+lang+"/"+transfer, func(t *testing.T) {
					beforeJobs, err := store.ListJobs(ctx, controller.BrowseQuery{Limit: 25})
					must(err)
					v := connectionFixtureForm()
					v.Set("workflow_id", "keyboard-"+role.name+"-"+lang+"-"+strings.ReplaceAll(transfer, ":", "-"))
					v.Set("node_a", nodes[0])
					v.Set("node_b", nodes[1])
					v.Set("name", `Retained & "draft"`)
					v.Set("transfer", transfer)
					for _, key := range connectionSelectionFields {
						v.Set("configured_"+key, v.Get(key))
					}
					kind, firstField, second := "mapping", "entry", "192.0.2.11:19943"
					if transfer == "frp" {
						kind, firstField, second = "proxy", "proxy_name", "second-proxy"
						v.Set("proxy_name", "first-proxy")
						v.Set("proxy_protocol", "tcp")
						v.Set("proxy_backend", "127.0.0.1:18888")
						v.Set("proxy_port", "19942")
						v.Set("frp_port_start", "")
						v.Set("frp_port_end", "")
					}
					v.Set("row_action", kind+":add")
					role.client.request("POST", role.base+"/preview?lang="+lang, "application/x-www-form-urlencoded", strings.NewReader(v.Encode()), 403)
					added, _ := role.client.post(role.base+"/preview?lang="+lang, v, 200)
					excludeConnectionText(t, added, `name="prepared"`)
					requirePanelText(t, added, "Retained &amp; &#34;draft&#34;")
					requirePanelText(t, added, kind+":remove:1")
					if _, err := store.ReadCreationPlan(ctx, v.Get("workflow_id")); !errors.Is(err, pgx.ErrNoRows) {
						t.Fatal("row action persisted workflow", err)
					}
					v.Del("row_action")
					if transfer == "frp" {
						v["proxy_name"] = []string{"first-proxy", second}
						v["proxy_protocol"] = []string{"tcp", "udp"}
						v["proxy_backend"] = []string{"127.0.0.1:18888", "127.0.0.1:18889"}
						v["proxy_port"] = []string{"19942", "19943"}
					} else {
						v["entry"] = []string{"192.0.2.11:19942", ""}
						v["end_port"] = []string{"", ""}
						v["backend"] = []string{"127.0.0.1:18888", "127.0.0.1:18889"}
						rejected, _ := role.client.post(role.base+"/preview?lang="+lang, v, 422)
						for _, text := range []string{missingBackhaulEntry(2).message(lang), v.Get("entry"), v.Get("backend"), v["backend"][1], "Retained &amp; &#34;draft&#34;"} {
							requirePanelText(t, rejected, text)
						}
						excludeConnectionText(t, rejected, `name="prepared"`)
						languagePath := "/view-language"
						if role.human {
							languagePath = "/human/catalog-language"
						}
						other := map[string]string{"fa": "en", "en": "fa"}[lang]
						translated, _ := role.client.post(languagePath+"?lang="+other, humanCatalogViewValues(t, rejected), 422)
						requirePanelText(t, translated, missingBackhaulEntry(2).message(other))
						v["entry"][1] = second
					}
					// This is the native implicit submission: no submitter value.
					reviewPage, _ := role.client.post(role.base+"/preview?lang="+lang, v, 200)
					var review controller.CreationOwnerReview
					must(json.Unmarshal([]byte(opsValue(t, reviewPage, "prepared")), &review))
					noPlan(review)
					foundRows := false
					for _, stage := range review.Plan.Stages {
						for _, command := range stage.Commands {
							if b := command.Resource.Backhaul; transfer != "frp" && b != nil && b.Role == "server" {
								rows := b.PortMappings()
								foundRows = len(rows) == 2 && rows[1].Bind == second && rows[1].Backend == "127.0.0.1:18889"
							}
							if f := command.Resource.FRP; transfer == "frp" && f != nil && f.Client != nil {
								rows := f.Client.Proxies
								foundRows = len(rows) == 2 && rows[1].Name == second && rows[1].Backend == "127.0.0.1:18889"
							}
						}
					}
					if !foundRows {
						t.Fatal("reviewed native commands lost the second mapping")
					}
					back := backEditValues(t, reviewPage, role.base)
					if !reflect.DeepEqual(back[firstField], v[firstField]) {
						t.Fatal("review lost repeated rows", back)
					}
					editable, _ := role.client.post(role.base+"/preview?lang="+lang, back, 200)
					requirePanelText(t, editable, second)
					noPlan(review)
					back.Del("edit_draft")
					back.Set("row_action", kind+":remove:0")
					removed, _ := role.client.post(role.base+"/preview?lang="+lang, back, 200)
					requirePanelText(t, removed, second)
					excludeConnectionText(t, removed, `name="prepared"`)
					noPlan(review)
					back.Del("row_action")
					back.Set("node_b", nodes[0])
					changed, _ := role.client.post(role.base+"/preview?lang="+lang, back, 200)
					excludeConnectionText(t, changed, `name="prepared"`)
					requirePanelText(t, changed, second)
					noPlan(review)
					afterJobs, err := store.ListJobs(ctx, controller.BrowseQuery{Limit: 25})
					must(err)
					if !reflect.DeepEqual(beforeJobs.Items, afterJobs.Items) || beforeJobs.NextCursor != afterJobs.NextCursor {
						t.Fatal("draft, review or back-to-edit changed the queue")
					}
				})
			}
		}
		if role.human {
			t.Run(role.name+"/row-current-grants", func(t *testing.T) {
				v := connectionFixtureForm()
				v.Set("node_a", nodes[0])
				v.Set("node_b", nodes[1])
				v.Set("name", "restricted draft")
				v.Set("row_action", "mapping:add")
				grants(false, false)
				denied, _ := role.client.post(role.base+"/preview?lang=en", v, 403)
				excludeConnectionText(t, denied, "restricted draft", `name="entry"`)
				grants(true, true)
			})
		}
		t.Run(role.name+"/native", func(t *testing.T) {
			v := connectionFixtureForm()
			v.Set("workflow_id", "back-edit-native-"+role.name)
			v.Set("node_a", nodes[0])
			v.Set("node_b", nodes[1])
			v.Set("name", `Original & "review"`)
			v["entry"] = []string{"192.0.2.11:19942", "192.0.2.11:19943"}
			v["end_port"] = []string{"", ""}
			v["backend"] = []string{"127.0.0.1:18888", "127.0.0.1:18889"}
			if role.human {
				v.Set("control_port", "29941")
				v["entry"] = []string{"192.0.2.11:29942", "192.0.2.11:29943"}
			}
			first, _ := role.client.post(role.base+"/preview?lang=en", v, 200)
			var original controller.CreationOwnerReview
			must(json.Unmarshal([]byte(opsValue(t, first, "prepared")), &original))
			noPlan(original)
			back := backEditValues(t, first, role.base)
			if back.Get("name") != v.Get("name") || !reflect.DeepEqual(back["entry"], v["entry"]) || !reflect.DeepEqual(back["backend"], v["backend"]) {
				t.Fatal("back form lost submitted fields", back)
			}
			editable, _ := role.client.post(role.base+"/preview?lang=en", back, 200)
			excludeConnectionText(t, editable, `name="prepared"`, `name="signature"`, `name="edit_draft"`)
			requirePanelText(t, editable, "127.0.0.1:18889")
			noPlan(original)
			back.Del("edit_draft")
			back.Set("name", "Edited native "+role.name)
			back.Set("underlay_a", "192.0.2.21")
			second, _ := role.client.post(role.base+"/preview?lang=en", back, 200)
			var revised controller.CreationOwnerReview
			must(json.Unmarshal([]byte(opsValue(t, second, "prepared")), &revised))
			if revised.Plan.Name != back.Get("name") || opsValue(t, second, "prepared") == opsValue(t, first, "prepared") || opsValue(t, second, "signature") == opsValue(t, first, "signature") {
				t.Fatal("edited review or signature did not change")
			}
			foundEdit := false
			for _, stage := range revised.Plan.Stages {
				for _, command := range stage.Commands {
					if command.Node == nodes[0] && command.Resource.Link != nil && command.Resource.Link.UnderlayLocal == "192.0.2.21" {
						foundEdit = true
					}
				}
			}
			if !foundEdit {
				t.Fatal("edited native setting missing from new review")
			}
			noPlan(original)
			noPlan(revised)
			confirm := url.Values{"prepared": {opsValue(t, second, "prepared")}, "signature": {opsValue(t, second, "signature")}, "confirm": {"yes"}}
			bad := url.Values{"prepared": confirm["prepared"], "signature": {opsValue(t, first, "signature")}, "confirm": {"yes"}}
			if role.human {
				confirm.Set("review_revision", opsValue(t, second, "review_revision"))
				bad.Set("review_revision", confirm.Get("review_revision"))
				if confirm.Get("review_revision") == "" {
					t.Fatal("missing human review revision")
				}
				if confirm.Get("review_revision") != opsValue(t, first, "review_revision") {
					t.Fatal("account revision changed without an account update")
				}
				foreign.post(role.base+"/confirm", confirm, 422)
				wrongRevision := url.Values{"prepared": confirm["prepared"], "signature": confirm["signature"], "review_revision": {confirm.Get("review_revision") + "x"}, "confirm": {"yes"}}
				role.client.post(role.base+"/confirm", wrongRevision, 422)
				grants(false, true)
				role.client.post(role.base+"/preview", back, 403)
				role.client.post(role.base+"/confirm", confirm, 403)
				noPlan(revised)
				grants(true, true)
			} else {
				otherOwner.post(role.base+"/confirm", confirm, 422)
			}
			role.client.post(role.base+"/confirm", bad, 422)
			noPlan(revised)
			if role.human {
				role.client.post(role.base+"/confirm", confirm, 200)
			} else {
				role.client.post(role.base+"/confirm", confirm, 303)
			}
			stored, err := store.ReadCreationPlan(ctx, revised.Plan.WorkflowID)
			must(err)
			if stored.Plan.Name != back.Get("name") || stored.Plan.Revision != 1 {
				t.Fatal("confirmation did not retain edited review")
			}
		})
		t.Run(role.name+"/association", func(t *testing.T) {
			id := "back-edit-group-" + role.name
			jobIDs := func() map[string]bool {
				t.Helper()
				ids := map[string]bool{}
				for _, node := range nodes {
					jobs, err := store.ListJobs(ctx, controller.BrowseQuery{Node: node, Limit: 100})
					if err != nil {
						t.Fatal(err)
					}
					for _, job := range jobs.Items {
						ids[job.ID] = true
					}
				}
				return ids
			}
			before := jobIDs()
			unchanged := func() {
				t.Helper()
				noGroup(id)
				if _, err := store.ReadCreationPlan(ctx, id); !errors.Is(err, pgx.ErrNoRows) {
					t.Fatal("association preview persisted a workflow", err)
				}
				if !reflect.DeepEqual(before, jobIDs()) {
					t.Fatal("association preview created jobs")
				}
			}
			v := url.Values{"workflow_id": {id}, "node_a": {nodes[0]}, "node_b": {nodes[1]}, "connectivity": {"direct"}, "transfer": {"none"}, "name": {`Original & "association"`}}
			first, _ := role.client.post(role.base+"/preview?lang=en", v, 200)
			unchanged()
			back := backEditValues(t, first, role.base)
			if back.Get("name") != v.Get("name") || back.Get("workflow_id") != id {
				t.Fatal("association draft lost")
			}
			editable, _ := role.client.post(role.base+"/preview?lang=en", back, 200)
			excludeConnectionText(t, editable, `name="expected_revision"`, `name="edit_draft"`)
			unchanged()
			back.Del("edit_draft")
			back.Set("name", "Edited association "+role.name)
			second, _ := role.client.post(role.base+"/preview?lang=en", back, 200)
			if opsValue(t, second, "name") != back.Get("name") || opsValue(t, second, "expected_revision") != "0" {
				t.Fatal("edited association or creation revision lost")
			}
			unchanged()
			save := url.Values{"id": {opsValue(t, second, "id")}, "writer_generation": {opsValue(t, second, "writer_generation")}, "expected_revision": {opsValue(t, second, "expected_revision")}, "node_a": {nodes[0]}, "node_b": {nodes[1]}, "name": {back.Get("name")}, "confirm": {"yes"}}
			stale := url.Values{"id": save["id"], "writer_generation": save["writer_generation"], "expected_revision": {"1"}, "node_a": save["node_a"], "node_b": save["node_b"], "name": save["name"], "confirm": {"yes"}}
			status := 422
			if role.human {
				status = 409
			}
			role.client.post(role.base+"/group/save", stale, status)
			unchanged()
			if role.human {
				grants(true, false)
				role.client.post(role.base+"/group/save", save, 403)
				unchanged()
				grants(true, true)
				role.client.post(role.base+"/group/save", save, 200)
			} else {
				role.client.post(role.base+"/group/save", save, 303)
			}
			group, err := store.ReadConnectionDetail(ctx, controller.ConnectionSelection{Kind: "group", ID: id})
			must(err)
			if group.Group == nil || group.Group.Revision != 1 || group.Group.Name != back.Get("name") {
				t.Fatal("save did not retain edited association")
			}
		})
		t.Run(role.name+"/batch", func(t *testing.T) { testConnectionBatchPanel(t, ctx, store, role.client, role.base, nodes, role.human) })
	}
	t.Run("owner/row-language-capabilities", func(t *testing.T) {
		pair := []string{"language-capability-a", "language-capability-b"}
		for i, node := range pair {
			secret := "synthetic-language-join-secret-" + node
			cert := protocol.Digest([]byte(node))
			must(store.Register(ctx, protocol.NodeRegistration{Node: node, CertificateSHA256: cert, JoinSHA256: protocol.Digest([]byte(secret)), ExpiresAt: time.Now().Add(time.Hour).Format(time.RFC3339)}))
			inv, err := store.Inventory(ctx, node)
			must(err)
			_, err = store.Join(ctx, cert, protocol.Join{Version: protocol.Version, Node: node, Epoch: epoch, WriterGeneration: inv.WriterGeneration, Secret: secret})
			must(err)
			publishConnectionPlanningFixture(t, ctx, store, epoch, node, []string{"192.0.2.211/24", "192.0.2.212/24"}[i])
		}
		v := connectionFixtureForm()
		v.Set("node_a", pair[0])
		v.Set("node_b", pair[1])
		v.Set("name", "language row draft")
		for _, key := range connectionSelectionFields {
			v.Set("configured_"+key, v.Get(key))
		}
		v.Set("row_action", "mapping:add")
		body, _ := owner.post("/connectivity/connections/preview?lang=en", v, 200)
		for _, lang := range []string{"fa", "en"} {
			state := humanCatalogViewValues(t, body)
			raw := state.Get("view_state")
			for _, forbidden := range []string{"planning-fixture", "10.0.0.0/8", "tcp:0.0.0.0:50001"} {
				if strings.Contains(raw, forbidden) {
					t.Fatalf("raw capability report in language state: %q", forbidden)
				}
			}
			var document map[string]any
			must(json.Unmarshal([]byte(raw), &document))
			var checkRawReports func(any)
			checkRawReports = func(value any) {
				switch value := value.(type) {
				case map[string]any:
					for key, child := range value {
						if (key == "Discovery" || key == "Report") && child != nil {
							t.Fatalf("raw %s in language state", key)
						}
						checkRawReports(child)
					}
				case []any:
					for _, child := range value {
						checkRawReports(child)
					}
				}
			}
			checkRawReports(document)
			ops, ok := document["Ops"].(map[string]any)
			if !ok {
				t.Fatal("missing Ops in language state")
			}
			draft, ok := ops["ConnectionDraft"].(map[string]any)
			if !ok {
				t.Fatal("missing Ops.ConnectionDraft in language state")
			}
			capabilities, ok := draft["Capabilities"].([]any)
			if !ok || len(capabilities) != 2 {
				t.Fatal("missing Ops.ConnectionDraft.Capabilities")
			}
			for _, capability := range capabilities {
				object, ok := capability.(map[string]any)
				if !ok {
					t.Fatal("invalid capability projection")
				}
				if _, present := object["Discovery"]; present {
					t.Fatal("Ops.ConnectionDraft.Capabilities contains Discovery")
				}
			}
			var view languageView
			must(json.Unmarshal([]byte(raw), &view))
			if view.Ops == nil || view.Ops.ConnectionDraft == nil {
				t.Fatal("missing connection draft")
			}
			d := view.Ops.ConnectionDraft
			if len(d.Capabilities) != 2 || len(d.Capabilities[0].Profiles) == 0 ||
				d.ModeEvidence["ipip"] != "reported" || d.TransferEvidence["backhaul:tcp"] != "reported" ||
				d.Values.Get("name") != "language row draft" || len(d.Mappings) != 2 {
				t.Fatalf("draft or advisory state lost: %+v", d)
			}
			body, _ = owner.post("/view-language?lang="+lang, state, 200)
			requirePanelText(t, body, "language row draft")
			requirePanelText(t, body, "mapping:remove:1")
			requirePanelText(t, body, panelText(lang, "connection_profile_reported"))
			requirePanelText(t, body, nativeEngineModeLabel("stl", "ipip"))
		}
	})
}
