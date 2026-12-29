package main

import (
	"bytes"
	"context"
	"encoding/json"
	"html"
	"net/http"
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

func reuseCheckedValues(t *testing.T, page []byte) []string {
	t.Helper()
	inputs := regexp.MustCompile(`<input type="checkbox" name="reuse" value="([^"]*)" ([^>]*)>`).FindAllSubmatch(page, -1)
	var values []string
	for _, input := range inputs {
		if strings.Contains(string(input[2]), "checked") {
			values = append(values, html.UnescapeString(string(input[1])))
		}
	}
	return values
}

func reuseBackValues(t *testing.T, page []byte) url.Values {
	t.Helper()
	start := `<form method="post" action="/connectivity/connections/preview" class="compact-form">`
	s := string(page)
	i := strings.Index(s, start)
	if i < 0 {
		t.Fatal("missing owner back form")
	}
	s = s[i:]
	end := strings.Index(s, "</form>")
	if end < 0 {
		t.Fatal("unterminated owner back form")
	}
	values := url.Values{}
	for _, input := range regexp.MustCompile(`<input type="hidden" name="([^"]*)" value="([^"]*)">`).FindAllStringSubmatch(s[:end], -1) {
		values.Add(html.UnescapeString(input[1]), html.UnescapeString(input[2]))
	}
	return values
}

func TestPreserveConnectionReuseChoices(t *testing.T) {
	a := controller.InspectSelection{Node: "node-a", Resource: "stl:one", Source: "central", OperationID: "op-one", Fence: 1}
	b := controller.InspectSelection{Node: "node-b", Resource: "stl:two", Source: "central", OperationID: "op-two", Fence: 2}
	other := a
	other.Node = "other-node"
	values := url.Values{"node_a": {"node-a"}, "node_b": {"node-b"}, "connectivity": {"existing"}, "reuse": {selectionJSON(a), selectionJSON(b), selectionJSON(b), selectionJSON(other), "invalid"}}
	d := newPanelConnectionDraft(values)
	d.Choices = []panelConnectionChoice{{Selection: a, Raw: selectionJSON(a), Selected: true}}
	preserveConnectionReuseChoices(d)
	preserveConnectionReuseChoices(d)
	if len(d.Choices) != 2 || d.Choices[0].Unobserved || !d.Choices[1].Unobserved || !d.Choices[1].Selected || d.Choices[1].Raw != selectionJSON(b) {
		t.Fatalf("incorrect preserved choices: %+v", d.Choices)
	}
	tpl, err := newPanelTemplate()
	if err != nil {
		t.Fatal(err)
	}
	page := panelPage{Page: "connection_new", Lang: "en", CSRF: "fixture", Ops: &panelOperations{ConnectionDraft: d}}
	var out bytes.Buffer
	if err := tpl.ExecuteTemplate(&out, "panel.html", page); err != nil {
		t.Fatal(err)
	}
	got := reuseCheckedValues(t, out.Bytes())
	if len(got) != 2 || got[0] != selectionJSON(a) || got[1] != selectionJSON(b) {
		t.Fatalf("editable checkbox selections changed: %v", got)
	}
	requirePanelText(t, out.Bytes(), panelText("en", "connection_reuse_unobserved"))
}

func TestConnectionReusePagination(t *testing.T) {
	a := controller.InspectSelection{Node: "node-a", Resource: "stl:one", Source: "central", OperationID: "op-one", Fence: 1}
	next := a
	next.Resource, next.OperationID = "stl:two", "op-two"
	b := controller.InspectSelection{Node: "node-b", Resource: "stl:peer", Source: "central", OperationID: "op-peer", Fence: 2}
	d := newPanelConnectionDraft(url.Values{"node_a": {a.Node}, "node_b": {b.Node}, "connectivity": {"existing"}, "reuse": {selectionJSON(next)}})
	type page = controller.BrowsePage[controller.InspectSelection]
	fail := false
	read := func(q controller.BrowseQuery) (page, error) {
		switch {
		case q.Node == a.Node && q.Cursor == "":
			return page{Items: []controller.InspectSelection{a}, NextCursor: "continue"}, nil
		case q.Node == a.Node && q.Cursor == "continue":
			if fail {
				return page{}, context.Canceled
			}
			return page{Items: []controller.InspectSelection{next}}, nil
		case q.Node == b.Node && q.Cursor == "":
			return page{Items: []controller.InspectSelection{b}}, nil
		default:
			t.Fatalf("unexpected reuse read: %+v", q)
			return page{}, nil
		}
	}
	if err := fillConnectionReuseChoices(d, read); err != nil || d.ReuseIncomplete || len(d.Choices) != 3 ||
		d.Choices[0].Selection != a || d.Choices[1].Selection != next || !d.Choices[1].Selected || d.Choices[1].Unobserved || d.Choices[2].Selection != b {
		t.Fatalf("complete reuse read: %+v, %v", d.Choices, err)
	}
	fail = true
	if err := fillConnectionReuseChoices(d, read); err != context.Canceled || !d.ReuseIncomplete || len(d.Choices) != 2 ||
		d.Choices[0].Selection != b || d.Choices[1].Selection != next || !d.Choices[1].Selected || !d.Choices[1].Unobserved {
		t.Fatalf("incomplete reuse read: %+v, %v", d.Choices, err)
	}
	tpl, err := newPanelTemplate()
	if err != nil {
		t.Fatal(err)
	}
	for _, human := range []bool{false, true} {
		v := panelPage{Page: "connection_new", Lang: "en", Human: human, CSRF: "fixture", Ops: &panelOperations{ConnectionDraft: d}}
		if human {
			v.HumanView = &panelHumanView{CanConnectionNew: true, Selected: &controller.HumanAccount{ID: "fixture"}}
		}
		var out bytes.Buffer
		if err := tpl.ExecuteTemplate(&out, "panel.html", v); err != nil {
			t.Fatal(err)
		}
		requirePanelText(t, out.Bytes(), panelText("en", "read_unavailable"))
		requirePanelText(t, out.Bytes(), panelText("en", "connection_reuse_unobserved"))
		requirePanelText(t, out.Bytes(), connectionBase(human)+"/preview")
		excludeConnectionText(t, out.Bytes(), a.OperationID)
		if got := reuseCheckedValues(t, out.Bytes()); len(got) != 1 || got[0] != selectionJSON(next) {
			t.Fatalf("human=%t checked choices: %v", human, got)
		}
	}
}

// Dedicated private PostgreSQL only; synthetic retained receipts, no Agent
// or native engine. Context cancellation simulates failed advisory inventory.
func TestOwnerReuseBackPreservationPostgres(t *testing.T) {
	dsn := os.Getenv("NODRIX_TEST_REUSE_PRESERVATION_DSN")
	if dsn == "" {
		t.Skip("requires dedicated private PostgreSQL reuse preservation fixture")
	}
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil || cfg.Database != "nodrix_stage_b_test_reuse_preservation" || !filepath.IsAbs(cfg.Host) || cfg.Password != "" {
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
	const epoch = "reuse-preservation-fixture"
	store, err := controller.Open(ctx, dsn, epoch)
	must(err)
	defer store.Close()
	nodes := []string{"reuse-node-a", "reuse-node-b"}
	for _, node := range nodes {
		secret := "synthetic-reuse-join-secret-" + node
		cert := protocol.Digest([]byte(node))
		must(store.Register(ctx, protocol.NodeRegistration{Node: node, CertificateSHA256: cert, JoinSHA256: protocol.Digest([]byte(secret)), ExpiresAt: time.Now().Add(time.Hour).Format(time.RFC3339)}))
		inv, err := store.Inventory(ctx, node)
		must(err)
		_, err = store.Join(ctx, cert, protocol.Join{Version: protocol.Version, Node: node, Epoch: epoch, WriterGeneration: inv.WriterGeneration, Secret: secret})
		must(err)
	}
	resource := protocol.Resource{Engine: "address", Instance: "reuse-fixture", Address: &protocol.LogicalAddress{IP: "192.0.2.1"}}
	retain := func(id string) controller.InspectSelection {
		t.Helper()
		must(store.Enqueue(ctx, protocol.Command{ID: id, Node: nodes[0], Action: "ensure", Resource: resource}, "fixture-owner"))
		inv, err := store.Inventory(ctx, nodes[0])
		must(err)
		poll, err := store.Poll(ctx, nodes[0], protocol.PollRequest{Version: protocol.Version, Node: nodes[0], Epoch: epoch, WriterGeneration: inv.WriterGeneration, ConfiguredAdapters: []string{"address"}})
		must(err)
		if len(poll.Commands) != 1 || poll.Commands[0].ID != id {
			t.Fatal("missing synthetic command")
		}
		receipt := protocol.NewReceipt(poll.Commands[0], "verified", "synthetic retained fixture")
		receipt.Observed = "present"
		must(store.AcceptReceipt(ctx, nodes[0], receipt))
		page, err := store.ListResources(ctx, controller.BrowseQuery{Node: nodes[0]})
		must(err)
		selections := controller.ConnectionSelectableMembers(page)
		if len(selections) != 1 || selections[0].OperationID != id {
			t.Fatal("missing exact retained selection", selections)
		}
		return selections[0]
	}
	original := retain("reuse-original")
	intercept := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Query().Get("inventory_failure") == "yes" {
				failed, stop := context.WithCancel(r.Context())
				stop()
				r = r.WithContext(failed)
			}
			next.ServeHTTP(w, r)
		})
	}
	client := openPanelTestClient(t, ctx, panelTestConfig(t, t.TempDir()), &backupManager{store: store, requestTimeout: 5 * time.Second}, "", intercept)
	client.login()
	values := connectionFixtureForm()
	values.Set("workflow_id", "reuse-back-review")
	values.Set("node_a", nodes[0])
	values.Set("node_b", nodes[1])
	values.Set("connectivity", "existing")
	values.Set("server_host", "192.0.2.11")
	values.Set("reuse", selectionJSON(original))
	reviewPage, _ := client.post("/connectivity/connections/preview?lang=en", values, 200)
	var review controller.CreationOwnerReview
	must(json.Unmarshal([]byte(opsValue(t, reviewPage, "prepared")), &review))
	if len(review.Plan.Stages) != 1 || len(review.Plan.Stages[0].Dependencies) != 1 || review.Plan.Stages[0].Dependencies[0] != original {
		t.Fatal("original review did not retain exact dependency")
	}
	back := reuseBackValues(t, reviewPage)
	if back.Get("edit_draft") != "yes" || back.Get("reuse") != selectionJSON(original) {
		t.Fatal("review back form lost selection")
	}
	checkEditable := func(page []byte, unobserved bool) {
		t.Helper()
		checked := reuseCheckedValues(t, page)
		if len(checked) != 1 || checked[0] != selectionJSON(original) {
			t.Fatal("original selection not checked and editable", checked)
		}
		if unobserved {
			requirePanelText(t, page, panelText("en", "connection_reuse_unobserved"))
		}
	}
	unavailable, _ := client.post("/connectivity/connections/preview?lang=en&inventory_failure=yes", back, 200)
	checkEditable(unavailable, true)
	requirePanelText(t, unavailable, panelText("en", "connection_advisory_incomplete"))
	back.Del("edit_draft")
	back["reuse"] = reuseCheckedValues(t, unavailable)
	failedPreview, _ := client.post("/connectivity/connections/preview?lang=en&inventory_failure=yes", back, 422)
	checkEditable(failedPreview, true)
	requirePanelText(t, failedPreview, panelText("en", "connection_advisory_incomplete"))
	requirePanelText(t, failedPreview, panelText("en", "read_unavailable"))
	revalidated, _ := client.post("/connectivity/connections/preview?lang=en", back, 200)
	var again controller.CreationOwnerReview
	must(json.Unmarshal([]byte(opsValue(t, revalidated, "prepared")), &again))
	if len(again.Plan.Stages) != 1 || len(again.Plan.Stages[0].Dependencies) != 1 || again.Plan.Stages[0].Dependencies[0] != original {
		t.Fatal("re-preview lost exact dependency after unavailable inventory")
	}
	current := retain("reuse-replacement")
	if current == original {
		t.Fatal("fixture did not change selection")
	}
	back = reuseBackValues(t, reviewPage)
	changed, _ := client.post("/connectivity/connections/preview?lang=en", back, 200)
	checkEditable(changed, true)
	requirePanelText(t, changed, html.EscapeString(selectionJSON(current)))
	back.Del("edit_draft")
	back["reuse"] = reuseCheckedValues(t, changed)
	rejected, _ := client.post("/connectivity/connections/preview?lang=en", back, 422)
	checkEditable(rejected, true)
	requirePanelText(t, rejected, "stage.dependency.changed")
	excludeConnectionText(t, rejected, `name="prepared"`)
}
