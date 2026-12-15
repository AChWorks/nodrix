package main

import (
	"bytes"
	"context"
	"html"
	"net/url"
	"regexp"
	"testing"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/protocol"
)

func humanFixtureSelection(t *testing.T, ctx context.Context, store *controller.Store, node string) controller.InspectSelection {
	t.Helper()
	page, err := store.ListResources(ctx, controller.BrowseQuery{Node: node, Search: "visible-one"})
	if err != nil || len(page.Items) != 1 || page.Items[0].CentralDesired == nil {
		t.Fatal("missing retained catalog fixture", err)
	}
	row := page.Items[0]
	return controller.InspectSelection{Node: row.Node, Resource: row.Resource, Source: "central", OperationID: row.CentralDesired.OperationID, Fence: row.Fence, Epoch: page.Epoch, WriterGeneration: page.WriterGeneration}
}

func populateHumanConnections(t *testing.T, ctx context.Context, store *controller.Store) {
	t.Helper()
	var members []controller.InspectSelection
	for _, suffix := range []string{"a", "b"} {
		sel := humanFixtureSelection(t, ctx, store, "fixture-node-"+suffix)
		members = append(members, sel)
		for _, name := range []string{"one", "two"} {
			id := "fixture-conn-" + suffix + "-" + name
			change := controller.ConnectionChange{ID: id, CatalogEdit: controller.CatalogEdit{WriterGeneration: sel.WriterGeneration}, ConnectionDocument: controller.ConnectionDocument{Name: id, Members: []controller.InspectSelection{sel}}}
			if name == "one" {
				change.Name = id + " original"
			}
			_, err := store.SaveConnection(ctx, change, "fixture-owner")
			if err != nil {
				t.Fatal("seed connection", err)
			}
			if name == "one" {
				change.Name, change.ExpectedRevision = id, 1
				_, err = store.SaveConnection(ctx, change, "fixture-owner")
				if err != nil {
					t.Fatal("seed connection revision", err)
				}
			}
		}
	}
	_, err := store.SaveConnection(ctx, controller.ConnectionChange{ID: "fixture-conn-cross", CatalogEdit: controller.CatalogEdit{WriterGeneration: members[0].WriterGeneration}, ConnectionDocument: controller.ConnectionDocument{Name: "fixture-conn-cross", Members: members}}, "fixture-owner")
	if err != nil {
		t.Fatal("seed multi-participant connection", err)
	}
}

func appendHumanConnectionGrants(form url.Values, node string) {
	for _, op := range []string{"connections", "connection_detail"} {
		addHumanServiceGrant(form, op, node, "address:visible-one")
	}
}

func excludeConnectionText(t *testing.T, raw []byte, unwanted ...string) {
	t.Helper()
	for _, value := range unwanted {
		if bytes.Contains(raw, []byte(value)) {
			t.Fatalf("unexpected connection view content %q", value)
		}
	}
}

func testHumanConnectionCatalog(t *testing.T, owner, a, b *panelTestClient) string {
	t.Helper()
	const base = "/human/connections"
	ownerDetail := owner.get("/connectivity/connections/group/fixture-conn-a-one?lang=en", 200)
	requirePanelText(t, ownerDetail, `action="/connectivity/inspect"`)
	requirePanelText(t, ownerDetail, `action="/connectivity/connections/group/save"`)
	first := a.get(base+"?lang=en&limit=1&q=fixture-conn", 200)
	requirePanelText(t, first, "fixture-conn-a-one")
	excludeConnectionText(t, first, "fixture-conn-a-two", "fixture-conn-b-", "fixture-conn-cross", "/connectivity/connections/new")
	m := regexp.MustCompile(`href="(\?[^"]*cursor=[^"]*)"`).FindSubmatch(first)
	if len(m) != 2 {
		t.Fatal("missing scoped connection continuation")
	}
	cursor := html.UnescapeString(string(m[1]))
	second := a.get(base+cursor, 200)
	requirePanelText(t, second, "fixture-conn-a-two")
	excludeConnectionText(t, second, "fixture-conn-a-one", "fixture-conn-b-", "fixture-conn-cross")
	b.get(base+cursor, 400)
	a.get(base+"?node=fixture-node-b", 403)
	a.get(base+"/group/fixture-conn-b-one", 403)
	a.get(base+"/group/fixture-conn-cross", 403)
	a.get("/connectivity/connections/group/fixture-conn-a-one", 403)
	for _, lang := range []string{"en", "fa"} {
		raw := a.get(base+"/group/fixture-conn-a-one?lang="+lang, 200)
		requirePanelText(t, raw, "fixture-conn-a-one")
		requirePanelText(t, raw, "address:visible-one")
		requirePanelText(t, raw, "2 / 2")
		excludeConnectionText(t, raw, "fixture-node-b", "fixture-conn-a-one original", `method="post" action="/connectivity/`, "/operations/new")
		raw = a.get(base+"/group/fixture-conn-a-one?revision=1&lang="+lang, 200)
		requirePanelText(t, raw, "fixture-conn-a-one original")
		requirePanelText(t, raw, "1 / 2")
		requirePanelText(t, raw, `href="/human/connections/group/fixture-conn-a-one?revision=1"`)
		excludeConnectionText(t, raw, "fixture-node-b", "/connectivity/connections/group/save", "/connectivity/inspect")
	}
	// Node detail reuses the exact connection reader, independently of
	// the preview. An unrelated or unauthorized selection exposes no member.
	node := "/human/nodes/fixture-node-a?lang=en&connection_kind=group&connection_id="
	selected := a.get(node+"fixture-conn-a-one", 200)
	requirePanelText(t, selected, "node-connection-evidence")
	requirePanelText(t, selected, `data-connection-member`)
	requirePanelText(t, selected, "address:visible-one")
	excludeConnectionText(t, selected, "fixture-conn-b-one", "fixture-conn-cross", `action="/connectivity/inspect"`)
	denied := a.get(node+"fixture-conn-b-one", 200)
	requirePanelText(t, denied, panelText("en", "node_selected_evidence_unavailable"))
	// Locale links retain the caller-supplied URL selection, which is not
	// catalog disclosure. Assert the rendered evidence/name, not URL echo.
	excludeConnectionText(t, denied, `data-connection-member`, `>fixture-conn-b-one</bdi>`)
	t.Log("HUMAN_SCOPED_CONNECTION_CATALOG_PASS")
	return cursor
}

// A retained synthetic review and queued address records in the private
// fixture, with no Agent, worker, external endpoint or native execution.
// Web reads must not advance this plan or change the preexisting queue.
func populateHumanWorkflowStatus(t *testing.T, ctx context.Context, store *controller.Store) {
	t.Helper()
	var cmds []protocol.Command
	for _, suffix := range []string{"a", "b"} {
		cmd, err := store.PreviewOperation(ctx, protocol.Command{ID: "fixture-reviewed-job-" + suffix, Node: "fixture-node-" + suffix, Action: "ensure", Resource: protocol.Resource{Engine: "address", Instance: "fixture-reviewed", Address: &protocol.LogicalAddress{IP: "192.0.2.81"}}}, "fixture-owner")
		if err != nil {
			t.Fatal("prepare synthetic workflow record", err)
		}
		cmds = append(cmds, cmd)
	}
	plan, err := store.ConfirmCreationPlan(ctx, controller.CreationPlanSubmission{WorkflowID: "fixture-reviewed-connection", Pair: &controller.CreationPair{NodeA: "fixture-node-a", NodeB: "fixture-node-b"}, Stages: []controller.CreationPlannedStage{{ID: "fixture-reviewed-stage", Commands: cmds}}}, "fixture-owner", func(context.Context, controller.CreationPlannedStage) error { return nil })
	if err != nil || plan.Revision != 1 {
		t.Fatal("seed retained workflow fixture", err)
	}
}

func testHumanWorkflowStatus(t *testing.T, ctx context.Context, store *controller.Store, scoped, full, historyOnly, detailOnly *panelTestClient) {
	t.Helper()
	const base = "/human/connections"
	const path = base + "/workflow/fixture-reviewed-connection"
	scoped.get(path, 403)
	scoped.get(base+"/workflow/fixture-missing", 403)
	list := full.get(base+"?lang=en", 200)
	requirePanelText(t, list, "fixture-reviewed-connection")
	excludeConnectionText(t, list, "fixture-conn-a-one", "fixture-conn-cross")
	for _, lang := range []string{"en", "fa"} {
		raw := full.get(path+"?lang="+lang, 200)
		requirePanelText(t, raw, "fixture-reviewed-stage")
		requirePanelText(t, raw, "fixture-reviewed-job-a")
		requirePanelText(t, raw, "fixture-reviewed-job-b")
		requirePanelText(t, raw, "fixture-node-a")
		requirePanelText(t, raw, "fixture-node-b")
		excludeConnectionText(t, raw, "192.0.2.81", "/connectivity/inspect", "/connectivity/connections/correction", "/operations/new")
	}
	historyOnly.get(base, 403)
	raw := historyOnly.get(path+"?lang=en", 200)
	requirePanelText(t, raw, "fixture-reviewed-stage")
	requirePanelText(t, raw, "Read unavailable; no complete result was observed.")
	excludeConnectionText(t, raw, "Native runtime", "192.0.2.81", "/connectivity/connections/correction", "/operations/fixture-reviewed-job")
	detailOnly.get(base, 403)
	raw = detailOnly.get(path+"?lang=en", 200)
	requirePanelText(t, raw, "Native runtime")
	requirePanelText(t, raw, "Read unavailable; no complete result was observed.")
	excludeConnectionText(t, raw, "fixture-reviewed-stage", "fixture-reviewed-job-a", "192.0.2.81", "/connectivity/inspect")
	verifyHumanWorkflowUnchanged(t, ctx, store, 8)
	t.Log("HUMAN_INDEPENDENT_CONNECTION_HISTORY_PASS")
}

func verifyHumanWorkflowUnchanged(t *testing.T, ctx context.Context, store *controller.Store, expectedJobs int) {
	t.Helper()
	view, err := store.ReadCreationPlan(ctx, "fixture-reviewed-connection")
	if err != nil || view.Plan.Revision != 1 || view.History.Revision != 1 || len(view.History.Stages) != 1 || len(view.History.Stages[0].Children) != 2 {
		t.Fatal("workflow read changed retained plan", err)
	}
	for _, child := range view.History.Stages[0].Children {
		if child.Job == nil || child.Job.State != "queued" {
			t.Fatal("workflow read changed admitted job")
		}
	}
	jobs, err := store.ListJobs(ctx, controller.BrowseQuery{Limit: 25})
	if err != nil || len(jobs.Items) != expectedJobs {
		t.Fatal("workflow view changed queue", err, len(jobs.Items))
	}
}
