package main

import (
	"bytes"
	"context"
	"html"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/protocol"
)

func TestMonitoringCatalogQuery(t *testing.T) {
	for _, raw := range []string{"view=connections", "view=connections&kind=group&id=group-1", "view=paths&node=fixture-node&q=run", "view=services&id=service-1", "view=engines&engine=frp", "view=incidents&node=fixture-node"} {
		var ops panelOperations
		handled, err := monitoringCatalogQuery(httptest.NewRequest("GET", "/monitoring?"+raw, nil), &ops)
		if !handled || err != nil {
			t.Fatalf("%s: %v", raw, err)
		}
	}
	for _, raw := range []string{"view=connections&id=x", "view=connections&kind=bad&id=x", "view=connections&kind=group", "view=services&id=x&id=y", "view=services&kind=group&id=x", "view=paths&view=connections", "view=services&node=x&resource=stl:y", "view=unknown", "view=engines&engine=address", "view=engines&id=x", "view=incidents&domain=bad", "view=incidents&view=engines"} {
		var ops panelOperations
		if handled, err := monitoringCatalogQuery(httptest.NewRequest("GET", "/monitoring?"+raw, nil), &ops); !handled || err == nil {
			t.Fatal("accepted invalid query", raw)
		}
	}
	var ops panelOperations
	if handled, err := monitoringCatalogQuery(httptest.NewRequest("GET", "/monitoring?view=nodes&node=x", nil), &ops); handled || err != nil {
		t.Fatal("node route diverted")
	}
}

// Reuse the existing private, real PostgreSQL Owner/Human fixture.
// These are retained synthetic records, not field measurements.
func testHumanMonitoringCatalog(t *testing.T, owner, a, b *panelTestClient) {
	t.Helper()
	const base = "/human/monitoring"
	for _, lang := range []string{"en", "fa"} {
		first := a.get(base+"?view=connections&limit=1&q=fixture-conn&lang="+lang, 200)
		requirePanelText(t, first, "data-monitoring-connections")
		requirePanelText(t, first, "fixture-conn-a-one")
		excludeConnectionText(t, first, "fixture-conn-b-", "fixture-conn-cross", "fixture-conn-a-two")
		m := regexp.MustCompile(`href="(\?[^"]*cursor=[^"]*)"`).FindSubmatch(first)
		if len(m) != 2 {
			t.Fatal("missing monitoring cursor")
		}
		cursor := html.UnescapeString(string(m[1]))
		requirePanelText(t, a.get(base+cursor, 200), "fixture-conn-a-two")
		b.get(base+cursor, 400)
		raw := a.get(base+"?view=connections&kind=group&id=fixture-conn-a-one&lang="+lang, 200)
		requirePanelText(t, raw, "data-connection-member")
		requirePanelText(t, raw, "address:visible-one")
		excludeConnectionText(t, raw, "fixture-node-b", `action="/human/connections/group/save"`, `action="/connectivity/inspect"`)
		a.get(base+"?view=connections&kind=group&id=fixture-conn-cross", 403)
		a.get(base+"?view=connections&kind=group&id=fixture-conn-b-one", 403)
		raw = a.get(base+"?view=services&lang="+lang, 200)
		requirePanelText(t, raw, "data-monitoring-services")
		requirePanelText(t, raw, "fixture-service-a-one")
		excludeConnectionText(t, raw, "fixture-service-b-", "fixture-service-cross")
		raw = a.get(base+"?view=services&id=fixture-service-a-one&lang="+lang, 200)
		requirePanelText(t, raw, "address:visible-one")
		requirePanelText(t, raw, panelText(lang, "monitoring_no_service_measurement"))
		excludeConnectionText(t, raw, "fixture-node-b", `action="/human/services/save"`)
		a.get(base+"?view=services&id=fixture-service-cross", 403)
	}
	for _, url := range []string{"/monitoring?view=connections", "/monitoring?view=connections&kind=group&id=fixture-conn-cross", "/monitoring?view=services", "/monitoring?view=services&id=fixture-service-cross"} {
		owner.get(url, 200)
	}
	t.Log("MONITORING_LOGICAL_CATALOG_SCOPE_PASS")
}

func testMonitoringExactAndPath(t *testing.T, ctx context.Context, store *controller.Store, owner *panelTestClient, create func(string, [][3]string) *panelTestClient) {
	t.Helper()
	run := protocol.PathRun{ID: "monitoring-path", PlanID: "monitoring-plan", Revision: 1, WindowSeconds: 10, Directions: []protocol.PathDirection{{Direction: "a_to_b", Sender: protocol.PathEndpoint{Node: "fixture-node-a", Address: "192.0.2.1"}, Receiver: protocol.PathEndpoint{Node: "fixture-node-b", Address: "192.0.2.2"}, Port: 12345, Protocol: "tcp", DurationSeconds: 1, Streams: 1}}}
	if err := store.EnqueuePathRun(ctx, run, "fixture-owner"); err != nil {
		t.Fatal(err)
	}
	exact := create("operator-monitor-exact", [][3]string{{"connection_detail", "fixture-node-a", "address:visible-one"}})
	const base = "/human/monitoring"
	raw := exact.get(base+"?view=connections", 200)
	requirePanelText(t, raw, "List not available")
	excludeConnectionText(t, raw, "fixture-conn-a-one")
	requirePanelText(t, exact.get(base+"?view=connections&kind=group&id=fixture-conn-a-one", 200), "data-connection-member")
	exact.get(base+"?view=connections&kind=group&id=fixture-conn-cross", 403)
	full := create("operator-monitor-path", [][3]string{{"path_runs", "*", "*"}, {"path_run", "*", "*"}})
	limited := create("operator-monitor-path-one", [][3]string{{"path_run", "fixture-node-a", "*"}})
	for _, p := range []*panelTestClient{owner, full} {
		prefix := base
		if p == owner {
			prefix = "/monitoring"
		}
		requirePanelText(t, p.get(prefix+"?view=paths&q=monitoring-path", 200), "monitoring-path")
		raw = p.get(prefix+"?view=paths&id=monitoring-path", 200)
		requirePanelText(t, raw, "monitoring-path")
		requirePanelText(t, raw, "monitoring-plan")
		if bytes.Contains(raw, []byte("0.000 bit/s")) {
			t.Fatal("unmeasured path displayed as zero")
		}
	}
	limited.get(base+"?view=paths&id=monitoring-path", 403)
	t.Log("MONITORING_EXACT_AND_PATH_SCOPE_PASS")
}

func TestMonitoringCatalogPresentation(t *testing.T) {
	tpl, err := newPanelTemplate()
	if err != nil {
		t.Fatal(err)
	}
	for _, lang := range []string{"en", "fa"} {
		for _, name := range []string{"monitoring_connections", "monitoring_services", "monitoring_paths", "monitoring_service_detail", "monitoring_connection_detail", "monitoring_path_detail", "overview"} {
			v := panelPresentationFixture(lang, name)
			var b bytes.Buffer
			if err = tpl.ExecuteTemplate(&b, "panel.html", v); err != nil {
				t.Fatalf("%s/%s: %v", name, lang, err)
			}
			if name == "monitoring_path_detail" && (!strings.Contains(b.String(), `name="compare"`) || !strings.Contains(b.String(), `name="dependency"`) || !strings.Contains(b.String(), `name="source"`) || strings.Contains(b.String(), "Fixture service")) {
				t.Fatal("path comparison must preserve scope without unrelated service details")
			}
			if name == "overview" && !strings.Contains(b.String(), "data-overview-capacity") {
				t.Fatal("missing populated Overview fixture")
			}
		}
	}
}

func TestMonitoringConnectionScope(t *testing.T) {
	tpl, err := newPanelTemplate()
	if err != nil {
		t.Fatal(err)
	}
	v := panelPresentationFixture("en", "monitoring_connections")
	row := &v.Ops.Connections[0]
	row.Kind = "workflow"
	row.Checks = []controller.ConnectionCheck{{Node: "fixture-node", ID: "fixture-application-check", Kind: "http", State: "delivery_stale", ObservedAt: v.Ops.Overview.AsOf}}
	render := func() string {
		t.Helper()
		var b bytes.Buffer
		if err := tpl.ExecuteTemplate(&b, "monitoring_catalog", v); err != nil {
			t.Fatal(err)
		}
		return b.String()
	}
	if got := render(); !strings.Contains(got, "fixture-application-check") || !strings.Contains(got, "delivery_stale") || !strings.Contains(got, "kind=workflow") {
		t.Fatal("missing owner check, freshness or evidence link")
	}
	v.Human = true
	v.HumanView = panelPresentationFixture("en", "human_monitoring_fleet").HumanView
	if got := render(); strings.Contains(got, "fixture-application-check") || strings.Contains(got, "kind=workflow") || strings.Contains(got, "/workflow/fixture-connection") {
		t.Fatal("list-only user offered a check or a detail URL")
	}
	row.ManageAllowed = true
	if got := render(); !strings.Contains(got, connectionLink(true, row.Kind, row.ID)) || strings.Contains(got, "kind=workflow") {
		t.Fatal("status-only user needs the grant-aware workflow route")
	}
}
