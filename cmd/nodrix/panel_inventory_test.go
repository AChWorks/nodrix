package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
)

func TestInventoryScopeBeforeWindow(t *testing.T) {
	v := panelPage{Lang: "en"}
	q, err := inventoryQuery(httptest.NewRequest("GET", "/nodes?rows=30&sort=name&group=fixture&page=2", nil), &v, "nodes")
	if err != nil || q.Limit != 100 || q.Group != "fixture" || v.Inventory.Step != 30 {
		t.Fatalf("initial query %#v %v", q, err)
	}
	var calls int
	read := func(_ context.Context, q controller.BrowseQuery) (controller.BrowsePage[protocol.NodeInventory], error) {
		var page controller.BrowsePage[protocol.NodeInventory]
		if q.Group != "fixture" || calls > 0 && q.Cursor != fmt.Sprint(calls) {
			t.Fatalf("lost query scope %#v", q)
		}
		for i := calls * 100; i < min((calls+1)*100, 213); i++ {
			page.Items = append(page.Items, protocol.NodeInventory{Node: fmt.Sprintf("node-%d", 213-i)})
		}
		calls++
		if calls < 3 {
			page.NextCursor = fmt.Sprint(calls)
		}
		return page, nil
	}
	page, fail, err := readInventory(context.Background(), nil, panelSession{}, v.Inventory, "nodes", q, read)
	if err != nil || fail != nil || calls != 3 {
		t.Fatalf("cursor traversal %d %v %v", calls, err, fail)
	}
	rows := v.nodeInventoryWindow(page.Items)
	x := v.Inventory
	if len(rows) != 100 || rows[0].Node != "node-101" || rows[99].Node != "node-200" || x.Total != 213 || x.Start != 100 {
		t.Fatalf("global numeric sort or window failed: %d %#v", len(rows), x)
	}
	if x.Next != "?group=fixture&page=3&rows=30&sort=name" || x.Previous != "?group=fixture&page=1&rows=30&sort=name" || x.SortLink("name") != "?group=fixture&rows=30&sort=-name" {
		t.Fatalf("links lost scope %#v", x)
	}
	x.Page = 999
	if last := v.nodeInventoryWindow(page.Items); len(last) != 13 || x.Next != "" {
		t.Fatalf("last page %d %#v", len(last), x)
	}
	calls = 0
	stop := errors.New("invalid continuation")
	partial, _, err := readInventory(context.Background(), nil, panelSession{}, x, "nodes", q, func(ctx context.Context, q controller.BrowseQuery) (controller.BrowsePage[protocol.NodeInventory], error) {
		if q.Cursor != "" {
			return controller.BrowsePage[protocol.NodeInventory]{}, stop
		}
		return read(ctx, q)
	})
	if !errors.Is(err, stop) || len(partial.Items) != 0 {
		t.Fatalf("partial result after failed continuation %v", err)
	}
	for _, invalid := range []string{"rows=0", "rows=100&rows=50", "page=0", "sort=key", "sort=-", "filter=ready", "view=discovery", "sort=name&sort=name", "q=ok&bogus=1"} {
		if _, e := inventoryQuery(httptest.NewRequest("GET", "/nodes?"+invalid, nil), &v, "nodes"); e == nil {
			t.Fatalf("accepted invalid query %s", invalid)
		}
	}
	q, err = inventoryQuery(httptest.NewRequest("GET", "/nodes?limit=1", nil), &v, "nodes")
	if err != nil || q.Limit != 1 || !v.Inventory.nativePage {
		t.Fatalf("explicit native query lost %#v %v", q, err)
	}
}

func TestInventoryEvidenceOrderAndUnknown(t *testing.T) {
	fresh := func(f float64, recent string) *controller.NodeFleetEntry {
		return &controller.NodeFleetEntry{CPU: &controller.NodeFleetCPU{NodeFleetObservation: controller.NodeFleetObservation{Selection: controller.RetainedSelection{State: "unique_retained"}, Source: &evidence.SourceFreshness{State: recent}, Receipt: &evidence.ReceiptFreshness{State: "recent"}}, Fraction: &f}}
	}
	v := panelPage{Lang: "fa", Inventory: &panelInventory{Sort: "-cpu"}, NodeFleet: &controller.NodeFleetSnapshot{Nodes: map[string]*controller.NodeFleetEntry{
		"hot": fresh(.8, "recent"), "idle": fresh(0, "recent"), "old": fresh(.99, "stale"),
	}}}
	nodes := []protocol.NodeInventory{{Node: "missing"}, {Node: "idle"}, {Node: "old"}, {Node: "hot"}}
	// An old sample must not count as either a measured node or a match.
	v.summarizeNodes(nodes)
	if x := v.Inventory; x.Measured != 2 || x.Hot != 1 || x.Candidates != len(nodes) {
		t.Fatalf("unexpected load summary: %#v", x)
	}
	rows := v.nodeInventoryWindow(nodes)
	if rows[0].Node != "hot" || rows[1].Node != "idle" {
		t.Fatal("stale or missing CPU counted as a reading", rows)
	}
	v.Inventory.Filter = "load"
	if got := v.nodeInventoryWindow(nodes); len(got) != 1 || got[0].Node != "hot" {
		t.Fatal("load filter included unavailable readings", got)
	}
}

func TestInventoryFacetsBeforeFilterAndWindow(t *testing.T) {
	v := panelPage{Lang: "en", Inventory: &panelInventory{Page: 1, Step: 10, values: url.Values{"group": {"current"}, "sort": {"name"}, "page": {"2"}}}}
	nodes := make([]protocol.NodeInventory, inventoryPageSize+1)
	nodes[0].Metadata = &protocol.NodeMetadata{Groups: []string{"current"}}
	nodes[inventoryPageSize].Metadata = &protocol.NodeMetadata{Groups: []string{"z", "a", "current"}}
	v.summarizeNodes(nodes)
	if x := v.Inventory; !slices.Equal(x.Groups, []string{"a", "current", "z"}) || x.Link("group", "a") != "?group=a&sort=name" {
		t.Fatalf("missing or unscoped group facet: %#v", x)
	}
	v.summarizeNodes(nil)
	if !slices.Equal(v.Inventory.Groups, []string{"current"}) || v.Inventory.Candidates != 0 {
		t.Fatal("cannot remove group filter from empty results")
	}
	v.Inventory = &panelInventory{Page: 1, Step: 10, Filter: "engine-stl"}
	var links []controller.ConnectionSummary
	for i := 0; i < inventoryPageSize; i++ {
		links = append(links, controller.ConnectionSummary{ID: fmt.Sprintf("gateway-%d", i), Engines: []string{"frp"}})
	}
	links = append(links, controller.ConnectionSummary{ID: "gateway-dual", Engines: []string{"backhaul", "backhaul", "stl"}}, controller.ConnectionSummary{ID: "other", Engines: []string{"stl"}})
	result := v.tunnelInventoryWindow(links, "gateway")
	if len(result) != 1 || result[0].ID != "gateway-dual" || !slices.Equal(v.Inventory.Engines, []inventoryEngine{{"backhaul", 1}, {"frp", inventoryPageSize}, {"stl", 1}}) {
		t.Fatalf("engine counts used window, duplicates or extra results: %+v", v.Inventory.Engines)
	}
}

func TestInventoryBilingualNodeLabels(t *testing.T) {
	node := protocol.NodeInventory{Node: "opaque-id", Metadata: &protocol.NodeMetadata{Labels: map[string]string{"country_code": "de", "location": "Berlin, Germany", "name": "Gateway"}}}
	for _, lang := range []string{"en", "fa"} {
		v := panelPage{Lang: lang, Inventory: &panelInventory{labels: map[string]protocol.NodeInventory{node.Node: node}}}
		place := v.NodePlace(node)
		if place.Code != "DE" || place.Flag != "🇩🇪" || !strings.HasPrefix(place.Location, "Berlin · ") || !strings.HasSuffix(place.Location, map[string]string{"en": "Germany", "fa": "آلمان"}[lang]) {
			t.Fatalf("%s location %+v", lang, place)
		}
		if got := v.NodePlace(protocol.NodeInventory{Node: "192.0.2.8"}); got.Flag != "" || got.Location != panelText(lang, "nx_place_unknown") {
			t.Fatalf("inferred place %+v", got)
		}
		overview := panelPresentationFixture(lang, "overview")
		overview.Ops.MonitoringOverview.Fleet.Nodes.Items = []protocol.NodeInventory{node, {Node: "unknown"}}
		terms := overview.OverviewNodeTerms()
		for _, want := range []string{"DE", "Germany", "آلمان"} {
			if !strings.Contains(terms[node.Node], want) || terms["unknown"] != "" {
				t.Fatalf("incorrect country alias %q", want)
			}
		}
		overview.Human = true
		if len(overview.OverviewNodeTerms()) != 0 {
			t.Fatal("owner overview labels exposed to a human session")
		}
		row := controller.ConnectionSummary{ID: "tunnel-1", Nodes: []string{node.Node}, Engines: []string{"frp"}}
		for _, query := range []string{"germany", "آلمان", "berlin", "gateway", "opaque-id", "frp"} {
			if !v.matchesTunnel(row, query, "") {
				t.Fatalf("missing tunnel match %q", query)
			}
		}
		v.Inventory.labels = nil
		if v.matchesTunnel(row, "gateway", "") || v.matchesTunnel(row, "آلمان", "") || !v.matchesTunnel(row, "opaque-id", "") {
			t.Fatal("restricted search used hidden metadata")
		}
	}
	draft, err := readNodeMetadataForm(url.Values{"expected_revision": {"1"}, "display_country_code": {"DE"}, "display_location": {"Berlin"}, "label_key": {"country_code"}, "label_value": {"other"}})
	if err != nil || draft.Editor().Country != "DE" || len(draft.Editor().Extra) != 1 {
		t.Fatal("lost editable labels", err)
	}
	if _, err := parseNodeMetadataDraft(draft, "opaque-id"); err == nil {
		t.Fatal("duplicate key silently overwrote a retained label")
	}
}

func TestInventoryEndpointPermissionAndNoScript(t *testing.T) {
	tpl, err := newPanelTemplate()
	if err != nil {
		t.Fatal(err)
	}
	binding := func(node string, ids ...string) controller.ServiceBinding {
		return controller.ServiceBinding{ServiceBindingSelection: controller.ServiceBindingSelection{Selection: controller.InspectSelection{Node: node}, Endpoints: ids}}
	}
	svc := controller.ServiceSummary{ID: "svc", Name: "Fixture service", Endpoints: 2, Detail: &controller.ServiceSummaryDetail{
		Endpoints: []controller.ServiceEndpoint{{ID: "edge", Role: "ingress", Address: "192.0.2.22", Port: 4321, Protocol: "tcp"}, {ID: "private", Role: "destination", Address: "192.0.2.23", Port: 443, Protocol: "tcp"}},
		Bindings:  []controller.ServiceBinding{binding("edge-only", "edge"), binding("shared"), binding("shared", "edge"), binding("dest-only", "private")},
	}}
	for _, lang := range []string{"en", "fa"} {
		v := panelPage{Page: "services", Lang: lang, Human: true, HumanView: &panelHumanView{CanServices: true, Selected: &controller.HumanAccount{}}, Ops: &panelOperations{ReadComplete: true}, Inventory: &panelInventory{View: "endpoints"}}
		for _, allowed := range []bool{false, true} {
			svc.CanDetail = allowed
			v.Ops.Services = []controller.ServiceSummary{svc}
			// Summary counts must never be derived from detail-only data.
			if got := v.ServiceTotals(); got.Endpoints != 2 || got.Bindings != 0 {
				t.Fatalf("unexpected service summary: %+v", got)
			}
			var b bytes.Buffer
			if err := tpl.ExecuteTemplate(&b, "service_list", v); err != nil {
				t.Fatal(err)
			}
			raw := b.String()
			for _, detail := range []string{"192.0.2.22:4321", "edge-only", "dest-only", "shared", "/human/services/edit?"} {
				if strings.Contains(raw, detail) != allowed {
					t.Fatalf("%s service detail=%v field=%q", lang, allowed, detail)
				}
			}
			if strings.Contains(raw, "/human/monitoring") || strings.Contains(raw, "/human/nodes/") {
				t.Fatal("ungranted action exposed")
			}
			if allowed && !slices.Equal(v.EndpointNodes(svc, "edge"), []string{"edge-only", "shared"}) {
				t.Fatal("service-wide or endpoint binding lost")
			}
		}
		v = panelPresentationFixture(lang, "nodes")
		v.Inventory = &panelInventory{Page: 1, Step: 10, Next: "?page=2", Total: 137}
		for i := len(v.Ops.Nodes); i < 100; i++ {
			v.Ops.Nodes = append(v.Ops.Nodes, protocol.NodeInventory{Node: fmt.Sprintf("extra-%03d", i)})
		}
		var b bytes.Buffer
		if err := tpl.ExecuteTemplate(&b, "panel.html", v); err != nil {
			t.Fatal(err)
		}
		if strings.Count(b.String(), "<tr data-inventory-row>") != 100 || !strings.Contains(b.String(), `href="?page=2"`) || !strings.Contains(b.String(), "hidden data-inventory-step") || !strings.Contains(b.String(), "extra-099") {
			t.Fatal("native page, navigation or script-free controls missing")
		}
	}
}

func TestInventoryEnrollmentHistoryInvitation(t *testing.T) {
	p := panel{cfg: panelConfig{State: t.TempDir()}}
	id := strings.Repeat("a", 32)
	dir := p.independentDir(id)
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	item := enrollmentHistoryItem{independentSelectionLink: independentSelectionLink{ID: id, Node: "fixture-node", Mode: "command"}}
	if !p.observeEnrollmentHistory(context.Background(), &item) || item.State != "nx_enrollment_unclaimed" {
		t.Fatal("absent response should not imply registration")
	}
	item.Expiry = "2001-01-01T00:00:00Z"
	if !p.observeEnrollmentHistory(context.Background(), &item) || item.State != "pending_expired" {
		t.Fatal("expired invitation reported live")
	}
	if err := os.WriteFile(filepath.Join(dir, "cancelled"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if !p.observeEnrollmentHistory(context.Background(), &item) || item.State != "onboarding_cancelled" || !item.Cancelled {
		t.Fatal("cancelled invitation reported as registration")
	}
	var view panelOnboardingView
	p.fillEnrollmentHistory(context.Background(), &view)
	if !view.HistoryPartial || len(view.History) != 0 {
		t.Fatal("unreadable selection presented as complete")
	}
}

func TestNodeInventoryRegionalPingScope(t *testing.T) {
	tpl, err := newPanelTemplate()
	if err != nil {
		t.Fatal(err)
	}
	render := func(v panelPage) string {
		t.Helper()
		var b bytes.Buffer
		if err := tpl.ExecuteTemplate(&b, "panel.html", v); err != nil {
			t.Fatal(err)
		}
		return b.String()
	}
	for _, lang := range []string{"en", "fa"} {
		v := panelPresentationFixture(lang, "nodes")
		targets := v.Ops.Automatic.Targets
		targets[2].Node = targets[0].Node
		targets[2].Report.Freshness = "stale"
		targets[2].Report.Iran = "observed"
		v.Ops.Nodes = v.nodeInventoryWindow(v.Ops.Nodes)
		raw := render(v)
		for _, s := range []string{`data-signal="mixed"`, `data-signal="unconfirmed"`, `data-signal="stale"`,
			`/monitoring?view=observers&amp;method=ping&amp;q=192.0.2.11`, `&amp;q=192.0.2.12`, panelText(lang, "nx_node_ping")} {
			if !strings.Contains(raw, s) {
				t.Errorf("%s missing %s", lang, s)
			}
		}
		if strings.Contains(raw, `&amp;q=192.0.2.13`) || strings.Contains(raw, `&amp;q=2001`) || strings.Contains(raw, `data-signal="observed"`) {
			t.Fatal("an unrelated, stale or service result was promoted to a node observation")
		}
		// Empty search results skip the optional read. Only a failed read
		// with actual candidates warrants the warning.
		v.Inventory.Region = "iran-mixed"
		v.Ops.Automatic = nil
		v.nodeInventoryWindow(v.Ops.Nodes)
		if !strings.Contains(render(v), panelText(lang, "nx_ping_unknown")) {
			t.Error("missing read warning")
		}
		v.Inventory.Candidates = 0
		v.Ops.Nodes = nil
		if strings.Contains(render(v), panelText(lang, "nx_ping_unknown")) {
			t.Error("empty search reported as source failure")
		}
		for _, scope := range []string{"human_nodes", "inventory_paths", "nodes"} {
			other := panelPresentationFixture(lang, scope)
			if scope == "human_nodes" && other.Ops != nil {
				other.Ops.Automatic = v.Ops.Automatic
			}
			if scope == "nodes" {
				other.Ops.Automatic = nil
				other.Ops.Nodes = other.nodeInventoryWindow(other.Ops.Nodes)
			}
			if body := render(other); strings.Contains(body, `class="nx-regions"`) || strings.Contains(body, `&amp;method=ping`) {
				t.Errorf("%s: unexpected owner ping column", scope)
			}
		}
	}
}

func TestRegionalInventoryOrderAndScope(t *testing.T) {
	at, _ := inventoryPresentationFixture()
	zero, slow := 0.0, 12.345
	for _, lang := range []string{"en", "fa"} {
		v := panelPresentationFixture(lang, "nodes")
		a := v.Ops.Automatic
		x, y := a.Targets[0], a.Targets[2]
		x.Report.Other = "observed"
		y.Report.Iran, y.Report.Other = "observed", "mixed"
		y.Report.Observations = []evidence.ExternalObservation{{ID: "ir-a", Location: evidence.ProbeLocation{Country: "ir"}, Outcome: "observed", LatencyMS: &zero}, {ID: "other-b", Location: evidence.ProbeLocation{Country: "de"}, Outcome: "observed", LatencyMS: &slow}}
		rows := make([]protocol.NodeInventory, 110)
		for i := range rows {
			rows[i] = protocol.NodeInventory{Node: fmt.Sprintf("n-%03d", i), LastSeen: &at}
		}
		rows[0].Node, rows[105].Node = x.Node, y.Node
		window := func(query string, in []protocol.NodeInventory) []protocol.NodeInventory {
			t.Helper()
			if _, err := inventoryQuery(httptest.NewRequest("GET", "/nodes?"+query, nil), &v, "nodes"); err != nil {
				t.Fatal(err)
			}
			return v.nodeInventoryWindow(slices.Clone(in))
		}
		for query, id := range map[string]string{"region=iran-mixed": x.Node, "region=other-mixed": y.Node, "region=iran-observed": y.Node, "region=other-observed": x.Node} {
			if got := window(query, rows); len(got) != 1 || got[0].Node != id {
				t.Fatalf("%s %s: pre-window selection %d", lang, query, len(got))
			}
		}
		if got := window("region=iran-unmeasured&page=2", rows); len(got) != 8 {
			t.Fatal("missing targets not paged separately", len(got))
		}
		pair := []protocol.NodeInventory{rows[0], rows[105]}
		for order, id := range map[string]string{"ping": y.Node, "-ping": x.Node, "ping-other": x.Node, "-ping-other": y.Node} {
			if got := window("sort="+order, pair); got[0].Node != id {
				t.Error("wrong regional order", order, got[0].Node)
			}
		}
		x.Report.Iran = "observed"
		x.Report.Observations = []evidence.ExternalObservation{{ID: "ir-x", Location: evidence.ProbeLocation{Country: "ir"}, Outcome: "observed", LatencyMS: &slow}}
		if window("sort=ping", rows)[0].Node != y.Node || window("sort=-ping", pair)[0].Node != x.Node {
			t.Error("measured zero and fractional latency order")
		}
		if got := v.Inventory.Pings[y.Node].Iran.Items[0].Latencies; !slices.Equal(got, []float64{0}) {
			t.Fatal("cross-region latency", got)
		}
		x.Report.Observations = nil
		if window("sort=ping", pair)[0].Node != y.Node {
			t.Error("unknown latency treated as zero")
		}
		x.Report.Freshness = "stale"
		if got := window("region=iran-stale", rows); len(got) != 1 || got[0].Node != x.Node {
			t.Error("stale signal hidden")
		}
		for _, q := range []string{"region=iran-fake", "region=iran-issue&region=other-observed", "view=paths&region=iran-mixed", "view=paths&sort=ping"} {
			if _, err := inventoryQuery(httptest.NewRequest("GET", "/nodes?"+q, nil), &v, "nodes"); err == nil {
				t.Error("unexpected regional query", q)
			}
		}
		v.Human = true
		for _, q := range []string{"sort=ping", "region=iran-observed"} {
			if _, err := inventoryQuery(httptest.NewRequest("GET", "/human/nodes?"+q, nil), &v, "nodes"); err == nil {
				t.Error("owner control accepted", q)
			}
		}
	}
}

func TestRegionalServicePingIdentity(t *testing.T) {
	tpl, err := newPanelTemplate()
	if err != nil {
		t.Fatal(err)
	}
	for _, lang := range []string{"en", "fa"} {
		for _, page := range []string{"report_observers", "report_targets", "overview"} {
			v := panelPresentationFixture(lang, page)
			a := v.Ops.Automatic
			node := a.Targets[0]
			service := node
			service.Node, service.Service, service.Endpoint = "", "svc-1", "shared-udp"
			a.Targets = append(a.Targets, service)
			if len(v.NodePings()[node.Node].Iran.Items) != 1 || len(v.ServiceSignals()[service.Service].Other.Items) != 1 {
				t.Fatal("mixed subject scope")
			}
			if page != "overview" {
				v.Ops.MonitoringCatalog.Method = "ping"
				v.Ops.Query.Search = node.Address
			}
			var b bytes.Buffer
			if err := tpl.ExecuteTemplate(&b, "panel.html", v); err != nil {
				t.Fatal(err)
			}
			body := b.String()
			if page == "overview" {
				if !strings.Contains(body, "shared-udp · Ping") || !strings.Contains(body, `data-check-view="services">`+panelText(lang, "nx_services")) {
					t.Errorf("%s service method missing", lang)
				}
			} else {
				for i, kind := range []string{"nx_public_node", "nx_public_service"} {
					_, rest, _ := strings.Cut(body, fmt.Sprintf(`<tr id="target-%d"`, i))
					row, _, _ := strings.Cut(rest, "</tr>")
					if !strings.Contains(row, node.Address) || !strings.Contains(row, `Ping<small class="sub">`+panelText(lang, kind)) {
						t.Errorf("%s %s wrong subject %s", page, lang, kind)
					}
				}
			}
			v.Human = true
			if len(v.ServiceSignals()) != 0 || len(v.NodePings()) != 0 {
				t.Fatal("restricted view exposed automatic results")
			}
		}
	}
}
