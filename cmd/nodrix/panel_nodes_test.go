package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"html/template"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
)

func newPanelTemplate() (*template.Template, error) {
	return newPanelTemplateWithContact(controller.DefaultDiscoveryPolicy().ContactMaxAge)
}

func inventoryPresentationFixture() (time.Time, []protocol.NodeInventory) {
	at := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	last := at.Add(-20 * time.Second)
	old := at.Add(-10 * time.Minute)
	n := protocol.NodeInventory{Node: "fixture-node", Enrolled: true, LastSeen: &last, WriterGeneration: "fixture-writer", ControllerWriterGeneration: "fixture-writer", ConfiguredAdapters: []string{"stl", "backhaul", "frp"}, Metadata: &protocol.NodeMetadata{Revision: 1, Labels: map[string]string{"name": "Example Tehran", "location": "تهران", "purpose": "edge"}, Groups: []string{"fixture-group"}}}
	n.LastRuntime = &protocol.AgentRuntimeObservation{WriterGeneration: n.WriterGeneration, ReceivedAt: last, AgentRuntimeReport: protocol.AgentRuntimeReport{ManagementPath: 1, Identity: protocol.AgentRuntimeIdentity{OS: "linux", Arch: "amd64"}, ManagementPaths: &protocol.ManagementPathSelection{Node: n.Node, Epoch: "fixture-epoch", ControllerURL: "https://controller.example.invalid:7790", Primary: "", Alternates: []string{"192.0.2.17:7790"}}}}
	stale := protocol.NodeInventory{Node: "fixture-stale", Enrolled: true, LastSeen: &old, WriterGeneration: n.WriterGeneration, ControllerWriterGeneration: n.ControllerWriterGeneration, ConfiguredAdapters: []string{}}
	unknown := protocol.NodeInventory{Node: "fixture-unknown", Enrolled: true, WriterGeneration: n.WriterGeneration, ControllerWriterGeneration: n.ControllerWriterGeneration}
	historic := protocol.NodeInventory{Node: "fixture-historical", Enrolled: true, WriterGeneration: "old-writer", ControllerWriterGeneration: n.ControllerWriterGeneration}
	return at, []protocol.NodeInventory{n, stale, unknown, historic}
}

func TestNodeInventoryContactAndRoutePresentation(t *testing.T) {
	window := controller.DefaultDiscoveryPolicy().ContactMaxAge
	at, nodes := inventoryPresentationFixture()
	n := nodes[0]
	if panelNodeName(n) != "Example Tehran" || panelNodeLocation(n) != "تهران" || panelNodeName(nodes[1]) != nodes[1].Node {
		t.Fatal("metadata display did not retain stable fallback")
	}
	for i, want := range []string{"recent", "stale", "unknown", "unknown"} {
		if got := panelNodeContact(nodes[i], "fixture-epoch", at, window); got != want {
			t.Fatalf("node %d: contact %q want %q", i, got, want)
		}
	}
	for _, n := range []protocol.NodeInventory{{Node: "revoked", Enrolled: true, Revoked: true}, {Node: "pending"}} {
		if panelNodeContact(n, "fixture-epoch", at, window) != "" {
			t.Fatal("administrative state shown as contact health")
		}
	}
	future := at.Add(time.Second)
	n.LastSeen = &future
	if panelNodeContact(n, "fixture-epoch", at, window) != "unknown" || panelNodeReportedRoute(n) != nil {
		t.Fatal("future or unrelated report qualified")
	}
	n = nodes[0]
	r := panelNodeReportedRoute(n)
	if r == nil || r.Index != 1 || r.Label != "node_route_alternate" || r.Locator != "192.0.2.17:7790" {
		t.Fatal("wrong exact alternate", r)
	}
	r0 := *n.LastRuntime
	n.LastRuntime = &r0
	r0.ManagementPath = 0
	if r := panelNodeReportedRoute(n); r == nil || r.Label != "management_direct" || r.Locator != r0.ManagementPaths.ControllerURL {
		t.Fatal("wrong canonical route", r)
	}
	r0.ManagementPath = 2
	if panelNodeReportedRoute(n) != nil {
		t.Fatal("invalid route index projected")
	}
	r0.ManagementPath = 0
	r0.ManagementPaths = nil
	if r := panelNodeReportedRoute(n); r == nil || r.Label != "node_route_index" || r.Locator != "" {
		t.Fatal("missing selection inferred direct endpoint", r)
	}
	if panelNodeContact(n, "fixture-epoch", time.Time{}, window) != "unknown" {
		t.Fatal("missing evaluation time qualified")
	}
}

func TestNodeInventoryControllerContactWindow(t *testing.T) {
	for _, seconds := range []int64{120, 180} {
		window := time.Duration(seconds) * time.Second
		tpl, err := newPanelTemplateWithContact(window)
		if err != nil {
			t.Fatal(err)
		}
		for _, lang := range []string{"en", "fa"} {
			v := panelPresentationFixture(lang, "nodes")
			v.Ops.Nodes = v.Ops.Nodes[:1]
			for _, age := range []time.Duration{window - time.Nanosecond, window, window + time.Nanosecond, 160 * time.Second} {
				last := v.Ops.AsOf.Add(-age)
				v.Ops.Nodes[0].LastSeen = &last
				want := "recent"
				if age > window {
					want = "stale"
				}
				var html, console bytes.Buffer
				if err := tpl.ExecuteTemplate(&html, "panel.html", v); err != nil {
					t.Fatal(err)
				}
				for _, part := range []string{`data-contact-state="` + want + `"`, window.String(), "operating.contact_age_seconds", "poll_interval"} {
					requirePanelText(t, html.Bytes(), part)
				}
				page := controller.BrowsePage[protocol.NodeInventory]{Epoch: v.Ops.Epoch, AsOf: v.Ops.AsOf, Items: v.Ops.Nodes, ContactAgeSeconds: seconds}
				raw, err := json.Marshal(page)
				if err != nil {
					t.Fatal(err)
				}
				c := operatorConsole{lang: lang, out: &console}
				if !c.readSummary("nodes", raw) || !strings.Contains(console.String(), panelText(lang, "node_contact_"+want)) {
					t.Fatalf("age %s, window %s: %s", age, window, console.String())
				}
			}
		}
	}
}

func TestNodeInventorySharedScopedPresentation(t *testing.T) {
	tpl, err := newPanelTemplate()
	if err != nil {
		t.Fatal(err)
	}
	for _, lang := range []string{"en", "fa"} {
		for _, kind := range []string{"nodes", "human_nodes", "node", "human_node"} {
			v := panelPresentationFixture(lang, kind)
			var b bytes.Buffer
			if err := tpl.ExecuteTemplate(&b, "panel.html", v); err != nil {
				t.Fatal(err)
			}
			raw := b.String()
			for _, want := range []string{"Example Tehran", "fixture-node", "تهران", "192.0.2.17:7790", "linux / amd64", "STL", "Backhaul", "FRP"} {
				if !strings.Contains(raw, want) {
					t.Fatalf("%s/%s missing %s", lang, kind, want)
				}
			}
			if strings.Contains(kind, "nodes") {
				for _, want := range []string{`data-contact-state="recent"`, `data-contact-state="stale"`, `data-contact-state="unknown"`, "fixture-historical"} {
					if !strings.Contains(raw, want) {
						t.Fatalf("%s/%s missing %s", lang, kind, want)
					}
				}
				if strings.Contains(raw, `data-contact-state="historical_writer"`) {
					t.Fatal("historical writer used as freshness")
				}
			}
			if strings.HasPrefix(kind, "human") {
				if strings.Contains(raw, `href="/nodes/fixture-node`) || strings.Contains(raw, `href="/human/nodes/fixture-stale`) {
					t.Fatal("wrong scope or owner link")
				}
				if !strings.Contains(raw, `href="/human/nodes/fixture-node#node-metadata"`) && kind == "human_nodes" {
					t.Fatal("authorized metadata edit missing")
				}
			}
		}
	}
	// Detail/metadata permissions are independent of the scoped list. An
	// inventory-only user sees already-authorized data without a dead link.
	v := panelPresentationFixture("en", "human_nodes")
	v.HumanView.Selected = &controller.HumanAccount{ID: "fixture", Enabled: true}
	v.NodeFleet = nil
	var b bytes.Buffer
	if err := tpl.ExecuteTemplate(&b, "panel.html", v); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b.String(), "Example Tehran") || strings.Contains(b.String(), `href="/human/nodes/fixture-node`) {
		t.Fatal("list-only display or permission hint changed")
	}
}

func TestNodeInventoryCPUMeter(t *testing.T) {
	tpl, err := newPanelTemplate()
	if err != nil {
		t.Fatal(err)
	}
	for _, lang := range []string{"en", "fa"} {
		for _, page := range []string{"nodes", "human_nodes"} {
			v := panelPresentationFixture(lang, page)
			value := .625
			entry := v.NodeFleet.Nodes["fixture-node"]
			entry.CPU = &controller.NodeFleetCPU{
				NodeFleetObservation: controller.NodeFleetObservation{Selection: controller.RetainedSelection{State: "unique_retained"}},
				ObservedAt:           v.NodeFleet.AsOf,
				Fraction:             &value,
			}
			var b bytes.Buffer
			if err := tpl.ExecuteTemplate(&b, "panel.html", v); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(b.String(), `data-node-cpu`) || !strings.Contains(b.String(), `value="0.625"`) {
				t.Fatalf("%s/%s missing observed CPU meter", lang, page)
			}
			entry.CPU.Fraction = nil
			b.Reset()
			if err := tpl.ExecuteTemplate(&b, "panel.html", v); err != nil {
				t.Fatal(err)
			}
			if strings.Contains(b.String(), `value="0.625"`) {
				t.Fatalf("%s/%s rendered missing CPU as an estimate", lang, page)
			}
		}
	}
}

func TestNodeSearchRolePresentation(t *testing.T) {
	q, err := opQuery(httptest.NewRequest("GET", "/nodes?q=&group=&contact=&role=", nil), "nodes")
	if err != nil || q.Role != "" {
		t.Fatalf("empty form role: %+v %v", q, err)
	}
	tpl, err := newPanelTemplate()
	if err != nil {
		t.Fatal(err)
	}
	for _, lang := range []string{"en", "fa"} {
		for _, page := range []string{"nodes", "human_nodes"} {
			v := panelPresentationFixture(lang, page)
			q := controller.BrowseQuery{Search: "2001:db8", Role: "agent", Group: "fixture-group", Contact: "recent"}
			if page == "nodes" {
				v.Ops.Query = q
			} else {
				v.HumanView.Query = q
			}
			var b bytes.Buffer
			if err := tpl.ExecuteTemplate(&b, "panel.html", v); err != nil {
				t.Fatal(err)
			}
			for _, want := range []string{`name="q" value="2001:db8"`, `name="role"`, `value="agent" selected`, `name="group"`, `name="contact"`} {
				if !strings.Contains(b.String(), want) {
					t.Fatalf("%s/%s missing %q", lang, page, want)
				}
			}
			if next := nextBrowse(q, "cursor-value"); !strings.Contains(next, "role=agent") || !strings.Contains(next, "q=2001%3Adb8") || !strings.Contains(next, "cursor=cursor-value") {
				t.Fatalf("continuation lost filters: %s", next)
			}
		}
	}
}

func TestNodeInventoryEmptyStates(t *testing.T) {
	tpl, err := newPanelTemplate()
	if err != nil {
		t.Fatal(err)
	}
	for _, lang := range []string{"en", "fa"} {
		for _, human := range []bool{false, true} {
			for _, complete := range []bool{false, true} {
				v := panelPresentationFixture(lang, "nodes")
				v.Human = human
				var b bytes.Buffer
				if err := tpl.ExecuteTemplate(&b, "node_inventory_table", map[string]any{"page": v, "nodes": []protocol.NodeInventory{}, "complete": complete}); err != nil {
					t.Fatal(err)
				}
				want := "read_unavailable"
				if complete {
					want = "no_operational_records"
					if !human {
						want = "ui_nodes_empty"
					}
				}
				if !strings.Contains(b.String(), panelText(lang, want)) || strings.Contains(b.String(), `href="/node-onboarding"`) != (complete && !human) {
					t.Fatalf("wrong empty state: lang=%s human=%t complete=%t", lang, human, complete)
				}
			}
		}
	}
}

func TestNodeSummarySharedPresentation(t *testing.T) {
	tpl, err := newPanelTemplate()
	if err != nil {
		t.Fatal(err)
	}
	at, _ := inventoryPresentationFixture()
	for _, lang := range []string{"en", "fa"} {
		for _, kind := range []string{"nodes", "human_nodes"} {
			v := panelPresentationFixture(lang, kind)
			v.NodeSummary = &controller.NodeSummary{AsOf: at, Nodes: 8, Recent: 2, Stale: 3, Unknown: 1, NotEnrolled: 2}
			var b bytes.Buffer
			if err := tpl.ExecuteTemplate(&b, "panel.html", v); err != nil {
				t.Fatal(err)
			}
			raw := b.String()
			base := "/nodes"
			if v.Human {
				base = "/human/nodes"
			}
			for _, want := range []string{`data-node-summary-count="nodes"><bdi>8</bdi>`, `data-node-summary-count="recent"><bdi>2</bdi>`, `data-node-summary-count="stale"><bdi>3</bdi>`, `data-node-summary-count="unknown"><bdi>1</bdi>`, `data-node-summary-count="not_enrolled"><bdi>2</bdi>`, `href="` + base + `?contact=stale"`, panelText(lang, "node_summary_scope")} {
				if !strings.Contains(raw, want) {
					t.Fatalf("%s/%s missing %s", lang, kind, want)
				}
			}
		}
	}
}

func TestNodeInventoryFilteredEmptyDoesNotImplyEmptyFleet(t *testing.T) {
	tpl, err := newPanelTemplate()
	if err != nil {
		t.Fatal(err)
	}
	for _, lang := range []string{"en", "fa"} {
		for _, kind := range []string{"nodes", "human_nodes"} {
			for _, query := range []controller.BrowseQuery{{Search: "missing"}, {Group: "missing"}, {Contact: "stale"}, {Cursor: "next"}} {
				v := panelPresentationFixture(lang, kind)
				if v.Human {
					v.HumanView.Query = query
				} else {
					v.Ops.Query = query
				}
				var b bytes.Buffer
				err = tpl.ExecuteTemplate(&b, "node_inventory_table", map[string]any{"page": v, "nodes": []protocol.NodeInventory{}, "complete": true})
				if err != nil {
					t.Fatal(err)
				}
				if !strings.Contains(b.String(), panelText(lang, "no_operational_records")) || strings.Contains(b.String(), `href="/node-onboarding"`) {
					t.Fatalf("%s/%s filtered empty state: %s", lang, kind, b.String())
				}
			}
		}
	}
}

func nodeFleetPresentationFixture(human, detail bool) *controller.NodeFleetSnapshot {
	at, _ := inventoryPresentationFixture()
	obs := controller.NodeFleetObservation{Selection: controller.RetainedSelection{State: "unique_retained"}, Source: &evidence.SourceFreshness{State: "stale"}, Receipt: &evidence.ReceiptFreshness{State: "recent", ReceivedAt: at}}
	discovery := &controller.NodeFleetDiscovery{NodeFleetObservation: obs, Report: &evidence.CapabilityEvidence{
		TelemetryIdentity: evidence.TelemetryIdentity{ObservedAt: at.Add(-time.Hour)},
		Network:           &engine.ConnectionNetwork{AddressState: "observed", Addresses: []engine.ConnectionAddress{{Interface: "eth-fixture", Prefix: "192.0.2.11/24", Candidate: true}, {Interface: "eth-fixture", Prefix: "2001:db8::11/64", Candidate: true}, {Interface: "lo", Prefix: "127.0.0.1/8"}}},
		Adapters:          []engine.AdapterCapability{{Adapter: "stl", Qualification: "unknown", Artifact: &engine.ArtifactEvidence{Version: "fixture-v1"}}, {Adapter: "frp", Qualification: "unknown", RoleArtifacts: []engine.RoleArtifactEvidence{{Role: "server", Artifact: engine.ArtifactEvidence{Version: "fixture-frps-v2"}}}}},
	}}
	used := evidence.CapacityUsage{State: "observed", TotalBytes: opsPtr(uint64(100000000)), RemainingBytes: opsPtr(uint64(70000000)), UsedBytes: opsPtr(uint64(30000000)), UsedFraction: opsPtr(.3)}
	entry := &controller.NodeFleetEntry{Discovery: discovery, Connections: &controller.NodeConnectionCounts{Connections: 3, Peers: 2}, Instances: &controller.NodeInstanceCounts{Present: 1, Unqualified: 2}}
	entry.Resources = &controller.NodeFleetResources{NodeFleetObservation: obs, CapacityAllowed: true, ObservedAt: at, Capacity: &controller.CapacityObservation{Filesystems: []string{"/fixture-data"}, Capacity: evidence.NodeCapacitySnapshot{MemoryUnavailable: used, SwapUsed: evidence.CapacityUsage{State: "unknown"}, Filesystems: []evidence.NodeFilesystemUsage{{Used: used}}}}, HistoryAllowed: detail && !human}
	if detail {
		entry.ConnectionPreview = []controller.NodeFleetConnection{{ConnectionSummary: controller.ConnectionSummary{Kind: "group", ID: "fixture-link", Name: "Fixture connection", Nodes: []string{"fixture-node", "fixture-peer"}, Engines: []string{"frp"}, Members: 2}, CanDetail: true, Peers: []controller.NodeFleetPeer{{ID: "fixture-peer", Name: "Fixture peer", CanDetail: !human}}}}
		entry.Services = &controller.BrowsePage[controller.ServiceSummary]{Items: []controller.ServiceSummary{{ID: "fixture-svc", Name: "Fixture service", Endpoints: 1, Bindings: 2, CanDetail: true}}}
		entry.Paths = &controller.BrowsePage[controller.PathRunSummary]{Items: []controller.PathRunSummary{{ID: "fixture-run", Sender: "fixture-node", Receiver: "fixture-peer", Children: 2, Finished: 1, CreatedAt: at}}}
		entry.PathNodeNames = map[string]string{"fixture-node": "Named sender", "fixture-peer": "Named peer"}
		if !human {
			entry.Resources.LogicalCPUs = opsPtr(uint64(4))
			entry.Resources.Interfaces = []evidence.NodeInterfaceReading{{Name: "eth-fixture-counters", State: "observed", Ingress: evidence.NodeNetworkDirection{DirectionCounters: engine.DirectionCounters{Bytes: opsPtr(uint64(123456))}}, Egress: evidence.NodeNetworkDirection{DirectionCounters: engine.DirectionCounters{Bytes: opsPtr(uint64(0))}}}}
		}
	}
	out := &controller.NodeFleetSnapshot{Epoch: "fixture-epoch", AsOf: at, Nodes: map[string]*controller.NodeFleetEntry{"fixture-node": entry, "fixture-stale": {}, "fixture-unknown": {}, "fixture-historical": {}}}
	if !human {
		out.Nodes["fixture-stale"] = &controller.NodeFleetEntry{Connections: &controller.NodeConnectionCounts{}, Instances: &controller.NodeInstanceCounts{}, Discovery: &controller.NodeFleetDiscovery{NodeFleetObservation: controller.NodeFleetObservation{Selection: controller.RetainedSelection{State: "partial_retained"}}}}
	}
	return out
}

func TestNodeFleetSupplementPresentation(t *testing.T) {
	tpl, err := newPanelTemplate()
	if err != nil {
		t.Fatal(err)
	}
	for _, lang := range []string{"en", "fa"} {
		for _, kind := range []string{"nodes", "node", "human_nodes", "human_node"} {
			v := panelPresentationFixture(lang, kind)
			var b bytes.Buffer
			if err = tpl.ExecuteTemplate(&b, "panel.html", v); err != nil {
				t.Fatal(err)
			}
			raw := b.String()
			for _, want := range []string{"192.0.2.11/24", "2001:db8::11/64", "eth-fixture", `data-node-count="connections"><bdi>3</bdi>`, `data-node-count="peers"><bdi>2</bdi>`, panelText(lang, "node_address_notice"), panelText(lang, "node_fleet_notice")} {
				if !strings.Contains(raw, want) {
					t.Fatalf("%s/%s missing %s", lang, kind, want)
				}
			}
			if kind == "node" || kind == "human_node" {
				for _, want := range []string{"fixture-v1", "fixture-frps-v2", "/fixture-data", "Fixture connection", "Fixture peer", "Fixture service", "fixture-run", "Named sender", "Named peer", "node-connection-evidence", "node-path-evidence", "data-node-topology"} {
					if !strings.Contains(raw, want) {
						t.Fatalf("%s/%s missing %s", lang, kind, want)
					}
				}
				if strings.Contains(raw, "eth-fixture-counters") != (kind == "node") {
					t.Fatal("history projection mismatch")
				}
			} else {
				if !strings.Contains(raw, `data-node-count="connections">—`) {
					t.Fatal("unavailable count became zero")
				}
				if strings.Contains(raw, `data-node-capacity`) {
					t.Fatalf("%s/%s retained observation shown as current capacity", lang, kind)
				}
				resources := v.NodeFleet.Nodes["fixture-node"].Resources
				if !strings.Contains(raw, "/fixture-data") {
					t.Fatalf("%s/%s retained disk sample lost from node evidence", lang, kind)
				}
				resources.Source = &evidence.SourceFreshness{State: "recent"}
				b.Reset()
				if err := tpl.ExecuteTemplate(&b, "panel.html", v); err != nil {
					t.Fatal(err)
				}
				if !strings.Contains(b.String(), `data-node-capacity`) || !strings.Contains(b.String(), `<meter min="0" max="1" value="0.3"`) {
					t.Fatalf("%s/%s fresh observed inventory capacity missing", lang, kind)
				}
			}
		}
	}
	v := panelPresentationFixture("en", "nodes")
	v.NodeFleet = nil
	v.NodeFleetFailed = true
	var b bytes.Buffer
	if err = tpl.ExecuteTemplate(&b, "panel.html", v); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b.String(), "Example Tehran") || !strings.Contains(b.String(), panelText("en", "node_fleet_unavailable")) || strings.Contains(b.String(), "192.0.2.11/24") {
		t.Fatal("supplement failure replaced inventory or retained stale data")
	}
}

func TestNodeInventoryEvidenceAndFilterScope(t *testing.T) {
	tpl, err := newPanelTemplate()
	if err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"nodes", "human_nodes"} {
		v := panelPresentationFixture("en", kind)
		base := "/nodes"
		if v.Human {
			v.HumanView.Query.Group = "fixture-group"
			base = "/human/nodes"
		} else {
			v.Ops.Query.Group = "fixture-group"
		}
		var b bytes.Buffer
		if err := tpl.ExecuteTemplate(&b, "panel.html", v); err != nil {
			t.Fatal(err)
		}
		raw := b.String()
		for _, key := range []string{`class="clear-filters" href="` + base + `"`, `class="node-evidence-grid"`, `data-label="Rx · Mbps"`, `data-label="Tx · Mbps"`, `data-label="Disk usage"`} {
			if !strings.Contains(raw, key) {
				t.Fatalf("%s missing %s", kind, key)
			}
		}
		if strings.Contains(raw, "eth-fixture-counters") {
			t.Fatal("raw observations exposed in inventory")
		}
	}
}

func TestInventorySampleAge(t *testing.T) {
	at := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	for _, tt := range []struct {
		sample time.Time
		want   string
	}{
		{time.Time{}, "—"}, {at, "0 s"}, {at.Add(-59 * time.Second), "59 s"},
		{at.Add(-time.Minute), "1 min"}, {at.Add(-time.Hour), "1 h"},
		{at.Add(time.Second), "2026-12-29 12:00:01 UTC"},
	} {
		if got := panelSampleAge(at, tt.sample); got != tt.want {
			t.Fatalf("got %q, want %q", got, tt.want)
		}
	}
}

func TestNodeConnectionPreviewLimit(t *testing.T) {
	tpl, err := newPanelTemplate()
	if err != nil {
		t.Fatal(err)
	}
	for _, lang := range []string{"en", "fa"} {
		v := panelPresentationFixture(lang, "node")
		entry := v.NodeFleet.Nodes["fixture-node"]
		entry.Connections.Connections = 9
		for i := 1; i < 8; i++ {
			item := entry.ConnectionPreview[0]
			item.ID = fmt.Sprintf("fixture-%d", i)
			entry.ConnectionPreview = append(entry.ConnectionPreview, item)
		}
		var b bytes.Buffer
		if err = tpl.ExecuteTemplate(&b, "panel.html", v); err != nil {
			t.Fatal(err)
		}
		if strings.Count(b.String(), "data-node-connection>") != 8 || !strings.Contains(b.String(), fmt.Sprintf(panelText(lang, "node_connection_scope"), 8, 9)) {
			t.Fatalf("%s preview does not qualify the connection total", lang)
		}
	}
}

func TestNodeDetailSummary(t *testing.T) {
	tpl, err := newPanelTemplate()
	if err != nil {
		t.Fatal(err)
	}
	at, nodes := inventoryPresentationFixture()
	for _, lang := range []string{"en", "fa"} {
		for _, page := range []string{"node", "human_node"} {
			v := panelPresentationFixture(lang, page)
			entry := v.NodeFleet.Nodes[nodes[0].Node]
			r := entry.Resources
			r.ObservedAt = at.Add(-45 * time.Second)
			r.Source.State = "recent"
			r.HistoryAllowed = true
			r.Capacity.Filesystems = append(r.Capacity.Filesystems, "/")
			root := evidence.CapacityUsage{State: "observed", UsedFraction: opsPtr(.45)}
			r.Capacity.Capacity.Filesystems = append(r.Capacity.Capacity.Filesystems, evidence.NodeFilesystemUsage{Used: root})
			entry.CPU = &controller.NodeFleetCPU{NodeFleetObservation: r.NodeFleetObservation, ObservedAt: r.ObservedAt, Fraction: opsPtr(0.0)}
			check := func(meters, missing int, want ...string) {
				t.Helper()
				var b bytes.Buffer
				if err := tpl.ExecuteTemplate(&b, "node_inventory_summary", map[string]any{"page": v, "node": nodes[0]}); err != nil {
					t.Fatal(err)
				}
				s, _, _ := strings.Cut(b.String(), "</dl>")
				if strings.Count(s, "<meter ") != meters || strings.Count(s, panelText(lang, "unavailable")) != missing {
					t.Fatalf("%s/%s expected %d values and %d missing: %s", lang, page, meters, missing, s)
				}
				for _, item := range want {
					if !strings.Contains(s, item) {
						t.Fatalf("%s/%s missing %q in %s", lang, page, item, s)
					}
				}
			}
			check(3, 0, `data-contact-state="recent"`, "11:59:40 UTC", "11:59:15 UTC", "0.0%", "30.0%", "45.0%", panelText(lang, "fleet_root"))
			entry.CPU.ObservedAt = at
			check(2, 1, "30.0%", "45.0%")
			entry.CPU = nil
			r.Capacity.Filesystems[1] = "/other"
			check(1, 2, "30.0%")
			r.Source.State = "stale"
			check(0, 3, `data-contact-state="recent"`, panelText(lang, "cap_state_stale"), "11:59:15 UTC")
			r.Source.State, r.Receipt.State = "recent", "stale"
			check(0, 3, panelText(lang, "cap_state_stale"))
			entry.Resources = nil
			check(0, 4, `data-contact-state="recent"`)
			v.NodeFleet = nil
			check(0, 4, "11:59:40 UTC")
		}
	}
}
