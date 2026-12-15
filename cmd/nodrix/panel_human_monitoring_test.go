package main

import (
	"context"
	"encoding/json"
	"html"
	"net/url"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// All records are synthetic publications/receipts admitted by the real
// Controller on the disposable PostgreSQL fixture. No Agent or probe runs.
func testHumanMonitoring(t *testing.T, ctx context.Context, store *controller.Store, owner *panelTestClient, create func(string, [][3]string) *panelTestClient) {
	t.Helper()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	const node, other, epoch = "fixture-monitor-a", "fixture-monitor-b", "human-panel-fixture"
	const op = "fixture-monitor-link"
	link := protocol.Resource{Engine: "stl", Instance: "lnk_11111111111111111111111111111111", Link: &protocol.Link{Backend: "gre", UnderlayLocal: "192.0.2.1", UnderlayPeer: "192.0.2.2", Local: "198.18.10.1/30", Peer: "198.18.10.2/30"}}
	seed := func(n string, memory uint64, samples int64) protocol.NodeInventory {
		t.Helper()
		secret, cert := strings.Repeat("fixture-monitor-join-", 4), protocol.Digest([]byte(n))
		must(store.Register(ctx, protocol.NodeRegistration{Node: n, CertificateSHA256: cert, JoinSHA256: protocol.Digest([]byte(secret)), ExpiresAt: time.Now().Add(time.Hour).Format(time.RFC3339)}))
		inv, err := store.Inventory(ctx, n)
		must(err)
		_, err = store.Join(ctx, cert, protocol.Join{Version: protocol.Version, Node: n, Epoch: epoch, WriterGeneration: inv.WriterGeneration, Secret: secret})
		must(err)
		for i := int64(1); i <= samples; i++ {
			now := time.Now().UTC()
			sample := evidence.NodeResourceEvidence{Node: n, Epoch: epoch, Resource: protocol.TelemetryNodeResource, StartedAt: now.Add(-time.Second), ObservedAt: now, BootID: opsReading("fixture-monitor-boot"), MountNamespace: opsReading("mnt:[1]"), NetworkNamespace: opsReading("net:[2]"), TimeNamespace: opsReading("time:[3]"), Memory: opsReading(evidence.NodeMemoryReading{Source: "linux_proc_meminfo", Total: opsPtr(uint64(100_000_000)), Available: opsPtr(memory)}), CPU: evidence.ResourceReading[evidence.NodeCPUReading]{State: "unknown", Reason: "synthetic_no_cpu"}, Network: evidence.ResourceReading[evidence.NodeNetworkReading]{State: "unknown", Reason: "synthetic_no_network"}, Filesystems: []evidence.NodeFilesystemObservation{}}
			raw, err := json.Marshal(sample)
			must(err)
			_, err = store.AcceptTelemetry(ctx, n, protocol.TelemetryPublication{TelemetryPosition: protocol.TelemetryPosition{Version: protocol.Version, Node: n, Epoch: epoch, Stream: "fixture-monitor-capacity", Sequence: i, LastSequence: i, PayloadSHA256: protocol.Digest(raw)}, Observation: raw})
			must(err)
		}
		return inv
	}
	inv := seed(node, 70_000_000, 26)
	seed(other, 11_000_000, 1)
	must(store.Enqueue(ctx, protocol.Command{ID: op, Node: node, Action: "ensure", Resource: link}, "fixture-owner"))
	poll := func() protocol.PollResult {
		t.Helper()
		r, err := store.Poll(ctx, node, protocol.PollRequest{Version: protocol.Version, Node: node, Epoch: epoch, WriterGeneration: inv.WriterGeneration, ConfiguredAdapters: []string{"stl"}})
		must(err)
		return r
	}
	sent := poll()
	if len(sent.Commands) != 1 || sent.Commands[0].ID != op {
		t.Fatal("unexpected synthetic selection")
	}
	receipt := protocol.NewReceipt(sent.Commands[0], "verified", "synthetic monitoring fixture")
	receipt.Observed = "present"
	must(store.AcceptReceipt(ctx, node, receipt))
	anchor := poll().SourceAnchor
	raw, err := json.Marshal(link)
	must(err)
	dep := evidence.ProbeDependency{Node: node, Epoch: epoch, Resource: link.Key(), Fence: 0, SpecSHA256: protocol.Digest(raw)}
	now := time.Now().UTC()
	native := evidence.ManagedLinkEvidence{Node: node, Epoch: epoch, Resource: link.Key(), Fence: opsPtr(int64(0)), SpecSHA256: dep.SpecSHA256, LocalState: "absent", PeerState: "unmeasured", SourceAnchor: anchor, RuntimeOrder: protocol.RuntimeOrder{Series: "fixture-monitor-native", Sequence: 1}, StartedAt: now, ObservedAt: now}
	probe := evidence.NativeProbeSpec{ID: "fixture-monitor-probe", Kind: "tcp", Layer: "overlay", Address: "192.0.2.21", Port: 443, Dependency: &dep}
	observation := evidence.ProbeEvidence{TelemetryIdentity: evidence.TelemetryIdentity{Node: node, Epoch: epoch, Resource: probe.Resource(), StartedAt: now, ObservedAt: now, SourceAnchor: anchor, RuntimeOrder: protocol.RuntimeOrder{Series: "fixture-monitor-probe", Sequence: 1}}, Spec: probe, SpecSHA256: probe.Revision(), Outcome: "success", Stage: "connect", Reason: "observed_response", Connected: true, LocalEndpoint: "192.0.2.1:40000"}
	for i, item := range []any{native, observation} {
		raw, err = json.Marshal(item)
		must(err)
		seq := int64(i + 1)
		_, err = store.AcceptTelemetry(ctx, node, protocol.TelemetryPublication{TelemetryPosition: protocol.TelemetryPosition{Version: protocol.Version, Node: node, Epoch: epoch, Stream: "fixture-monitor-native-stream", Sequence: seq, LastSequence: seq, PayloadSHA256: protocol.Digest(raw)}, Observation: raw})
		must(err)
	}
	before, err := store.ListJobs(ctx, controller.BrowseQuery{Node: node})
	must(err)
	monitor := create("operator-monitor", [][3]string{{"capacity", node, protocol.TelemetryNodeResource}, {"history", node, protocol.TelemetryNodeResource}, {"resources", node, link.Key()}, {"diagnosis", node, link.Key()}, {"diagnosis", node, probe.Resource()}})
	fleet := create("operator-monitor-fleet", [][3]string{{"nodes", node, "*"}, {"nodes", other, "*"}, {"capacity", other, protocol.TelemetryNodeResource}, {"history", node, protocol.TelemetryNodeResource}})
	limited := create("operator-doctor-limited", [][3]string{{"diagnosis", node, link.Key()}})
	streamOnly := create("operator-stream", [][3]string{{"streams", node, "*"}})
	base := "/human/monitoring?node=" + node + "&resource=" + url.QueryEscape(protocol.TelemetryNodeResource)
	// Monitoring without an ID uses only the visible catalog page and
	// independently granted capacity. No new permission prerequisite for
	// direct history reads by a user without node inventory permission.
	landing := fleet.get("/human/monitoring?q=fixture-monitor&lang=en", 200)
	requirePanelText(t, landing, "data-monitoring-fleet")
	requirePanelText(t, landing, "Outside capacity scope")
	requirePanelText(t, landing, node)
	requirePanelText(t, landing, other)
	// Go's contextual URL escaping may use lower-case hex.
	requirePanelText(t, []byte(strings.ToLower(string(landing))), strings.ToLower("/human/monitoring?node="+node+"&amp;resource="+url.QueryEscape(protocol.TelemetryNodeResource)))
	if strings.Contains(string(landing), "30.0%") {
		t.Fatal("history grant implied fleet capacity")
	}
	filtered := fleet.get("/human/monitoring?q="+other, 200)
	if strings.Contains(string(filtered), "node="+node) || strings.Count(string(filtered), "data-monitoring-row") != 1 {
		t.Fatal("fleet search or scope not applied")
	}
	manual := monitor.get("/human/monitoring?lang=en", 200)
	if strings.Contains(string(manual), "data-monitoring-fleet") {
		t.Fatal("telemetry-only account got node inventory")
	}
	requirePanelText(t, owner.get("/monitoring?q=fixture-monitor&lang=en", 200), "data-monitoring-fleet")
	body := monitor.get(base+"&lang=en", 200)
	requirePanelText(t, body, "30.0%")
	requirePanelText(t, body, "Partial evidence")
	requirePanelText(t, body, "This action is not authorized for this account.")
	requirePanelText(t, body, "fixture-monitor-capacity")
	if strings.Contains(string(body), "fixture-monitor-native-stream") || strings.Contains(string(body), "89.0%") {
		t.Fatal("unauthorized telemetry rendered")
	}
	for _, field := range []string{"capacity_cursor", "history_cursor"} {
		match := regexp.MustCompile("href=\"([^\" ]*" + field + "=[^\" ]*)\"").FindSubmatch(body)
		if len(match) != 2 {
			t.Fatal("missing independent pagination", field)
		}
		next := "/human/monitoring" + html.UnescapeString(string(match[1]))
		requirePanelText(t, monitor.get(next, 200), "30.0%")
		streamOnly.get(next, 200)
	}
	from := time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)
	until := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	window := "&from=" + url.QueryEscape(from) + "&until=" + url.QueryEscape(until)
	timed := monitor.get(base+window, 200)
	requirePanelText(t, timed, "30.0%")
	requirePanelText(t, timed, "capacity-trend-point")
	for _, field := range []string{"capacity_cursor", "history_cursor"} {
		match := regexp.MustCompile("href=\"([^\" ]*" + field + "=[^\" ]*)\"").FindSubmatch(timed)
		if len(match) != 2 {
			t.Fatal("missing timed pagination", field)
		}
		link := html.UnescapeString(string(match[1]))
		next, err := url.Parse(link)
		must(err)
		if next.Query().Get("from") != from || next.Query().Get("until") != until {
			t.Fatal("time window lost", link)
		}
		requirePanelText(t, monitor.get("/human/monitoring"+link, 200), "30.0%")
	}
	emptyWindow := monitor.get(base+"&from="+url.QueryEscape(until), 200)
	if strings.Contains(string(emptyWindow), "30.0%") || strings.Contains(string(emptyWindow), "capacity-trend-point") {
		t.Fatal("empty time window showed old measurements")
	}
	monitor.get(base+"&from="+url.QueryEscape(until)+"&until="+url.QueryEscape(from), 422)
	monitor.get("/human/monitoring?node="+other, 403)
	monitor.get(base+"&node="+other, 422)
	requirePanelText(t, monitor.get(base+"&lang=fa", 200), "30.0%")
	// Exact history grant does not grant all history, and capacity doesn't
	// depend on independent stream, history or node-inventory permission.
	body = monitor.get("/human/monitoring?node="+node+"&lang=en", 200)
	requirePanelText(t, body, "30.0%")
	if strings.Contains(string(body), "fixture-monitor-native-stream") {
		t.Fatal("wildcard history leaked")
	}
	stream := streamOnly.get(base+"&lang=en", 200)
	requirePanelText(t, stream, "fixture-monitor-native-stream")
	if strings.Contains(string(stream), "30.0%") {
		t.Fatal("stream grant implied capacity")
	}
	monitor.get("/human/nodes/"+node, 403)
	limited.get(base, 403)
	owner.get("/monitoring?node="+node, 200)
	resources := monitor.get("/human/resources?lang=en", 200)
	match := regexp.MustCompile("href=\"(/human/diagnosis[?][^\"]+)\"").FindSubmatch(resources)
	if len(match) != 2 {
		t.Fatal("missing contextual Doctor selection")
	}
	doctor := html.UnescapeString(string(match[1]))
	report := monitor.get(doctor+"&lang=en", 200)
	requirePanelText(t, report, op)
	requirePanelText(t, report, probe.ID)
	for _, forbidden := range []string{"action=\"/connectivity/", "href=\"/connectivity/", "href=\"/monitoring/reachability", "href=\"/nodes/"} {
		if strings.Contains(string(report), forbidden) {
			t.Fatal("owner control in scoped diagnosis", forbidden)
		}
	}
	requirePanelText(t, monitor.get(doctor+"&lang=fa", 200), probe.ID)
	denied := limited.get(doctor, 403)
	if strings.Contains(string(denied), probe.ID) {
		t.Fatal("associated probe rendered without grant")
	}
	streamOnly.get(doctor, 403)
	monitor.get(doctor+"&fence=99", 422)
	owner.get(strings.Replace(doctor, "/human/diagnosis", "/connectivity/diagnosis", 1), 200)
	after, err := store.ListJobs(ctx, controller.BrowseQuery{Node: node})
	must(err)
	if !reflect.DeepEqual(before.Items, after.Items) {
		t.Fatal("read-only pages changed native jobs")
	}
	t.Log("HUMAN_MONITORING_PASS: independently scoped capacity, streams, exact history and contextual Doctor; partial evidence, pagination, denied dependency, bilingual readback, Owner regression and no native jobs")
}
