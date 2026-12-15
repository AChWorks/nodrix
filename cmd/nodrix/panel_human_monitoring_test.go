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

	"github.com/AChWorks/nodrix/internal/artifact"
	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/engine"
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
			// Native windows and counters are intentionally independent of
			// rapid fixture publication times. Receipt deltas must never
			// become the denominator.
			sample.CounterSeries, sample.CounterSequence = "fixture-resource-native", uint64(i)
			tick := uint64(i * 10)
			ns := i * int64(10*time.Second)
			sample.CPU = opsReading(evidence.NodeCPUReading{Source: "linux_proc_stat", LogicalCPUs: opsPtr(uint64(1)), LogicalCPUIDs: []uint64{0}, CounterWindow: &evidence.BootTimeWindow{StartNS: ns, EndNS: ns + int64(time.Second)}, User: opsPtr(tick), Nice: opsPtr(tick), System: opsPtr(tick), Idle: opsPtr(tick), IOWait: opsPtr(tick), IRQ: opsPtr(tick), SoftIRQ: opsPtr(tick), Steal: opsPtr(tick)})
			sample.Network = opsReading(evidence.NodeNetworkReading{Source: "linux_proc_net_dev", CounterWindow: &evidence.BootTimeWindow{StartNS: ns + int64(2*time.Second), EndNS: ns + int64(3*time.Second)}, Interfaces: []evidence.NodeInterfaceReading{{Name: "eth-monitor-fixture", IfIndex: opsPtr(3), State: "observed", Ingress: evidence.NodeNetworkDirection{DirectionCounters: engine.DirectionCounters{Bytes: opsPtr(uint64(i * 1000))}}, Egress: evidence.NodeNetworkDirection{DirectionCounters: engine.DirectionCounters{Bytes: opsPtr(uint64(0))}}}}})
			raw, err := json.Marshal(sample)
			must(err)
			_, err = store.AcceptTelemetry(ctx, n, protocol.TelemetryPublication{TelemetryPosition: protocol.TelemetryPosition{Version: protocol.Version, Node: n, Epoch: epoch, Stream: "fixture-monitor-capacity", Sequence: i, LastSequence: i, PayloadSHA256: protocol.Digest(raw)}, Observation: raw})
			must(err)
		}
		return inv
	}
	inv := seed(node, 70_000_000, 26)
	otherInv := seed(other, 11_000_000, 1)
	// A disabled collector can still have retained history, and a
	// configured collector can report delivery trouble independently.
	identity := protocol.AgentRuntimeIdentity{Artifact: artifact.Identity{Bytes: 12, SHA256: protocol.Digest([]byte("fixture-runtime"))}, OS: "linux", Arch: "amd64", PID: 3, BootID: "fixture-boot", StartTicks: "1"}
	collectionReport := monitoringTelemetryFixture()
	collectionReport.Delivery = "retrying"
	runtime := &protocol.AgentRuntimeReport{Identity: identity, Telemetry: &collectionReport}
	disabled := loadedTelemetryRuntime(nil, nil)
	_, err := store.Poll(ctx, other, protocol.PollRequest{Version: protocol.Version, Node: other, Epoch: epoch, WriterGeneration: otherInv.WriterGeneration, ConfiguredAdapters: []string{}, Runtime: &protocol.AgentRuntimeReport{Identity: identity, Telemetry: &disabled}})
	must(err)
	must(store.Enqueue(ctx, protocol.Command{ID: op, Node: node, Action: "ensure", Resource: link}, "fixture-owner"))
	poll := func() protocol.PollResult {
		t.Helper()
		r, err := store.Poll(ctx, node, protocol.PollRequest{Version: protocol.Version, Node: node, Epoch: epoch, WriterGeneration: inv.WriterGeneration, ConfiguredAdapters: []string{"stl"}, Runtime: runtime})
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
	// Retain exact native link-counter samples without changing the
	// already seeded historical runtime/Doctor observation.
	for i := int64(1); i <= 2; i++ {
		native := native
		native.RuntimeOrder = protocol.RuntimeOrder{}
		native.LocalState = "verified"
		native.Backend, native.Local, native.Peer = "gre", link.Link.Local, link.Link.Peer
		native.CounterSeries, native.CounterSequence = "fixture-link-counter", uint64(i)
		native.BootID, native.NetworkNamespace = "fixture-monitor-boot", "net:[2]"
		ns := i * int64(10*time.Second)
		native.CounterWindow = &evidence.BootTimeWindow{StartNS: ns, EndNS: ns + int64(time.Second)}
		native.Reading = &engine.NativeLinkReading{Source: engine.LinuxStats64Source, ArtifactSHA256: protocol.Digest([]byte("fixture-artifact")), Interface: "stl-fixture-counter", IfIndex: 5, Ingress: engine.DirectionCounters{Bytes: opsPtr(uint64(i * 2000))}, Egress: engine.DirectionCounters{Bytes: opsPtr(uint64(0))}}
		raw, err = json.Marshal(native)
		must(err)
		_, err = store.AcceptTelemetry(ctx, node, protocol.TelemetryPublication{TelemetryPosition: protocol.TelemetryPosition{Version: protocol.Version, Node: node, Epoch: epoch, Stream: "fixture-link-counter-stream", Sequence: i, LastSequence: i, PayloadSHA256: protocol.Digest(raw)}, Observation: raw})
		must(err)
	}
	before, err := store.ListJobs(ctx, controller.BrowseQuery{Node: node})
	must(err)
	monitor := create("operator-monitor", [][3]string{{"capacity", node, protocol.TelemetryNodeResource}, {"history", node, protocol.TelemetryNodeResource}, {"resources", node, link.Key()}, {"diagnosis", node, link.Key()}, {"diagnosis", node, probe.Resource()}})
	fleet := create("operator-monitor-fleet", [][3]string{{"nodes", node, "*"}, {"nodes", other, "*"}, {"capacity", other, protocol.TelemetryNodeResource}, {"history", node, protocol.TelemetryNodeResource}})
	limited := create("operator-doctor-limited", [][3]string{{"diagnosis", node, link.Key()}})
	streamOnly := create("operator-stream", [][3]string{{"streams", node, "*"}})
	ratesOnly := create("operator-rates-only", [][3]string{{"history", node, protocol.TelemetryNodeResource}, {"history", node, link.Key()}})
	capacityOnly := create("operator-capacity-only", [][3]string{{"capacity", node, protocol.TelemetryNodeResource}})
	withInventory := create("operator-monitor-inventory", [][3]string{{"node", node, "*"}, {"history", node, protocol.TelemetryNodeResource}})
	base := "/human/monitoring?node=" + node + "&resource=" + url.QueryEscape(protocol.TelemetryNodeResource)
	// Monitoring without an ID uses only the visible catalog page and
	// independently granted capacity. No new permission prerequisite for
	// direct history reads by a user without node inventory permission.
	landing := fleet.get("/human/monitoring?q=fixture-monitor&lang=en", 200)
	requirePanelText(t, landing, "data-monitoring-fleet")
	requirePanelText(t, landing, "Outside capacity scope")
	requirePanelText(t, landing, "Delivery issue; retrying")
	requirePanelText(t, landing, "Collection not configured")
	requirePanelText(t, landing, "89.0%") // retained gauge independent of disabled collection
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
	if strings.Contains(string(body), "data-telemetry-detail") {
		t.Fatal("history/capacity grant disclosed runtime settings")
	}
	qualified := withInventory.get(base+"&lang=en", 200)
	requirePanelText(t, qualified, "data-telemetry-detail")
	collection := telemetryConfigurationURL(node, "")
	withInventory.get(collection, 403)
	withInventory.post(collection, url.Values{"action": {"review"}, "mode": {"enabled"}}, 403)
	requirePanelText(t, owner.get(collection, 200), "Collection settings")
	if strings.Contains(string(qualified), collection) {
		t.Fatal("human read view linked to Owner-only collection change")
	}

	requirePanelText(t, qualified, "Delivery issue; retrying")
	requirePanelText(t, qualified, "1048576 B")
	if strings.Contains(string(qualified), "30.0%") {
		t.Fatal("inventory grant implied capacity")
	}
	requirePanelText(t, owner.get("/monitoring?node="+other+"&lang=en", 200), "Collection not configured")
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
	// Exact-resource rate analysis is a history read, not a capacity,
	// inventory or streams grant. A foreign or capacity-only account
	// cannot get native counter rates, even with the exact URL.
	rates := ratesOnly.get(base+"&rates=1&lang=en", 200)
	for _, want := range []string{"data-monitoring-rates", "62.5%", "800 bit/s", "0 bit/s", "eth-monitor-fixture", "Native elapsed bounds", "Selected historical domain"} {
		requirePanelText(t, rates, want)
	}
	if strings.Contains(string(rates), "fixture-link-counter-stream") || strings.Contains(string(rates), "30.0%") {
		t.Fatal("rate read disclosed independent capacity or other resource")
	}
	// History rows contain original raw bytes, so the UI can choose a
	// retained domain without requiring an operator to type native IDs.
	selected := regexp.MustCompile("href=\"([^\" ]*anchor=[^\" ]*)\"").FindSubmatch(rates)
	if len(selected) != 2 {
		t.Fatal("missing historical domain selector")
	}
	selectedURL := html.UnescapeString(string(selected[1]))
	requirePanelText(t, ratesOnly.get(selectedURL, 200), "62.5%")
	nextRates := regexp.MustCompile("href=\"([^\" ]*history_cursor=[^\" ]*)\"").FindSubmatch(rates)
	if len(nextRates) != 2 {
		t.Fatal("missing rate history pagination")
	}
	nextURL := html.UnescapeString(string(nextRates[1]))
	requirePanelText(t, ratesOnly.get("/human/monitoring"+nextURL, 200), "62.5%")
	deniedRates := capacityOnly.get(base+"&rates=1", 200)
	if strings.Contains(string(deniedRates), "data-cpu-estimate") || strings.Contains(string(deniedRates), "eth-monitor-fixture") {
		t.Fatal("capacity-only grant disclosed rates")
	}
	streamOnly.get(base+"&rates=1", 200)
	ratesOnly.get("/human/monitoring?node="+other+"&resource="+url.QueryEscape(protocol.TelemetryNodeResource)+"&rates=1", 403)
	ratesOnly.get("/human/monitoring?node="+node+"&resource="+url.QueryEscape(probe.Resource())+"&rates=1", 422)
	linkBase := "/human/monitoring?node=" + node + "&resource=" + url.QueryEscape(link.Key()) + "&rates=1&lang=en"
	linkRates := ratesOnly.get(linkBase, 200)
	requirePanelText(t, linkRates, "1.6 kbit/s")
	requirePanelText(t, linkRates, "0 bit/s")
	requirePanelText(t, owner.get(strings.Replace(linkBase, "/human/monitoring", "/monitoring", 1), 200), "1.6 kbit/s")
	overviewDefault := owner.get("/overview?lang=en", 200)
	requirePanelText(t, overviewDefault, "data-overview-traffic")
	requirePanelText(t, overviewDefault, node+"/"+link.Key())
	if strings.Contains(string(overviewDefault), "data-link-rate-chart") {
		t.Fatal("default overview read link history")
	}
	overviewURL := "/overview?lang=en&link=" + url.QueryEscape(node+"/"+link.Key())
	overviewRates := owner.get(overviewURL, 200)
	for _, want := range []string{"data-link-rate-chart", "rate-point-ingress", "rate-point-egress", "1.6 kbit/s", "0 bit/s"} {
		requirePanelText(t, overviewRates, want)
	}
	unknownLink := node + "/stl:lnk_22222222222222222222222222222222"
	missingOverview := owner.get("/overview?lang=en&link="+url.QueryEscape(unknownLink), 200)
	requirePanelText(t, missingOverview, "data-overview-traffic")
	if strings.Contains(string(missingOverview), "data-link-rate-chart") {
		t.Fatal("unknown link history invented chart")
	}
	owner.get("/overview?link=bad", 422)
	t.Log("OVERVIEW_EXACT_LINK_HISTORY_PASS: opt-in native rate chart, zero, missing and malformed selection")
	// A selected reference cannot escape the retained page or become a
	// new capability. Invalid/stale references do not silently select a
	// different domain.
	stale := ratesOnly.get(base+"&rates=1&anchor=missing", 200)
	requirePanelText(t, stale, "Selected sample is no longer on this page")
	if strings.Contains(string(stale), "data-cpu-estimate") {
		t.Fatal("stale anchor fell back")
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
	emptyRates := ratesOnly.get(base+"&rates=1&from="+url.QueryEscape(until), 200)
	requirePanelText(t, emptyRates, "No retained samples in this receipt window")
	if strings.Contains(string(emptyRates), "data-cpu-estimate") {
		t.Fatal("rates escaped selected receipt window")
	}
	emptyWindow := monitor.get(base+"&from="+url.QueryEscape(until), 200)
	if strings.Contains(string(emptyWindow), "30.0%") || strings.Contains(string(emptyWindow), "capacity-trend-point") {
		t.Fatal("empty time window showed old measurements")
	}
	monitor.get(base+"&from="+url.QueryEscape(until)+"&until="+url.QueryEscape(from), 422)
	monitor.get("/human/monitoring?node="+other, 403)
	monitor.get(base+"&node="+other, 422)
	invalid := collectionReport.Clone()
	invalid.Collector = "fixture_invalid_status"
	_, err = store.Poll(ctx, node, protocol.PollRequest{Version: protocol.Version, Node: node, Epoch: epoch, WriterGeneration: inv.WriterGeneration, ConfiguredAdapters: []string{"stl"}, Runtime: &protocol.AgentRuntimeReport{Identity: identity, Telemetry: &invalid}})
	must(err)
	current, err := store.Inventory(ctx, node)
	must(err)
	if current.LastRuntime == nil || current.LastRuntime.Telemetry != nil {
		t.Fatal("malformed optional evidence discarded independent identity or was retained")
	}
	requirePanelText(t, withInventory.get(base+"&lang=en", 200), "No collection report")
	t.Log("HUMAN_MONITORING_COLLECTION_REPORT_PASS: configured/disabled and retained history independent, scoped inventory, malformed report isolation")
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
	monitor.get("/monitoring/retention", 403)
	monitor.post("/monitoring/retention", url.Values{"mode": {"disable"}}, 403)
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
	t.Log("HUMAN_MONITORING_NATIVE_RATES_PASS: exact history grant, CPU and native interface/link rates, scope denial, pagination, domain selection, empty time window and no native jobs")
	t.Log("HUMAN_MONITORING_PASS: independently scoped capacity, streams, exact history and contextual Doctor; partial evidence, pagination, denied dependency, bilingual readback, Owner regression and no native jobs")
}
