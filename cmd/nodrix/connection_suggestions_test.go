package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
)

func TestOrdinaryConnectionPlanningDefaults(t *testing.T) {
	fresh := ordinaryAgentRuntimeDefaults(ordinaryRequestBytes, ordinaryRequestTimeout, true)
	raw, err := json.Marshal(fresh["telemetry"])
	if err != nil {
		t.Fatal(err)
	}
	tc, err := parseTelemetry(raw)
	if err != nil || tc == nil {
		t.Fatal("fresh discovery unavailable", err)
	}
	interval, err := tc.CapabilityInterval()
	if err != nil || interval <= 0 || interval >= controller.DefaultDiscoveryPolicy().SourceMaxAge || tc.NodeResources == nil || len(tc.NodeResources.FilesystemPaths) != 1 || tc.NodeResources.FilesystemPaths[0] != "/" || tc.Reachability != nil {
		t.Fatal("unrelated telemetry enabled or stale discovery cadence")
	}
	if tc.STLLinks == nil || !*tc.STLLinks || !tc.BackhaulRuntime || !tc.FRPRuntime || tc.RouteSelection || time.Duration(tc.SampleDelay) != 30*time.Second || len(tc.SourceIssues) != 0 {
		t.Fatalf("fresh passive monitoring defaults missing or invalid: %+v", tc)
	}
	if _, ok := ordinaryAgentRuntimeDefaults(ordinaryRequestBytes, ordinaryRequestTimeout, false)["telemetry"]; ok {
		t.Fatal("custom/retained configuration rewritten")
	}
}

func TestConnectionSuggestionPreservesDraft(t *testing.T) {
	v := url.Values{"underlay_a": {"198.51.100.3"}, "control_port": {"0"}, "name": {"manual"}, "credential_a": {"existing"}, "entry": {"0.0.0.0:12345", "0.0.0.0:12346"}}
	x := controller.ConnectionSuggestions{Values: map[string]string{"underlay_a": "192.0.2.1", "underlay_b": "192.0.2.2", "control_port": "50001", "prefix_a": "10.1.0.1/30", "prefix_b": "10.1.0.2/30", "credential_a": "wrong", "name": "wrong"}}
	applyConnectionSuggestions(v, x)
	if v.Get("underlay_a") != "198.51.100.3" || v.Get("control_port") != "0" || v.Get("credential_a") != "existing" || v.Get("name") != "manual" || len(v["entry"]) != 2 || v.Get("prefix_b") != "10.1.0.2/30" {
		t.Fatal("draft preservation failed", v)
	}
}

// Exact typed publication and source clock anchor through the real store.
// The addresses are intentionally synthetic documentation ranges.
func publishConnectionPlanningFixture(t *testing.T, ctx context.Context, s *controller.Store, epoch, node, prefix string) {
	t.Helper()
	inv, err := s.Inventory(ctx, node)
	if err != nil {
		t.Fatal(err)
	}
	poll, err := s.Poll(ctx, node, protocol.PollRequest{Version: protocol.Version, Node: node, Epoch: epoch, WriterGeneration: inv.WriterGeneration, ConfiguredAdapters: []string{"stl", "backhaul"}})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	report := evidence.CapabilityEvidence{
		TelemetryIdentity: evidence.TelemetryIdentity{Node: node, Epoch: epoch, Resource: protocol.TelemetryCapabilityResource, StartedAt: now, ObservedAt: now, SourceAnchor: poll.SourceAnchor, RuntimeOrder: protocol.RuntimeOrder{Series: "planning-fixture", Sequence: 1}},
		Configured:        []string{"stl", "backhaul"}, Adapters: []engine.AdapterCapability{
			{Adapter: "stl", StartedAt: now, ObservedAt: now, Qualification: "needs_validation", Checks: []engine.CapabilityCheck{}, Profiles: []engine.ModeProfile{{Mode: "ipip", Role: "peer"}}},
			{Adapter: "backhaul", StartedAt: now, ObservedAt: now, Qualification: "needs_validation", Checks: []engine.CapabilityCheck{}, Profiles: []engine.ModeProfile{{Mode: "tcp", Role: "server"}, {Mode: "tcp", Role: "client"}}},
		}, State: "complete",
		Network: &engine.ConnectionNetwork{AddressState: "observed", Addresses: []engine.ConnectionAddress{{Interface: "eth0", Prefix: prefix, Candidate: true}},
			RouteState: "observed", Routes: []string{"10.0.0.0/8"}, BindState: "observed", Binds: []string{"tcp:0.0.0.0:50001"}},
	}
	raw, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.AcceptTelemetry(ctx, node, protocol.TelemetryPublication{TelemetryPosition: protocol.TelemetryPosition{Version: protocol.Version, Node: node, Epoch: epoch, Stream: "planning-fixture", Sequence: 1, LastSequence: 1, PayloadSHA256: protocol.Digest(raw)}, Observation: raw})
	if err != nil {
		t.Fatal(err)
	}
}

func testPanelConnectionPlanning(t *testing.T, ctx context.Context, p *panelTestClient, s *controller.Store, epoch string) {
	t.Helper()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	nodes := []string{"fixture-planning-a", "fixture-planning-b", "fixture-planning-c"}
	for i, node := range nodes {
		secret := strings.Repeat("planning-fixture-", 4)
		cert := protocol.Digest([]byte(node))
		must(s.Register(ctx, protocol.NodeRegistration{Node: node, CertificateSHA256: cert, JoinSHA256: protocol.Digest([]byte(secret)), ExpiresAt: time.Now().Add(time.Hour).Format(time.RFC3339)}))
		inv, err := s.Inventory(ctx, node)
		must(err)
		_, err = s.Join(ctx, cert, protocol.Join{Version: protocol.Version, Node: node, Epoch: epoch, WriterGeneration: inv.WriterGeneration, Secret: secret})
		must(err)
		publishConnectionPlanningFixture(t, ctx, s, epoch, node, []string{"192.0.2.61/24", "192.0.2.62/24", "192.0.2.63/24"}[i])
	}
	form := url.Values{"workflow_id": {"fixture-planning"}, "node_a": {nodes[0]}, "node_b": {nodes[1]}, "connectivity": {"new"}, "mode": {"gre"}, "transfer": {"backhaul:tcp"}, "lang": {"en"}}
	selection := connectionSuggestionSelection(form)
	first, err := s.SuggestConnection(ctx, selection)
	must(err)
	if first.PrefixState != "suggested" || first.PortState != "suggested" || first.Values["underlay_a"] != "192.0.2.61" || first.Values["underlay_b"] != "192.0.2.62" || first.Values["control_port"] == "50001" {
		t.Fatal("unexpected initial proposal", first)
	}
	for _, node := range nodes {
		j, err := s.ListJobs(ctx, controller.BrowseQuery{Node: node})
		must(err)
		if len(j.Items) != 0 {
			t.Fatal("advisory read created jobs")
		}
	}
	complete := url.Values{}
	for k, v := range form {
		complete[k] = append([]string(nil), v...)
	}
	applyConnectionSuggestions(complete, first)
	complete.Set("credential_a", "fixture")
	complete.Set("credential_b", "fixture")
	draft, err := connectionFormDraft(complete)
	must(err)
	// Reserve the initial proposal using the real ordinary queue. The
	// next proposal must see pending intent even before Agent dispatch.
	must(s.Enqueue(ctx, protocol.Command{ID: "planning-pending-link", Node: nodes[0], Action: "ensure", Resource: draft.Connectivity[0].Resource}, "fixture-owner"))
	must(s.Enqueue(ctx, protocol.Command{ID: "planning-pending-transfer", Node: nodes[0], Action: "ensure", Resource: draft.Transfer[0].Resource}, "fixture-owner"))
	next, err := s.SuggestConnection(ctx, selection)
	must(err)
	if next.PrefixState != "suggested" || next.PortState != "suggested" || next.Values["prefix_a"] == first.Values["prefix_a"] || next.Values["control_port"] == first.Values["control_port"] {
		t.Fatal("pending reservations ignored", next)
	}
	if netip.MustParsePrefix("10.0.0.0/8").Contains(netip.MustParsePrefix(next.Values["prefix_a"]).Addr()) {
		t.Fatal("native occupied prefix ignored")
	}
	raw := p.get("/connectivity/connections/new?"+form.Encode(), 200)
	for _, text := range []string{"Reported endpoint profiles", "STL: IPIP", "Reported at both endpoints", "Pair not reported"} {
		requirePanelText(t, raw, text)
	}
	for _, k := range []string{"underlay_a", "underlay_b", "prefix_a", "prefix_b", "control_port"} {
		if opsValue(t, raw, k) != next.Values[k] {
			t.Fatal("Web proposal differs", k)
		}
	}
	requirePanelText(t, raw, "Refresh empty suggestions")
	withoutMode := url.Values{}
	for k, val := range form {
		withoutMode[k] = append([]string(nil), val...)
	}
	withoutMode.Set("mode", "") // the initial form's Automatic option
	suggestedMode := p.get("/connectivity/connections/new?"+withoutMode.Encode(), 200)
	requirePanelText(t, suggestedMode, `value="ipip" selected`)
	form.Set("underlay_a", "198.51.100.9")
	form.Set("control_port", "19941")
	form.Set("name", "Manual planning name")
	form.Set("mtu_mode", "manual")
	form.Set("mtu_bytes", "1420")
	raw, _ = p.post("/connectivity/connections/suggest?lang=en", form, 200)
	if opsValue(t, raw, "underlay_a") != "198.51.100.9" || opsValue(t, raw, "control_port") != "19941" || opsValue(t, raw, "mtu_bytes") != "1420" || opsValue(t, raw, "prefix_a") == "" || bytes.Contains(raw, []byte("name=\"prepared\"")) {
		t.Fatal("refresh changed explicit draft or performed preview")
	}
	requirePanelText(t, raw, "Manual planning name")
	j, err := s.ListJobs(ctx, controller.BrowseQuery{Node: nodes[0]})
	must(err)
	if len(j.Items) != 2 {
		t.Fatal("refresh created extra jobs", len(j.Items))
	}
	t.Log("OWNER_CONNECTION_SUGGESTIONS_PG_PASS observed candidates, pending prefixes/binds, manual preservation, read-only refresh")
	// Exercise the actual native POST path when the operator changes a
	// configured node. This also covers the no-JS path to /preview: it
	// must render the new configuration, not review stale settings.
	changed := url.Values{}
	for k, val := range form {
		changed[k] = append([]string(nil), val...)
	}
	for _, k := range connectionSelectionFields {
		changed.Set("configured_"+k, opsValue(t, raw, "configured_"+k))
	}
	for _, k := range []string{"underlay_a", "underlay_b", "prefix_a", "prefix_b", "control_port"} {
		changed.Set(k, opsValue(t, raw, k))
		changed.Set("suggested_"+k, opsValue(t, raw, "suggested_"+k))
	}
	changed.Set("node_b", nodes[2])
	changed.Set("server_side", "b")
	changed.Set("credential_a", "retained-fixture-reference")
	changed["entry"] = []string{"0.0.0.0:12345", "0.0.0.0:12346"}
	changed["end_port"] = []string{"", ""}
	changed["backend"] = []string{"127.0.0.1:12001", "127.0.0.1:12002"}
	raw, _ = p.post("/connectivity/connections/preview?lang=en", changed, 200)
	for _, text := range []string{"Selection updated.", "Manual planning name", "retained-fixture-reference", "0.0.0.0:12346", "192.0.2.63"} {
		requirePanelText(t, raw, text)
	}
	if opsValue(t, raw, "underlay_a") != "198.51.100.9" || opsValue(t, raw, "underlay_b") != "192.0.2.63" || opsValue(t, raw, "mtu_bytes") != "1420" || opsValue(t, raw, "control_port") != "19941" || opsValue(t, raw, "prefix_a") == "" || bytes.Contains(raw, []byte("name=\"prepared\"")) {
		t.Fatal("reconfigured draft lost values or prepared effects")
	}
	if opsValue(t, raw, "suggested_underlay_a") != "" || opsValue(t, raw, "suggested_underlay_b") != "192.0.2.63" {
		t.Fatal("incorrect suggestion provenance")
	}
	j, err = s.ListJobs(ctx, controller.BrowseQuery{Node: nodes[2]})
	must(err)
	if len(j.Items) != 0 {
		t.Fatal("reconfiguration submitted effects")
	}
	t.Log("OWNER_CONNECTION_RECONFIGURE_PG_PASS")

}
