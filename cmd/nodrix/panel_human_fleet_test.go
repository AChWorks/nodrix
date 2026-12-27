package main

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
)

func testHumanNodeFleet(t *testing.T, ctx context.Context, store *controller.Store, owner *panelTestClient, login func(string) *panelTestClient, setGrants func(string, []controller.AccessGrant)) {
	t.Helper()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	const node, epoch, account = "fixture-fleet-view", "human-panel-fixture", "operator-fleet-view"
	cert, secret := protocol.Digest([]byte(node)), strings.Repeat("fixture-fleet-enrollment-", 4)
	must(store.Register(ctx, protocol.NodeRegistration{Node: node, CertificateSHA256: cert, JoinSHA256: protocol.Digest([]byte(secret)), ExpiresAt: time.Now().Add(time.Hour).Format(time.RFC3339)}))
	inv, e := store.Inventory(ctx, node)
	must(e)
	_, e = store.Join(ctx, cert, protocol.Join{Version: protocol.Version, Node: node, Epoch: epoch, WriterGeneration: inv.WriterGeneration, Secret: secret})
	must(e)
	poll, e := store.Poll(ctx, node, protocol.PollRequest{Version: protocol.Version, Node: node, Epoch: epoch, WriterGeneration: inv.WriterGeneration, ConfiguredAdapters: []string{}})
	must(e)
	now := time.Now().UTC()
	cap := evidence.CapabilityEvidence{TelemetryIdentity: evidence.TelemetryIdentity{Node: node, Epoch: epoch, Resource: protocol.TelemetryCapabilityResource, StartedAt: now, ObservedAt: now, SourceAnchor: poll.SourceAnchor, RuntimeOrder: protocol.RuntimeOrder{Series: "fixture-fleet-cap", Sequence: 1}}, Configured: []string{}, Adapters: []engine.AdapterCapability{}, State: "complete", Network: &engine.ConnectionNetwork{AddressState: "observed", RouteState: "unknown", BindState: "unknown", Addresses: []engine.ConnectionAddress{{Interface: "eth-fleet", Prefix: "192.0.2.199/24", Candidate: true}}, Routes: []string{}, Binds: []string{}}}
	sample := evidence.NodeResourceEvidence{Node: node, Epoch: epoch, Resource: protocol.TelemetryNodeResource, StartedAt: now, ObservedAt: now, SourceAnchor: poll.SourceAnchor, BootID: opsReading("fixture-fleet-boot"), MountNamespace: opsReading("mnt:[1]"), NetworkNamespace: opsReading("net:[2]"), TimeNamespace: opsReading("time:[3]"), CPU: opsReading(evidence.NodeCPUReading{Source: "linux_proc_stat", LogicalCPUs: opsPtr(uint64(4))}), Memory: opsReading(evidence.NodeMemoryReading{Source: "linux_proc_meminfo", Total: opsPtr(uint64(100000000)), Available: opsPtr(uint64(70000000))}), Network: opsReading(evidence.NodeNetworkReading{Source: "linux_proc_net_dev", Interfaces: []evidence.NodeInterfaceReading{{Name: "eth-fleet-private", State: "observed", Ingress: evidence.NodeNetworkDirection{DirectionCounters: engine.DirectionCounters{Bytes: opsPtr(uint64(123456))}}, Egress: evidence.NodeNetworkDirection{DirectionCounters: engine.DirectionCounters{Bytes: opsPtr(uint64(0))}}}}}), Filesystems: []evidence.NodeFilesystemObservation{}}
	for i, v := range []any{cap, sample} {
		raw, e := json.Marshal(v)
		must(e)
		seq := int64(i + 1)
		_, e = store.AcceptTelemetry(ctx, node, protocol.TelemetryPublication{TelemetryPosition: protocol.TelemetryPosition{Version: protocol.Version, Node: node, Epoch: epoch, Stream: "fixture-fleet-observation", Sequence: seq, LastSequence: seq, PayloadSHA256: protocol.Digest(raw)}, Observation: raw})
		must(e)
	}
	const prefix, counters = "192.0.2.199/24", "eth-fleet-private"
	detail := "/nodes/" + node + "?lang=en"
	for _, want := range []string{prefix, counters, "30.0%"} {
		requirePanelText(t, owner.get(detail, 200), want)
	}
	base := []controller.AccessGrant{{Operation: "nodes", Node: node, Resource: "*"}, {Operation: "node", Node: node, Resource: "*"}}
	setGrants(account, base)
	h := login(account)
	list := "/human/nodes?lang=en"
	body := h.get(list, 200)
	requirePanelText(t, body, node)
	requirePanelText(t, body, `data-node-summary-count="nodes"><bdi>1</bdi>`)
	requirePanelText(t, body, `data-node-summary-count="recent"><bdi>1</bdi>`)
	filtered := h.get("/human/nodes?lang=en&q=no-such-fixture", 200)
	requirePanelText(t, filtered, `data-node-summary-count="nodes"><bdi>1</bdi>`)
	if strings.Contains(string(filtered), `href="/human/nodes/`+node+`"`) {
		t.Fatal("table search did not filter the node")
	}
	if strings.Contains(string(body), prefix) {
		t.Fatal("inventory grant disclosed capability")
	}
	check := func(address, capacity, history bool) {
		t.Helper()
		body := string(h.get("/human"+detail, 200))
		for k, v := range map[string]bool{prefix: address, "30.0%": capacity, counters: history} {
			if strings.Contains(body, k) != v {
				t.Fatalf("unexpected scope for %s", k)
			}
		}
	}
	check(false, false, false)
	partial := append(append([]controller.AccessGrant{}, base...), controller.AccessGrant{Operation: "capabilities", Node: node, Resource: "*"}, controller.AccessGrant{Operation: "capacity", Node: node, Resource: protocol.TelemetryNodeResource})
	setGrants(account, partial)
	check(true, true, false)
	requirePanelText(t, h.get(list, 200), prefix)
	full := append(partial, controller.AccessGrant{Operation: "history", Node: node, Resource: protocol.TelemetryNodeResource})
	setGrants(account, full)
	check(true, true, true)
	setGrants(account, base)
	check(false, false, false)
	if strings.Contains(string(h.get(list, 200)), prefix) {
		t.Fatal("revoked capability still displayed")
	}
	t.Log("HUMAN_NODE_FLEET_HTTP_PASS: owner detail, scoped list/detail, independent evidence grants and same-session revocation")
}
