package agent

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

// Fault injection is confined to the HTTP client in this opt-in test.
// A lost reply is injected only after the real authenticated server has
// completed a successful receipt request. No installed network, daemon or
// credential is used. The independent effect adapters are synthetic.
type fixtureFaultTransport struct {
	base                                http.RoundTripper
	offline, loseReceipt, loseTelemetry bool
	lost                                int
	pollTransform                       func(*protocol.PollResult)
}

func (f *fixtureFaultTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if f.offline {
		return nil, errors.New("fixture management partition")
	}
	resp, err := f.base.RoundTrip(r)
	if err == nil && f.pollTransform != nil && r.Method == http.MethodPost && r.URL.Path == "/v1/poll" && resp.StatusCode == http.StatusOK {
		var result protocol.PollResult
		decodeErr := json.NewDecoder(resp.Body).Decode(&result)
		resp.Body.Close()
		if decodeErr != nil {
			return nil, decodeErr
		}
		f.pollTransform(&result)
		raw, encodeErr := json.Marshal(result)
		if encodeErr != nil {
			return nil, encodeErr
		}
		resp.Body = io.NopCloser(bytes.NewReader(raw))
		resp.ContentLength = int64(len(raw))
	}
	if err == nil && (f.loseReceipt && r.URL.Path == "/v1/receipt" || f.loseTelemetry && r.URL.Path == "/v1/telemetry") && r.Method == http.MethodPost && resp.StatusCode == http.StatusOK {
		_, readErr := io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if readErr != nil {
			return nil, readErr
		}
		if r.URL.Path == "/v1/receipt" {
			f.loseReceipt = false
		} else {
			f.loseTelemetry = false
		}
		f.lost++
		return nil, io.ErrUnexpectedEOF
	}
	return resp, err
}

type fixtureNode struct {
	id, path string
	spec     protocol.Resource
	adapter  *addressFixtureEngine
	registry engine.Registry
	j        *Journal
	sync     *Syncer
	fault    *fixtureFaultTransport
}

func (n *fixtureNode) command(id, action string, fence int64) protocol.Command {
	c := cmd(id, action, n.spec, fence)
	c.Node = n.id
	return c
}

func (n *fixtureNode) reopen(t *testing.T, ctx context.Context) {
	t.Helper()
	if n.j != nil {
		n.j.Close()
		n.j = nil
	}
	var err error
	n.j, err = Open(ctx, n.path, n.id, "epoch-a", n.registry)
	if err != nil {
		t.Fatal(err)
	}
	if n.sync != nil {
		n.sync.j = n.j
	}
}

func testMultiNodeFaultMatrix(t *testing.T, ctx context.Context, s *controller.Store, url string, pool *x509.CertPool, now time.Time, issue func(*testing.T, int64, x509.ExtKeyUsage) tls.Certificate, serverCert tls.Certificate, caDER []byte) {
	newNode := func(id, ip string, serial int64, configured bool) *fixtureNode {
		t.Helper()
		dir := t.TempDir()
		n := &fixtureNode{
			id: id, path: filepath.Join(dir, "journal.db"),
			spec:    protocol.Resource{Engine: "address", Instance: "logical", Address: &protocol.LogicalAddress{IP: ip}},
			adapter: &addressFixtureEngine{routeFixtureEngine{state: map[string]bool{}}},
		}
		n.registry = engine.Registry{}
		if configured {
			n.registry["address"] = n.adapter
		}
		n.reopen(t, ctx)
		t.Cleanup(func() {
			if n.j != nil {
				n.j.Close()
			}
		})
		cert := issue(t, serial, x509.ExtKeyUsageClientAuth)
		join := "nodrix-integration-test-only-enrollment-" + id
		reg := protocol.NodeRegistration{Node: id, CertificateSHA256: protocol.Digest(cert.Certificate[0]), JoinSHA256: protocol.Digest([]byte(join)), ExpiresAt: now.Add(time.Hour).Format(time.RFC3339)}
		if err := s.Register(ctx, reg); err != nil {
			t.Fatal(err)
		}
		joinFile := filepath.Join(dir, "fixture")
		if err := os.WriteFile(joinFile, []byte(join), 0600); err != nil {
			t.Fatal(err)
		}
		var err error
		n.sync, err = NewSyncer(n.j, SyncConfig{URL: url, JoinFile: joinFile, RequestTimeout: 5 * time.Second, PollInterval: time.Millisecond, EffectTimeout: 5 * time.Second, Parallelism: 2, TLS: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool, Certificates: []tls.Certificate{cert}}})
		if err != nil {
			t.Fatal(err)
		}
		base := n.sync.client.Transport.(*http.Transport)
		t.Cleanup(base.CloseIdleConnections)
		n.fault = &fixtureFaultTransport{base: base}
		n.sync.client.Transport = n.fault
		if err = n.sync.session(ctx); err != nil {
			t.Fatal(err)
		}
		return n
	}
	t.Run("prepared_creation_batch", func(t *testing.T) {
		testPreparedBatchMTLS(t, ctx, s, newNode("prepared-batch-a", "192.0.2.97", 151, true), newNode("prepared-batch-b", "192.0.2.98", 152, true))
	})
	t.Run("reviewed_creation_plan", func(t *testing.T) {
		testCreationPlanMTLS(t, ctx, s, newNode("reviewed-plan-a", "192.0.2.197", 153, true), newNode("reviewed-plan-b", "192.0.2.198", 154, true))
	})
	a := newNode("fault-node-a", "192.0.2.11", 4, true)
	b := newNode("fault-node-b", "192.0.2.12", 5, true)
	enqueue := func(c protocol.Command) {
		t.Helper()
		if err := s.Enqueue(ctx, c, c.Actor); err != nil {
			t.Fatal(err)
		}
	}
	cycle := func(n *fixtureNode) {
		t.Helper()
		if err := n.sync.cycle(ctx); err != nil {
			t.Fatalf("%s sync: %v", n.id, err)
		}
	}
	job := func(c protocol.Command, state, observed string, fence int64) protocol.Receipt {
		t.Helper()
		j, err := s.Job(ctx, c.ID)
		if err != nil || j.State != state || j.Receipt == nil || !j.Receipt.Match(c) || j.Receipt.Observed != observed || j.Receipt.CurrentFence != fence {
			t.Fatalf("%s job: %+v %v", c.ID, j, err)
		}
		return *j.Receipt
	}
	outbox := func(n *fixtureNode, size int) []Evidence {
		t.Helper()
		out, err := n.j.Outbox(ctx)
		if err != nil || len(out) != size {
			t.Fatalf("%s outbox: %+v %v", n.id, out, err)
		}
		return out
	}
	local := func(n *fixtureNode, id, action string, fence int64) protocol.Receipt {
		t.Helper()
		return execute(t, n.j, n.command(id, action, fence), "local", "verified")
	}
	authority := func(n *fixtureNode, fence int64, isLocal bool) map[string]any {
		t.Helper()
		v, err := s.Authority(ctx, n.id, n.spec.Key())
		if err != nil || v["fence"] != fence || v["local_authority"] != isLocal {
			t.Fatalf("%s authority: %+v %v", n.id, v, err)
		}
		return v
	}

	// A new node may enroll without any engine. Distinguish an unknown
	// report from an explicitly empty one, and keep inventory advisory.
	c := newNode("fault-node-empty", "192.0.2.13", 6, false)
	inventory := func(n *fixtureNode, names []string) protocol.NodeInventory {
		t.Helper()
		resp := httptest.NewRecorder()
		s.Local(5*time.Second).ServeHTTP(resp, httptest.NewRequest(http.MethodGet, "/v1/nodes/"+n.id+"/inventory", nil))
		var v protocol.NodeInventory
		if resp.Code != http.StatusOK || json.Unmarshal(resp.Body.Bytes(), &v) != nil || v.Node != n.id ||
			!v.Enrolled || v.Revoked || !reflect.DeepEqual(v.ConfiguredAdapters, names) {
			t.Fatalf("%s inventory: %d %+v", n.id, resp.Code, v)
		}
		return v
	}
	inventory(c, nil)
	cycle(c)
	inventory(c, []string{})
	withoutAdapter := c.command("fault-empty-unconfigured", "ensure", 0)
	enqueue(withoutAdapter)
	cycle(c)
	if r := job(withoutAdapter, "rejected", "", 0); r.Detail != "adapter address not configured" {
		t.Fatal("wrong unsupported operation outcome", r)
	}
	if c.adapter.count != 0 {
		t.Fatal("unconfigured engine ran an effect")
	}
	// Reopen with a newly configured adapter; a fresh authorized request
	// may be queued even before the report changes.
	c.registry = engine.Registry{"address": c.adapter}
	c.reopen(t, ctx)
	installed := c.command("fault-empty-configured", "ensure", 0)
	enqueue(installed)
	cycle(c)
	job(installed, "verified", "present", 0)
	inventory(c, []string{"address"})
	outbox(c, 0)
	if c.adapter.count != 1 {
		t.Fatal("fresh compatible adapter effect was not verified")
	}
	foreign := protocol.PollRequest{Version: protocol.Version, Node: c.id, Epoch: "epoch-a", ConfiguredAdapters: []string{}}
	if err := a.sync.request(ctx, http.MethodPost, "/v1/poll", foreign, nil); !errors.Is(err, httpStatus(403)) {
		t.Fatal("cross-node inventory report not denied", err)
	}
	foreign.Node, foreign.Epoch = c.id, "other-epoch"
	if err := c.sync.request(ctx, http.MethodPost, "/v1/poll", foreign, nil); !errors.Is(err, httpStatus(403)) {
		t.Fatal("foreign generation inventory report not denied", err)
	}
	inventory(c, []string{"address"})
	t.Log("management-only enrollment, advisory inventory, later adapter configuration and identity-bound reports: PASS")

	// The same resource key in different nodes must have independent
	// desired state, receipts and claims.
	ensureA, ensureB := a.command("fault-a-create", "ensure", 0), b.command("fault-b-create", "ensure", 0)
	enqueue(ensureA)
	enqueue(ensureB)
	a.fault.loseReceipt = true
	if err := a.sync.cycle(ctx); err == nil || !errors.Is(err, io.ErrUnexpectedEOF) || a.fault.lost != 1 {
		t.Fatal("fixture did not lose committed receipt acknowledgment", err)
	}
	rA := job(ensureA, "verified", "present", 0)
	if a.adapter.count != 1 || outbox(a, 1)[0].Receipt != rA {
		t.Fatal("lost acknowledgment was not durable")
	}
	cycle(b)
	job(ensureB, "verified", "present", 0)
	if b.adapter.count != 1 {
		t.Fatal("other node effect missing")
	}
	// Exercise the actual mTLS request handler: B's valid session
	// is not authority to submit A's matching receipt.
	if err := b.sync.request(ctx, "POST", "/v1/receipt", rA, nil); !errors.Is(err, httpStatus(403)) {
		t.Fatal("cross-node receipt not denied", err)
	}
	// A reopens the journal before retrying the committed receipt.
	a.reopen(t, ctx)
	outbox(a, 1)
	cycle(a)
	outbox(a, 0)
	if a.adapter.count != 1 {
		t.Fatal("receipt delivery retry repeated effect")
	}
	t.Log("lost committed HTTP acknowledgment, SQLite reopen, idempotent resend and cross-node denial: PASS")

	// A is disconnected, yet has its independent local authority. B
	// continues receiving and executing centrally coordinated work.
	a.fault.offline = true
	stale := a.command("fault-a-stale", "ensure", 0)
	inspectB := b.command("fault-b-online", "inspect", 0)
	enqueue(stale)
	enqueue(inspectB)
	local(a, "fault-a-takeover", "takeover", 0)
	local(a, "fault-a-remove", "remove", 1)
	if err := a.sync.cycle(ctx); err == nil {
		t.Fatal("partition was not applied")
	}
	outbox(a, 2)
	if j, err := s.Job(ctx, stale.ID); err != nil || j.State != "queued" {
		t.Fatal("disconnected node advanced centrally", j, err)
	}
	cycle(b)
	job(inspectB, "verified", "present", 0)
	authority(b, 0, false)
	if a.adapter.state[a.spec.Key()] || !b.adapter.state[b.spec.Key()] {
		t.Fatal("node-local removal affected the other node")
	}
	t.Log("partition, independent local removal and unaffected peer progress: PASS")

	// Reopen B's journal and simulate loss of its volatile effect state.
	// The internal boot policy may restore a verified centrally owned
	// resource without changing its fence or taking local authority.
	b.fault.offline = true
	b.reopen(t, ctx)
	delete(b.adapter.state, b.spec.Key())
	var boot []protocol.Receipt
	if err := b.j.RestoreNetwork(ctx, time.Second, func(r protocol.Receipt) { boot = append(boot, r) }); err != nil {
		t.Fatal(err)
	}
	if len(boot) != 1 || boot[0].Actor != bootRecoveryActor || boot[0].LocalAuthority || boot[0].CurrentFence != 0 || boot[0].Observed != "present" || b.adapter.count != 2 {
		t.Fatal("boot evidence or restored effect mismatch", boot)
	}
	outbox(b, 1)
	b.fault.offline = false
	cycle(b)
	outbox(b, 0)
	v := authority(b, 0, false)
	d, ok := v["central_desired"].(map[string]any)
	if !ok || d["operation_id"] != ensureB.ID || d["current_fence"] != true || d["present"] != true {
		t.Fatal("boot evidence changed central intent", v)
	}
	t.Log("centrally owned boot recovery and authenticated receipt synchronization: PASS")

	// The delayed command cannot resurrect A's locally removed effect.
	// After explicit return, a new correctly fenced command can do so.
	a.reopen(t, ctx)
	a.fault.offline = false
	cycle(a)
	staleReceipt := job(stale, "rejected", "", 1)
	if !staleReceipt.LocalAuthority || a.adapter.state[a.spec.Key()] || a.adapter.count != 1 {
		t.Fatal("stale central command crossed local fence")
	}
	outbox(a, 0)
	authority(a, 1, true)
	returned := local(a, "fault-a-return", "release", 1)
	if returned.Observed != "absent" || returned.CurrentFence != 2 || returned.LocalAuthority {
		t.Fatal("incorrect authority return", returned)
	}
	cycle(a)
	v = authority(a, 2, false)
	state, ok := v["returned_state"].(map[string]any)
	d, desiredOK := v["central_desired"].(map[string]any)
	if !ok || !desiredOK || state["present"] != false || state["current_fence"] != true || d["present"] != true || d["current_fence"] != false {
		t.Fatal("returned actual state and old intent were conflated", v)
	}
	fresh := a.command("fault-a-fresh", "ensure", 2)
	enqueue(fresh)
	cycle(a)
	job(fresh, "verified", "present", 2)
	authority(a, 2, false)
	outbox(a, 0)
	outbox(b, 0)
	if a.adapter.count != 2 || b.adapter.count != 2 || !a.adapter.state[a.spec.Key()] || !b.adapter.state[b.spec.Key()] {
		t.Fatal("fresh fenced effect or independent node state mismatch")
	}
	t.Log("stale command rejection, returned state, fresh fenced reapply, both outboxes empty: PASS")
	t.Run("populated_schema_upgrade", func(t *testing.T) {
		dsn := os.Getenv("NODRIX_TEST_PG_DSN")
		conn, err := pgx.Connect(ctx, dsn)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close(ctx)
		var count int
		if err = conn.QueryRow(ctx, "SELECT count(*) FROM telemetry_streams").Scan(&count); err != nil || count != 0 {
			t.Fatal("upgrade fixture not empty", count, err)
		}
		// Reconstruct the pre-telemetry schema without copying SQL or
		// touching populated management tables. All dropped tables are
		// empty in this explicitly disposable test database.
		if _, err = conn.Exec(ctx, "DROP TABLE alert_delivery_attempts,alert_deliveries,incident_transitions,incident_domains,incident_policy_revisions,telemetry_observations,telemetry_streams"); err != nil {
			t.Fatal(err)
		}
		upgrade, err := controller.Open(ctx, dsn, "epoch-a")
		if err != nil {
			t.Fatal(err)
		}
		defer upgrade.Close()
		after, err := upgrade.Job(ctx, fresh.ID)
		if err != nil || after.State != "verified" || after.Receipt == nil || !after.Receipt.Match(fresh) {
			t.Fatal("upgrade lost existing receipt", after, err)
		}
		if err = a.sync.cycle(ctx); err != nil {
			t.Fatal("upgrade broke enrolled management", err)
		}
		if err = conn.QueryRow(ctx, "SELECT count(*) FROM telemetry_streams").Scan(&count); err != nil || count != 0 {
			t.Fatal("upgrade did not create history schema", count, err)
		}
		if err = conn.QueryRow(ctx, "SELECT count(*) FROM incident_domains").Scan(&count); err != nil || count != 0 {
			t.Fatal("upgrade did not create incident schema", count, err)
		}
		if err = conn.QueryRow(ctx, "SELECT count(*) FROM alert_deliveries").Scan(&count); err != nil || count != 0 {
			t.Fatal("upgrade did not create notification schema", count, err)
		}
		t.Log("populated pre-telemetry schema upgrade preserves enrollment and management receipts")
	})
	// The owner runtime now publishes authenticated Native evidence. Run it
	// after the pre-telemetry migration fixture, which requires empty history.
	t.Run("owner_creation_runtime", func(t *testing.T) {
		testOwnerCreationRuntimeMTLS(t, ctx, s, newNode("owner-runtime-a", "192.0.2.199", 155, true), newNode("owner-runtime-b", "192.0.2.200", 156, true))
	})
	t.Run("telemetry_history", func(t *testing.T) {
		testTelemetryHistory(t, ctx, s, a, b)
	})
	t.Run("history_retention", func(t *testing.T) {
		testHistoryRetention(t, ctx, s, a, b)
	})
	t.Run("central_counter_history", func(t *testing.T) {
		testCentralCounterHistory(t, ctx, s, a, b)
	})
	t.Run("management_health", func(t *testing.T) {
		testManagementHealth(t, ctx, s, a, b)
	})
	t.Run("typed_telemetry", func(t *testing.T) {
		testTypedTelemetryHistory(t, ctx, s, a, b)
	})
	t.Run("node_resource_history", func(t *testing.T) { testNodeResourceHistory(t, ctx, s, b) })
	t.Run("durable_incident_history", func(t *testing.T) { testDurableIncidentHistory(t, ctx, s, b) })
	t.Run("source_health", func(t *testing.T) { testSourceHealth(t, ctx, s, b) })
	t.Run("native_repair", func(t *testing.T) {
		testRepairMTLS(t, ctx, s, newNode("repair-node", "192.0.2.54", 23, true))
	})
	t.Run("typed_route_attachment_negotiation", func(t *testing.T) {
		testTypedRouteNegotiation(t, ctx, s, newNode("typed-route-node", "192.0.2.84", 28, true), serverCert, caDER)
	})
	t.Run("gre_fou_resource_negotiation", func(t *testing.T) {
		testGREFouNegotiation(t, ctx, s, newNode("gre-fou-node", "192.0.2.85", 29, true), serverCert, caDER)
	})
	t.Run("wireguard_resource_negotiation", func(t *testing.T) {
		testSTLWireGuardNegotiation(t, ctx, s, newNode("wg-node", "192.0.2.87", 31, true))
	})
	t.Run("backhaul_transport_negotiation", func(t *testing.T) {
		testBackhaulTransportNegotiation(t, ctx, s, newNode("backhaul-mode-node", "192.0.2.91", 145, true))
	})
	t.Run("frp_resource_negotiation", func(t *testing.T) {
		testFRPNegotiation(t, ctx, s, newNode("frp-node", "192.0.2.86", 30, true), serverCert, caDER)
	})
	t.Run("frp_registration_negotiation", func(t *testing.T) {
		testFRPRegistrationMTLS(t, ctx, s, newNode("frp-registration-node", "192.0.2.89", 33, true), newNode("frp-registration-client", "192.0.2.90", 34, true), serverCert, caDER)
	})
	t.Run("native_engine_migration_negotiation", func(t *testing.T) {
		testNativeEngineMigrationMTLS(t, ctx, s, newNode("engine-migration-node", "192.0.2.88", 32, true), serverCert, caDER)
	})
	t.Run("native_configuration", func(t *testing.T) {
		testNativeConfigurationMTLS(t, ctx, s, newNode("configuration-node", "192.0.2.121", 191, true))
	})
	t.Run("certificate_application", func(t *testing.T) {
		testCertificateApplicationMTLS(t, ctx, s, newNode("certificate-node", "192.0.2.92", 146, true))
	})

	t.Run("stl_plain_negotiation", func(t *testing.T) {
		testSTLPlainNegotiation(t, ctx, s, newNode("stl-plain-node", "192.0.2.93", 147, true))
	})

	t.Run("stl_tuning_negotiation", func(t *testing.T) {
		testSTLTuningNegotiation(t, ctx, s, newNode("stl-tuning-node", "192.0.2.94", 148, true))
	})

	t.Run("stl_protected_negotiation", func(t *testing.T) {
		testSTLTuningNegotiation(t, ctx, s, newNode("stl-protected-node", "192.0.2.95", 149, true), "ipsec")
	})
	t.Run("stl_carrier_negotiation", func(t *testing.T) {
		testSTLTuningNegotiation(t, ctx, s, newNode("stl-carrier-node", "192.0.2.96", 150, true), "carrier")
	})
	t.Run("native_route_transition", func(t *testing.T) {
		testRoutePlanMTLS(t, ctx, s, newNode("route-plan-a", "192.0.2.55", 24, true), newNode("route-plan-b", "192.0.2.56", 25, true))
	})
	t.Run("durable_recovery_route", func(t *testing.T) {
		testDurableRecoveryExecutionMTLS(t, ctx, s, newNode("durable-route-a", "192.0.2.71", 26, true), newNode("durable-route-b", "192.0.2.72", 27, true))
	})
	t.Run("native_link_diagnosis", func(t *testing.T) {
		testLinkDiagnosisMTLS(t, ctx, s, newNode("diagnosis-node", "192.0.2.33", 10, true))
	})
	if os.Getenv("NODRIX_TEST_NATIVE_PATH") == "1" {
		t.Run("coordinated_path_native", func(t *testing.T) {
			testCoordinatedPathMTLS(t, ctx, s, newNode("path-node-a", "192.0.2.41", 12, true), newNode("path-node-b", "192.0.2.42", 13, true))
		})
	}
	if os.Getenv("NODRIX_TEST_NATIVE_PATH") == "1" {
		t.Run("coordinated_path_schedule", func(t *testing.T) {
			testPathScheduleMTLS(t, ctx, s, newNode("path-schedule-a", "192.0.2.45", 16, true), newNode("path-schedule-b", "192.0.2.46", 17, true))
		})
	}
	if os.Getenv("NODRIX_TEST_PATH_CONTROLLER") != "" && os.Getenv("NODRIX_TEST_PATH_LEGACY_CONTROLLER") != "" {
		t.Run("coordinated_path_recovery", func(t *testing.T) {
			testCoordinatedPathRecoveryMTLS(t, ctx, s, newNode("path-recovery-a", "192.0.2.43", 14, true), newNode("path-recovery-b", "192.0.2.44", 15, true), serverCert, caDER)
		})
	}
	if os.Getenv("NODRIX_TEST_PATH_BACKHAUL") != "" {
		t.Run("coordinated_path_service", func(t *testing.T) {
			testCoordinatedServiceMTLS(t, ctx, s, newNode("path-service-a", "192.0.2.47", 18, true), newNode("path-service-b", "192.0.2.48", 19, true), serverCert, caDER)
		})
	}
	t.Run("configured_probe_health_set", func(t *testing.T) {
		testConfiguredProbeHealthSet(t, ctx, s, newNode("health-node-a", "192.0.2.51", 20, true), newNode("health-node-b", "192.0.2.52", 21, true))
	})
	t.Run("sampled_probe_health_policy", func(t *testing.T) {
		testSampledProbePolicyMTLS(t, ctx, s, newNode("sampled-health-node", "192.0.2.53", 22, true), serverCert, pool)
	})
	t.Run("service_monitoring", func(t *testing.T) {
		testBackhaulMonitoring(t, ctx, s, newNode("monitor-node-a", "192.0.2.31", 8, true), newNode("monitor-node-b", "192.0.2.32", 9, true))
	})
	t.Run("creation_material", func(t *testing.T) {
		testCreationMaterialMTLS(t, ctx, s, newNode("material-node-a", "192.0.2.201", 192, true), newNode("material-node-b", "192.0.2.202", 193, true))
	})

}
