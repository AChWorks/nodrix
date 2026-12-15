package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/deployment"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

// A real owner session, PostgreSQL queue, mTLS Agent, private immutable
// worker plan, worker process and changed native process. Only systemd's
// manager transport is simulated, with an exact owned unit and executable.
func TestConnectedManagementPathsPostgres(t *testing.T) {
	dsn := os.Getenv("NODRIX_TEST_CONNECTED_MANAGEMENT_DSN")
	if dsn == "" {
		t.Skip("requires private PostgreSQL and administrator fixture")
	}
	binary, digest := os.Getenv("NODRIX_TEST_MANAGEMENT_BIN"), os.Getenv("NODRIX_TEST_MANAGEMENT_SHA256")
	db, err := pgx.ParseConfig(dsn)
	if err != nil || db.Database != "nodrix_stage_b_test_connected_management" || !filepath.IsAbs(db.Host) || db.Password != "" || !filepath.IsAbs(binary) || !protocol.ValidDigest(digest) || os.Geteuid() != 0 {
		t.Fatal("select exact candidate and private empty administrator fixture")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	must := func(e error) {
		t.Helper()
		if e != nil {
			t.Fatal(e)
		}
	}
	conn, err := pgx.ConnectConfig(ctx, db)
	must(err)
	var count int
	must(conn.QueryRow(ctx, "SELECT count(*) FROM pg_catalog.pg_tables WHERE schemaname='public'").Scan(&count))
	must(conn.Close(ctx))
	if count != 0 {
		t.Fatal("fixture must be empty")
	}
	obs, err := deployment.Observe(ctx, binary, nil)
	must(err)
	if obs.Disk.File == nil || obs.Disk.File.SHA256 != digest {
		t.Fatal("candidate identity mismatch")
	}
	selected := obs.Disk.File.Identity
	identity := newIdentityFixture(t)
	loaded, err := loadControllerRuntime(identity.controller)
	must(err)
	store, err := controller.Open(ctx, dsn, loaded.config.Epoch)
	must(err)
	defer store.Close()
	machine := httptest.NewUnstartedServer(store.Remote(5 * time.Second))
	machine.TLS = loaded.tls.Clone()
	machine.StartTLS()
	defer machine.Close()
	_, port, err := net.SplitHostPort(machine.Listener.Addr().String())
	must(err)
	cfg := panelTestConfig(t, t.TempDir())
	owner := openPanelTestClient(t, ctx, cfg, &backupManager{store: store, current: backupGenerationFor(loaded.config, loaded.material), requestTimeout: 5 * time.Second}, "")
	owner.login()
	f := newInstallFixture(t)
	s := fixtureLocalManagement(t, identity, "connected-agent", loaded.config.Epoch, "https://localhost:"+port, "")
	req, err := prepareLocalAgentManagement(ctx, s)
	must(err)
	reg := finishFixtureLocalManagement(t, identity, s, req)
	document, err := json.Marshal(reg)
	must(err)
	owner.post("/nodes/register", url.Values{"registration_input": {"document"}, "registration_document": {string(document)}}, 303)
	raw, err := readIdentityPrivate(filepath.Join(s.Directory, nodeIdentityConfig))
	must(err)
	f.write(f.config, raw, 0600)
	var c agentConfig
	must(config(f.config, &c))
	f.input.Artifact, f.input.Source = selected, binary
	prepared, err := f.run(f.input, "install-prepare")
	must(err)
	if prepared.Unit == nil || prepared.Unit.Ownership == nil {
		t.Fatal("unit not prepared")
	}
	native, err := deployment.OpenVersionStore(ctx, f.input.Store)
	must(err)
	selection, err := native.Select(ctx, deployment.AgentRole, "", selected)
	must(err)
	fixture := newRouteNativeFixture(t, ctx, f, native, selection, selected)
	unit, binding, observed, err := native.ObserveOwnedApplicationBinding(ctx, f.fragment, f.input.Activation.Binding)
	must(err)
	if observed != selected {
		t.Fatal("native selection changed")
	}
	local, err := json.Marshal(remoteUpdateLocal{Store: f.input.Store, Binding: binding, OwnedUnit: &unit, Preparation: deployment.ApplicationPreparation{ReadinessTimeout: 5 * time.Second}})
	must(err)
	f.write(f.config+".remote-update.json", local, 0600)
	must(fixture.start())
	wait := func(what string, fn func() bool) {
		t.Helper()
		until := time.Now().Add(25 * time.Second)
		for time.Now().Before(until) && ctx.Err() == nil {
			if fn() {
				return
			}
			time.Sleep(50 * time.Millisecond)
		}
		t.Fatalf("timeout: %s", what)
	}
	var first protocol.AgentRuntimeIdentity
	wait("first authenticated contact", func() bool {
		n, e := store.Inventory(ctx, c.Node)
		if e == nil && n.LastRuntime != nil && n.LastRuntime.ManagementChanges && n.LastRuntime.ManagementPaths != nil {
			first = n.LastRuntime.Identity
			return true
		}
		return false
	})
	before, err := os.Stat(c.Journal)
	must(err)
	path := managementPathsURL(c.Node, "")
	initial := owner.get(path, 200)
	requirePanelText(t, initial, "Review route change")
	blocked, _ := independentTCPPath(t, "")
	forward, attempts := independentTCPPath(t, machine.Listener.Addr().String())
	review := func(primary, alts string) (url.Values, protocol.AgentUpdateSelection) {
		t.Helper()
		page := owner.get(path, 200)
		data, _ := owner.post(path, url.Values{"action": {"review"}, "expected": {opsValue(t, page, "expected")}, "primary": {primary}, "alternates": {alts}}, 200)
		requirePanelText(t, data, "Apply &amp; reconnect")
		sel := opsValue(t, data, "selection")
		var v protocol.AgentUpdateSelection
		must(json.Unmarshal([]byte(sel), &v))
		return url.Values{"action": {"apply"}, "selection": {sel}, "signature": {opsValue(t, data, "signature")}}, v
	}
	fixture.stop()
	form, cancelled := review(blocked, forward)
	owner.post(path, form, 303)
	owner.post(path, url.Values{"action": {"cancel"}, "operation": {cancelled.ID}}, 303)
	status, err := store.AgentUpdate(ctx, cancelled.ID)
	must(err)
	if status.State != "cancelled_before_dispatch" || status.DispatchedAt != nil {
		t.Fatal("not cancelled", status.State)
	}
	must(fixture.start())
	wait("contact after fixture start", func() bool {
		n, e := store.Inventory(ctx, c.Node)
		if e == nil && n.LastRuntime != nil && n.LastRuntime.Identity != first {
			first = n.LastRuntime.Identity
			return true
		}
		return false
	})
	form, wanted := review(blocked, forward)
	tampered := url.Values{"action": {"apply"}, "selection": {form.Get("selection") + " "}, "signature": {form.Get("signature")}}
	owner.post(path, tampered, 422)
	owner.post(path, form, 303)
	owner.post(path, form, 303)
	wait("verified route change", func() bool {
		st, e := store.AgentUpdate(ctx, wanted.ID)
		if e == nil && st.State == "verified" {
			status = st
			return true
		}
		return false
	})
	n, err := store.Inventory(ctx, c.Node)
	must(err)
	if n.LastRuntime == nil || n.LastRuntime.Identity == first || n.LastRuntime.ManagementPaths == nil || n.LastRuntime.ManagementPaths.Fingerprint() != wanted.ManagementChange.Desired.Fingerprint() || n.LastRuntime.ManagementPath != 1 || attempts.Load() == 0 || status.ReconnectManagementSHA256 != wanted.ManagementChange.Desired.Fingerprint() {
		t.Fatal("missing exact authenticated alternate-route evidence")
	}
	saved, err := readLocalManagementPaths(f.config, c)
	must(err)
	if saved.Fingerprint() != wanted.ManagementChange.Desired.Fingerprint() {
		t.Fatal("saved setting differs")
	}
	owner.get(managementPathsURL(c.Node, wanted.ID), 200)
	// A separately saved local change cannot be overwritten by a stale
	// loaded observation, even though the Agent is still connected.
	newer := saved.ManagementPathSelection
	newer.Primary = forward
	_, err = saveLocalManagementPaths(ctx, f.config, c, &newer)
	must(err)
	stale, staleSel := review("", blocked)
	owner.post(path, stale, 303)
	wait("stale saved selection rejected", func() bool { st, e := store.AgentUpdate(ctx, staleSel.ID); return e == nil && st.State == "rejected" })
	still, err := readLocalManagementPaths(f.config, c)
	must(err)
	after, err := os.Stat(c.Journal)
	must(err)
	retained, err := os.ReadFile(f.config)
	must(err)
	restartCount, workerCount := fixture.counts()
	if restartCount != 1 || workerCount != 1 || still.Fingerprint() != newer.Fingerprint() || !os.SameFile(before, after) || !bytes.Equal(raw, retained) {
		t.Fatal("unexpected effect or identity replacement", restartCount, workerCount)
	}
	// Qualify the new typed collection transition with the same actual
	// installed fixture, authenticated session, queue and worker.
	collection := telemetryConfigurationURL(c.Node, "")
	collectionReview := func(mode string) (url.Values, protocol.AgentUpdateSelection) {
		t.Helper()
		page := owner.get(collection, 200)
		data, _ := owner.post(collection, url.Values{"action": {"review"}, "expected": {opsValue(t, page, "expected")}, "mode": {mode}, "sample_delay": {"30ms"}, "sample_timeout": {"1s"}, "buffer_bytes": {"1048576"}, "node_resources": {"enabled"}, "stl_links": {"disabled"}, "backhaul_runtime": {"inherit"}, "frp_runtime": {"inherit"}, "route_selection": {"inherit"}, "capability_mode": {"inherit"}}, 200)
		raw := opsValue(t, data, "selection")
		var sel protocol.AgentUpdateSelection
		must(json.Unmarshal([]byte(raw), &sel))
		if sel.TelemetryChange == nil {
			t.Fatal("missing typed collection review")
		}
		return url.Values{"action": {"apply"}, "selection": {raw}, "signature": {opsValue(t, data, "signature")}}, sel
	}
	form, enableCollection := collectionReview("enabled")
	owner.post(collection, url.Values{"action": {"apply"}, "selection": {form.Get("selection") + " "}, "signature": {form.Get("signature")}}, 422)
	owner.post(collection, form, 303)
	owner.post(collection, form, 303)
	wait("verified collection activation", func() bool {
		st, e := store.AgentUpdate(ctx, enableCollection.ID)
		return e == nil && st.State == "verified" && st.ReconnectTelemetrySHA256 == enableCollection.TelemetryChange.Desired.Fingerprint()
	})
	wait("actual native observations admitted", func() bool {
		p, e := store.ListCapacityObservations(ctx, c.Node, "limit=2")
		return e == nil && len(p.Observations) > 0
	})
	n, err = store.Inventory(ctx, c.Node)
	must(err)
	if n.LastRuntime == nil || n.LastRuntime.Telemetry == nil || !n.LastRuntime.Telemetry.MatchesSelection(enableCollection.TelemetryChange.Desired) {
		t.Fatal("missing loaded collection proof")
	}
	enabledProcess := n.LastRuntime.Identity
	form, disableCollection := collectionReview("disabled")
	owner.post(collection, form, 303)
	wait("verified disabled collection", func() bool {
		st, e := store.AgentUpdate(ctx, disableCollection.ID)
		return e == nil && st.State == "verified" && st.ReconnectTelemetrySHA256 == disableCollection.TelemetryChange.Desired.Fingerprint()
	})
	n, err = store.Inventory(ctx, c.Node)
	must(err)
	if n.LastRuntime == nil || n.LastRuntime.Identity == enabledProcess || n.LastRuntime.Telemetry == nil || !n.LastRuntime.Telemetry.MatchesSelection(disableCollection.TelemetryChange.Desired) {
		t.Fatal("disabled configuration not loaded")
	}
	capacity, err := store.ListCapacityObservations(ctx, c.Node, "limit=2")
	must(err)
	if len(capacity.Observations) == 0 {
		t.Fatal("disabled collection removed history")
	}
	// A local save newer than the loaded report must not be overwritten.
	var output bytes.Buffer
	must(runLocalTelemetryConfiguration(ctx, []string{"inherit", "-config", f.config}, &output, &output))
	form, staleCollection := collectionReview("enabled")
	owner.post(collection, form, 303)
	wait("stale collection rejected", func() bool {
		st, e := store.AgentUpdate(ctx, staleCollection.ID)
		return e == nil && st.State == "rejected"
	})
	stored, err := readTelemetryConfiguration(f.config, c)
	must(err)
	if stored.Override != nil {
		t.Fatal("stale selection replaced local save")
	}
	after, err = os.Stat(c.Journal)
	must(err)
	retained, err = os.ReadFile(f.config)
	must(err)
	restartCount, workerCount = fixture.counts()
	if restartCount != 3 || workerCount != 3 || !os.SameFile(before, after) || !bytes.Equal(raw, retained) {
		t.Fatal("unexpected collection effect", restartCount, workerCount)
	}
	// Restore the selected disabled setting locally without a restart.
	// Refuse the next native restart after the desired file was saved:
	// saved bytes must not be mistaken for active settings or replayed.
	selectionFile := filepath.Join(f.dir, "telemetry-previous.json")
	writeConfig(t, selectionFile, disableCollection.TelemetryChange.Desired)
	must(runLocalTelemetryConfiguration(ctx, []string{"set", "-config", f.config, "-selection", selectionFile}, &output, &output))
	fixture.refuse()
	form, uncertainCollection := collectionReview("enabled")
	owner.post(collection, form, 303)
	wait("uncertain collection restart", func() bool {
		st, e := store.AgentUpdate(ctx, uncertainCollection.ID)
		return e == nil && st.State == protocol.UpdateRestartRequested
	})
	owner.post(collection, form, 303)
	time.Sleep(500 * time.Millisecond)
	restartCount, workerCount = fixture.counts()
	if restartCount != 4 || workerCount != 4 {
		t.Fatal("uncertain restart replayed", restartCount, workerCount)
	}
	stored, err = readTelemetryConfiguration(f.config, c)
	must(err)
	n, err = store.Inventory(ctx, c.Node)
	must(err)
	if stored.Fingerprint() != uncertainCollection.TelemetryChange.Desired.Fingerprint() || n.LastRuntime == nil || n.LastRuntime.Telemetry == nil || !n.LastRuntime.Telemetry.MatchesSelection(disableCollection.TelemetryChange.Desired) {
		t.Fatal("saved and loaded selections conflated")
	}
	st, err := store.AgentUpdate(ctx, uncertainCollection.ID)
	must(err)
	if st.State != protocol.UpdateRestartRequested || st.FinishedAt != nil || st.ReconnectTelemetrySHA256 != "" {
		t.Fatal("uncertain native effect verified", st.State)
	}
	// The exact local owner resolves the stopped Agent independently of
	// contact, after inspection of the durable worker record.
	fixture.stop()
	record, err := native.ActivationStatus(ctx, st.NativeOperation)
	must(err)
	if record.Phase != "restart_requested" {
		t.Fatal("unexpected worker phase", record.Phase)
	}
	must(runLocalTelemetryConfiguration(ctx, []string{"set", "-config", f.config, "-selection", selectionFile}, &output, &output))
	requestFile := filepath.Join(f.dir, "telemetry-request.json")
	writeConfig(t, requestFile, st.Request)
	// Use the real CLI command and exact retained request; do not invent
	// a successful activation from the operator's reconciliation.
	cmd := exec.CommandContext(ctx, binary, "recovery", "node", "resolve-update", "-config", f.config, "-request", requestFile, "-note", "fixture restored previous selection", "-confirm")
	if result, e := cmd.CombinedOutput(); e != nil {
		t.Fatal(e, string(result))
	}
	must(fixture.start())
	wait("explicit local reconciliation", func() bool {
		st, e := store.AgentUpdate(ctx, uncertainCollection.ID)
		return e == nil && st.State == "resolved_locally_unverified"
	})
	n, err = store.Inventory(ctx, c.Node)
	must(err)
	if n.LastRuntime == nil || n.LastRuntime.Telemetry == nil || !n.LastRuntime.Telemetry.MatchesSelection(disableCollection.TelemetryChange.Desired) {
		t.Fatal("recovery did not load previous settings")
	}
	t.Log("TELEMETRY_UNCERTAIN_RESTART_RECOVERY_PASS: saved desired but unchanged loaded selection, no automatic replay, explicit stopped-Agent local recovery and unverified resolution")
	t.Log("CONNECTED_TELEMETRY_CONFIGURATION_PASS: native Agent and worker, signed review and replay, exact loaded enable/disable and reconnect, real capacity history, stale local save rejected, original configuration and journal retained")
	t.Log("CONNECTED_MANAGEMENT_PATHS_PASS: actual owner review and queue, cancellation and signature, one native worker and restart, authenticated alternate reconnect, stale saved selection rejected, same journal and base config")
}
