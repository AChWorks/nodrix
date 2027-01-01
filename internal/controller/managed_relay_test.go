package controller

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/artifact"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

func TestManagedRelayPostgres(t *testing.T) {
	dsn := os.Getenv("NODRIX_TEST_RELAY_DSN")
	if dsn == "" {
		t.Skip("requires dedicated empty relay fixture")
	}
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil || cfg.Database != "nodrix_stage_b_test_relay" || !filepath.IsAbs(cfg.Host) || cfg.Password != "" {
		t.Fatal("requires dedicated database on private socket")
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	conn, err := pgx.ConnectConfig(ctx, cfg)
	must(err)
	var tables int
	must(conn.QueryRow(ctx, "SELECT count(*) FROM pg_catalog.pg_tables WHERE schemaname='public'").Scan(&tables))
	conn.Close(ctx)
	if tables != 0 {
		t.Fatal("fixture is not empty")
	}
	s, err := Open(ctx, dsn, "relay-test")
	must(err)
	defer s.Close()
	const owner = "panel-owner:fixture"
	const node = "hub"
	const consumer = "new-node"
	const target = "controller.example:7790"
	const addr = "relay.example:8020"
	spec := protocol.ManagedRelay{Method: protocol.RelayTCP, Management: protocol.RelayEndpoint{Listen: "192.0.2.1:8020", Address: addr, Target: target}}
	identity := protocol.AgentRuntimeIdentity{Artifact: artifact.Identity{Bytes: 1, SHA256: protocol.Digest([]byte("binary"))}, OS: "linux", Arch: "amd64", PID: 1, BootID: "fixture", StartTicks: "1"}
	path := func(id, primary string) protocol.ManagementPathSelection {
		return protocol.ManagementPathSelection{Node: id, Epoch: s.epoch, ControllerURL: "https://" + target, Primary: primary}
	}
	poll := func(id, primary, observed string, supported bool) []protocol.Command {
		t.Helper()
		p := path(id, primary)
		runtime := &protocol.AgentRuntimeReport{Identity: identity, ManagementPaths: &p, ManagedRelay: supported, ManagementChanges: true}
		if observed != "" {
			runtime.RelayListeners = map[string]string{"binding": observed}
		}
		report := protocol.PollRequest{Version: protocol.Version, Node: id, Epoch: s.epoch, ConfiguredAdapters: []string{}, Runtime: runtime}
		if supported {
			report.ResourceFeatures = protocol.ResourceFeatures()
		}
		result, e := s.Poll(ctx, id, report)
		must(e)
		return result.Commands
	}
	status := func(state string) ManagedRelayStatus {
		t.Helper()
		items, e := s.ManagedRelays(ctx)
		must(e)
		if len(items) != 1 || items[0].State != state || items[0].Ready != (state == "ready") {
			t.Fatalf("want %s, got %+v", state, items)
		}
		return items[0]
	}
	register := func(id string) {
		cert, secret := protocol.Digest([]byte(id)), id+"-fixture-one-time-join-secret-at-least-32"
		must(s.Register(ctx, protocol.NodeRegistration{Node: id, CertificateSHA256: cert, JoinSHA256: protocol.Digest([]byte(secret))}))
		_, e := s.Join(ctx, cert, protocol.Join{Version: protocol.Version, Node: id, Epoch: s.epoch, Secret: secret})
		must(e)
		reported, e := s.HasReportedManagementPath(ctx, id)
		must(e)
		if reported {
			t.Fatal("join alone incorrectly counted as reported route")
		}
		poll(id, "", "", false)
	}
	register(node)
	register(consumer)
	enqueue := func(id, action, prior string) error {
		return s.EnqueueManagedRelay(ctx, node, "binding", id, action, spec, prior, owner)
	}
	if enqueue("create", "ensure", "") == nil {
		t.Fatal("incompatible agent admitted")
	}
	poll(node, "", "", true)
	if s.EnqueueManagedRelay(ctx, node, "binding", "create", "ensure", spec, "", "delegated") == nil {
		t.Fatal("unprivileged relay submission")
	}
	if s.Enqueue(ctx, protocol.Command{ID: "create", Node: node, Action: "ensure", Resource: protocol.Resource{Engine: "relay", Instance: "binding", Relay: &spec}}, owner) == nil {
		t.Fatal("generic operation accepted")
	}
	altered := spec
	altered.Management.Target = "foreign.example:443"
	if s.EnqueueManagedRelay(ctx, node, "binding", "create", "ensure", altered, "", owner) == nil {
		t.Fatal("arbitrary Controller target")
	}
	must(enqueue("create", "ensure", ""))
	must(enqueue("create", "ensure", ""))
	status("queued")
	if len(poll(node, "", "", false)) != 0 {
		t.Fatal("old peer received relay command")
	}
	jobs := poll(node, "", "", true)
	if len(jobs) != 1 {
		t.Fatal("missing relay command")
	}
	status("dispatched")
	receipt := protocol.NewReceipt(jobs[0], "verified", "fixture")
	receipt.Observed = "present"
	must(s.AcceptReceipt(ctx, node, receipt))
	status("unavailable")
	poll(node, "", protocol.Digest(nil), true)
	status("unavailable")
	poll(node, "", spec.Fingerprint(), true)
	status("ready")
	// Keep listener evidence newer than the verified job so that elapsed
	// contact time alone distinguishes the default from the configured window.
	_, err = s.db.Exec(ctx, `UPDATE jobs SET finished_at=now()-interval '10 minutes' WHERE id='create'`)
	must(err)
	ageContact := func(seconds int) {
		t.Helper()
		_, e := s.db.Exec(ctx, `UPDATE nodes SET last_seen=now()-make_interval(secs => $2),
 agent_runtime=jsonb_set(agent_runtime,'{received_at}',to_jsonb(now()-make_interval(secs => $2))) WHERE id=$1`, node, seconds)
		must(e)
	}
	check := func(window int64, state string, recent int64) {
		t.Helper()
		page, e := s.ListNodes(ctx, BrowseQuery{Node: node, Contact: state})
		must(e)
		summary, e := s.ReadNodeSummary(ctx)
		must(e)
		overview, e := s.ReadMonitoringOverview(ctx)
		must(e)
		discovery, e := s.ReadNodeDiscovery(ctx, node, s.DiscoveryPolicy())
		must(e)
		var count int64
		for _, c := range overview.Contacts {
			if c.State == "recent" {
				count = c.Count
			}
		}
		if len(page.Items) != 1 || page.ContactAgeSeconds != window || summary.Recent != recent || count != recent || discovery.Management.State != state {
			t.Fatal(window, state, len(page.Items), page.ContactAgeSeconds, summary, overview.Contacts, discovery.Management)
		}
	}
	ageContact(160)
	check(120, "stale", 1)
	override, err := s.ParseDiscoveryPolicy("contact_age=180s")
	must(err)
	report, err := s.ReadNodeDiscovery(ctx, node, override)
	must(err)
	if report.Management.State != "recent" {
		t.Fatal(report.Management)
	}
	status("unavailable")
	s.ConfigureOperatingOptions(OperatingOptions{ContactAgeSeconds: 180})
	check(180, "recent", 2)
	status("ready")
	ageContact(610)
	check(180, "stale", 1)
	s.ConfigureOperatingOptions(OperatingOptions{ContactAgeSeconds: 900})
	status("unavailable") // The listener report predates the verified job.
	s.ConfigureOperatingOptions(OperatingOptions{ContactAgeSeconds: 180})
	ageContact(181)
	check(180, "stale", 1)
	status("unavailable")
	ageContact(-60)
	check(180, "unknown", 1)
	status("unavailable")
	ageContact(160)
	_, err = s.db.Exec(ctx, `UPDATE nodes SET contact_generation='unrelated' WHERE id=$1`, node)
	must(err)
	check(180, "unknown", 1)
	status("unavailable")
	poll(node, "", spec.Fingerprint(), true)
	status("ready")
	_, err = s.db.Exec(ctx, `UPDATE nodes SET revoked=true WHERE id=$1`, node)
	must(err)
	status("unavailable")
	_, err = s.db.Exec(ctx, `UPDATE nodes SET revoked=false WHERE id=$1`, node)
	must(err)
	poll(node, "", protocol.Digest(nil), true)
	status("unavailable")
	s.ConfigureOperatingOptions(OperatingOptions{})
	poll(node, "", spec.Fingerprint(), true)
	status("ready")
	if enqueue("stale", "remove", "wrong") == nil {
		t.Fatal("stale revision admitted")
	}
	reported, err := s.HasReportedManagementPath(ctx, consumer)
	must(err)
	if !reported {
		t.Fatal("valid route evidence absent")
	}
	poll(consumer, "RELAY.example.:8020", "", false)
	_, err = s.Poll(ctx, consumer, protocol.PollRequest{Version: protocol.Version, Node: consumer, Epoch: s.epoch, ConfiguredAdapters: []string{}})
	must(err)
	inventory, err := s.Inventory(ctx, consumer)
	must(err)
	if inventory.LastRuntime != nil {
		t.Fatal("missing report refreshed runtime evidence")
	}
	reported, err = s.HasReportedManagementPath(ctx, consumer)
	must(err)
	if !reported {
		t.Fatal("runtime omission erased previous route")
	}
	if v := status("ready"); len(v.Dependents) != 1 || v.Dependents[0] != consumer || enqueue("drop", "remove", "create") == nil {
		t.Fatal("dependent missing", v)
	}
	poll(consumer, "", "", false)
	change := func(id string) error {
		sel := protocol.AgentUpdateSelection{ID: "route-" + id, Node: id, OS: identity.OS, Arch: identity.Arch, Artifact: identity.Artifact, ManagementChange: &protocol.ManagementPathChange{Previous: path(id, ""), Desired: path(id, addr)}}
		_, e := s.EnqueueManagementPathChange(ctx, sel, owner)
		return e
	}
	if change(node) == nil {
		t.Fatal("self relay accepted")
	}
	must(change(consumer))
	if enqueue("drop", "remove", "create") == nil {
		t.Fatal("pending dependent ignored")
	}
	_, err = s.CancelManagementPathChange(ctx, consumer, "route-"+consumer)
	must(err)
	must(enqueue("drop", "remove", "create"))
	status("queued")
	jobs = poll(node, "", spec.Fingerprint(), true)
	if len(jobs) != 1 {
		t.Fatal("missing removal")
	}
	receipt = protocol.NewReceipt(jobs[0], "verified", "fixture")
	receipt.Observed = "absent"
	must(s.AcceptReceipt(ctx, node, receipt))
	status("removed")
	// Both relays start with an independent path. A queued change may
	// disappear before dispatch or fail without changing the loaded route.
	const addrB = "192.0.2.2:8020"
	specB := protocol.ManagedRelay{Method: protocol.RelayTCP, Management: protocol.RelayEndpoint{Listen: "192.0.2.2:8020", Address: addrB, Target: target}}
	poll(consumer, "", "", true)
	must(enqueue("restore", "ensure", "drop"))
	must(s.EnqueueManagedRelay(ctx, consumer, "binding", "create-b", "ensure", specB, "", owner))
	for _, id := range []string{node, consumer} {
		cmds := poll(id, "", "", true)
		if len(cmds) != 1 {
			t.Fatal("missing relay command", id)
		}
		r := protocol.NewReceipt(cmds[0], "verified", "fixture")
		r.Observed = "present"
		must(s.AcceptReceipt(ctx, id, r))
	}
	queue := func(id, op, from, to string, alternates ...string) error {
		sel := protocol.AgentUpdateSelection{ID: op, Node: id, OS: identity.OS, Arch: identity.Arch, Artifact: identity.Artifact, ManagementChange: &protocol.ManagementPathChange{Previous: path(id, from), Desired: path(id, to)}}
		sel.ManagementChange.Desired.Alternates = alternates
		_, e := s.EnqueueManagementPathChange(ctx, sel, owner)
		return e
	}
	for _, tc := range []struct{ name, loaded, pending string }{{"pending-direct", addr, ""}, {"loaded-direct", "", addr}} {
		poll(consumer, tc.loaded, specB.Fingerprint(), true)
		must(queue(consumer, tc.name, tc.loaded, tc.pending))
		if e := queue(node, "unsafe-"+tc.name, "", addrB); !errors.Is(e, ErrConflict) {
			t.Fatalf("relay cycle with %s admitted or unexpected error: %v", tc.name, e)
		}
		_, err = s.CancelManagementPathChange(ctx, consumer, tc.name)
		must(err)
	}
	// Canceling the pending cyclic route leaves the direct path independent.
	must(queue(node, "safe-after-cancel", "", addrB))
	_, err = s.CancelManagementPathChange(ctx, node, "safe-after-cancel")
	must(err)
	// Another NAT network can reuse B's local bind but publish a
	// different address. Test C before and after B in inventory order.
	poll(consumer, addr, specB.Fingerprint(), true)
	for _, other := range []string{"zzz-direct", "aaa-direct"} {
		register(other)
		poll(other, "", "", true)
		third := protocol.ManagedRelay{Method: protocol.RelayTCP, Management: protocol.RelayEndpoint{Listen: addrB, Address: other + ".example:9000", Target: target}}
		activate := func(op, action, prior, observed string) {
			t.Helper()
			must(s.EnqueueManagedRelay(ctx, other, "binding", op, action, third, prior, owner))
			cmds := poll(other, "", "", true)
			if len(cmds) != 1 {
				t.Fatalf("missing %s command", action)
			}
			r := protocol.NewReceipt(cmds[0], "verified", "fixture")
			r.Observed = observed
			must(s.AcceptReceipt(ctx, other, r))
		}
		activate("create-"+other, "ensure", "", "present")
		poll(other, "", third.Fingerprint(), true)
		if e := queue(node, "unsafe-"+other, "", addrB); !errors.Is(e, ErrConflict) {
			t.Fatalf("ambiguous relay cycle with %s admitted or unexpected error: %v", other, e)
		}
		must(queue(node, "safe-"+other, "", addrB, third.Management.Address))
		_, err = s.CancelManagementPathChange(ctx, node, "safe-"+other)
		must(err)
		// An ambiguous address is usable on its own once both providers
		// have independent recovery.
		poll(consumer, "", specB.Fingerprint(), true)
		must(queue(node, "direct-"+other, "", addrB))
		_, err = s.CancelManagementPathChange(ctx, node, "direct-"+other)
		must(err)
		activate("remove-"+other, "remove", "create-"+other, "absent")
		poll(consumer, addr, specB.Fingerprint(), true)
	}
	// Existing cyclic reports must never block a corrective direct route.
	poll(node, addrB, spec.Fingerprint(), true)
	poll(consumer, addr, specB.Fingerprint(), true)
	must(queue(node, "corrective", addrB, ""))
	t.Log("MANAGED_RELAY_POSTGRES_PASS")
}

func TestManagedRelayIndependentRecovery(t *testing.T) {
	paths := map[string][]protocol.ManagementPathSelection{"a": {{Primary: "relay-b:443"}}, "b": {{Primary: "relay-a:443"}}}
	providers := map[string][]string{"relay-a:443": {"a"}, "relay-b:443": {"b"}}
	if !relayCycle("a", paths, providers) {
		t.Fatal("closed dependency cycle omitted")
	}
	paths["b"][0] = protocol.ManagementPathSelection{Primary: "relay-a:443", Alternates: []string{"other.example:443"}}
	if relayCycle("a", paths, providers) {
		t.Fatal("independent external recovery ignored")
	}
	paths["b"][0] = protocol.ManagementPathSelection{}
	if relayCycle("a", paths, providers) {
		t.Fatal("direct recovery ignored")
	}
}
