package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/AChWorks/nodrix/internal/recovery"
)

func TestDailyAlertCredentials(t *testing.T) {
	dir := t.TempDir()
	config := filepath.Join(dir, "controller.json")
	creds := filepath.Join(dir, "alert-credentials")
	if err := os.Mkdir(creds, 0700); err != nil {
		t.Fatal(err)
	}
	smtp := alertChange{Action: "smtp", Address: "smtp.example.test:587", TLSMode: "starttls", Username: "alerts"}
	tg := alertChange{Action: "telegram", BotID: 123, ChatID: "-123"}
	if _, err := smtp.channel(config); err == nil {
		t.Fatal("missing credential accepted")
	}
	for _, file := range []string{"smtp-smtp.example.test:587.password", "telegram-123.token"} {
		if err := os.WriteFile(filepath.Join(creds, file), []byte("fixture"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, q := range []alertChange{smtp, tg} {
		q.ID, q.Interval, q.RetryInitial, q.RetryMaximum = "first", "5s", "5s", "1m"
		q.From, q.To = "n@example.test", "o@example.test"
		fields := map[string]json.RawMessage{}
		if err := q.edit(config, fields); err != nil {
			t.Fatal(err)
		}
		initial, err := parseAlertConfiguration(fields["alerting"])
		if err != nil || initial.enabled || !initial.channels[0].paused || len(initial.routing.Routes) != 0 || bytes.Contains(fields["alerting"], []byte("fixture")) {
			t.Fatal("unsafe initial setup", err)
		}
		c, err := q.channel(config)
		if err != nil || !c.Paused {
			t.Fatal("new channel must be paused", err)
		}
	}
	for _, address := range []string{"elsewhere.example.test:587", "smtp.example.test:465", "../../secret:123", "smtp.example.test:0"} {
		q := smtp
		q.Address = address
		if _, err := q.channel(config); err == nil {
			t.Fatal("credential redirected", address)
		}
	}
	smtp.TLSMode = "plain"
	if _, err := smtp.channel(config); err == nil {
		t.Fatal("credential on plain relay")
	}
	smtp.Username = ""
	if _, err := smtp.channel(config); err != nil {
		t.Fatal(err)
	}
	tg.BotID = 124
	if err := os.Symlink("telegram-123.token", filepath.Join(creds, "telegram-124.token")); err != nil {
		t.Fatal(err)
	}
	if _, err := tg.channel(config); err == nil {
		t.Fatal("credential symlink followed")
	}
	tg.BotID = 123
	if err := os.Chmod(filepath.Join(creds, "telegram-123.token"), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := tg.channel(config); err == nil {
		t.Fatal("public credential accepted")
	}
}

func TestDailyAlertChanges(t *testing.T) {
	raw := fixtureAlertControllerConfig(fixtureAlertConfig("http://127.0.0.1:9/private", "/private/token"))
	path := filepath.Join(t.TempDir(), "controller.json")
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := decodeControllerRuntimeConfig(raw)
	if err != nil {
		t.Fatal(err)
	}
	m := newBackupManager(&controllerRuntime{loadedController: &loadedController{config: cfg, material: recovery.Material{Config: raw}}}, path)
	// No scheduled or provider activity. Only test publication and generation fencing.
	m.startWorkers = func(context.Context, *controller.Store, backupGeneration) backupWorkers {
		done := make(chan struct{})
		close(done)
		return backupWorkers{stop: func() {}, done: done}
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); m.run(ctx) }()
	defer func() { cancel(); <-done }()
	<-m.ready
	before, _ := m.snapshot()
	rule := controller.ProbeHealthRule{Selection: controller.ProbeHealthSelection{Node: "node-a", ID: "probe-a", Origin: "managed", Revision: protocol.Digest([]byte("revision"))}, Freshness: controller.DefaultDiscoveryPolicy(), MaxGap: time.Minute, OpenSamples: 2, RecoverySamples: 2, Severity: "warning"}
	create := alertChange{Action: "add_policy", PolicyID: "probe-rule", Rule: rule, Interval: "5s"}
	if err := m.apply(ctx, before.revision, func(fields map[string]json.RawMessage) error { return create.edit(path, fields) }); err != nil {
		t.Fatal(err)
	}
	change := func(q alertChange) {
		t.Helper()
		g, _ := m.snapshot()
		if err := m.changeAlerts(ctx, g.revision, q); err != nil {
			t.Fatal(q.Action, err)
		}
	}
	change(alertChange{Action: "smtp", ID: "relay", Address: "localhost:25", TLSMode: "plain", From: "a@example.test", To: "b@example.test", Interval: "5s", RetryInitial: "1s", RetryMaximum: "10s"})
	q := alertChange{Action: "route", ID: "relay", PolicyID: create.PolicyID}
	if m.changeAlerts(ctx, before.revision, q) == nil {
		t.Fatal("stale change accepted")
	}
	change(q)
	change(alertChange{Action: "enable"})
	change(alertChange{Action: "resume_channel", ID: "relay"})
	change(alertChange{Action: "pause_policy", PolicyID: create.PolicyID})
	g, _ := m.snapshot()
	a := g.alerts
	if !a.enabled || a.routing.Activation != "fixture-a" || len(a.routing.Routes) != 2 || !guidedAlertRoute(a.routing.Routes[1]) || a.routing.Routes[1].Match.Revision != g.probeHealthPolicies[0].Policy.Revision || !a.channels[0].paused || a.channels[1].paused || !g.probeHealthPolicies[0].Paused || !bytes.Contains(g.config.Alerting, []byte("/private/token")) {
		t.Fatal("unrelated setting changed or exact route lost")
	}
	if m.changeAlerts(ctx, g.revision, q) == nil {
		t.Fatal("duplicate route accepted")
	}
	q.Action = "unroute"
	change(q)
	change(alertChange{Action: "resume_policy", PolicyID: create.PolicyID})
	change(alertChange{Action: "pause_channel", ID: "relay"})
	change(alertChange{Action: "disable"})
	g, _ = m.snapshot()
	if g.alerts.enabled || len(g.alerts.routing.Routes) != 1 || g.alerts.routing.Routes[0].Channel != "telegram" || g.probeHealthPolicies[0].Paused || !g.alerts.channels[1].paused {
		t.Fatal("incorrect final state")
	}
}

// Uses the private real Controller from TestConfiguredAlertOwnerWorkflow.
func dailyAlertProbeFixture(t *testing.T, ctx context.Context, m *backupManager) controller.ProbeHealthSelection {
	t.Helper()
	const node = "notification-source"
	const secret = "synthetic-alert-join-material-for-test-only"
	const epoch = "alert-config-fixture"
	store := m.store
	cert := protocol.Digest([]byte(node))
	if err := store.Register(ctx, protocol.NodeRegistration{Node: node, CertificateSHA256: cert, JoinSHA256: protocol.Digest([]byte(secret)), ExpiresAt: time.Now().Add(time.Hour).Format(time.RFC3339)}); err != nil {
		t.Fatal(err)
	}
	n, err := store.Inventory(ctx, node)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = store.Join(ctx, cert, protocol.Join{Version: protocol.Version, Node: node, Epoch: epoch, WriterGeneration: n.WriterGeneration, Secret: secret}); err != nil {
		t.Fatal(err)
	}
	ticket, err := store.Poll(ctx, node, protocol.PollRequest{Version: protocol.Version, Node: node, Epoch: epoch, WriterGeneration: n.WriterGeneration, ConfiguredAdapters: []string{}, ProbeControl: true, ProbeCatalog: true})
	if err != nil {
		t.Fatal(err)
	}
	def := protocol.ProbeDefinition{Spec: protocol.NativeProbeSpec{ID: "fixture-local-check", Kind: "tcp", Layer: "endpoint", Address: "127.0.0.1", Port: 443}, Interval: "30s"}
	report := protocol.ProbeCatalog{Version: protocol.Version, Node: node, Epoch: epoch, WriterGeneration: n.WriterGeneration, Known: true, Sampling: true, Definitions: []protocol.ProbeConfiguration{{ID: def.Spec.ID, State: "local", Local: &def, Effective: &def, ScheduledCollection: true}}}
	if _, err = store.AcceptProbeCatalog(ctx, node, protocol.ProbeCatalogPublication{PollSequence: ticket.ProbeCatalogSequence, Catalog: report}); err != nil {
		t.Fatal(err)
	}
	row, err := store.ReadProbeDefinition(ctx, node, def.Spec.ID)
	if err != nil {
		t.Fatal(err)
	}
	selection := reportedAlertProbe(row)
	if selection.Node != node || selection.ID != def.Spec.ID || selection.Revision != def.Digest() || selection.Origin != "local" {
		t.Fatal("reported selection did not match the current catalog")
	}
	g, _ := m.snapshot()
	stale := selection
	stale.Revision = protocol.Digest([]byte("superseded"))
	q := alertChange{Action: "add_policy", PolicyID: "stale", Interval: "5s", Rule: controller.ProbeHealthRule{Selection: stale, Freshness: controller.DefaultDiscoveryPolicy(), OpenSamples: 1, RecoverySamples: 1, MaxGap: time.Minute, Severity: "warning"}}
	if err = m.changeAlerts(ctx, g.revision, q); err == nil {
		t.Fatal("accepted a stale check revision")
	}
	return selection
}
