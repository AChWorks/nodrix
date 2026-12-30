package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

func TestTelemetryRetentionEdit(t *testing.T) {
	base := url.Values{"mode": {"enable"}, "max_age": {"24h"}, "sweep_interval": {"1h"}, "batch_rows": {"1000"}, "confirm": {"yes"}}
	for _, change := range []struct{ key, value string }{
		{"confirm", ""}, {"max_age", "0s"}, {"max_age", "bad"}, {"sweep_interval", "-1s"}, {"batch_rows", "0"}, {"batch_rows", "1.5"}, {"mode", "unknown"},
	} {
		f := url.Values{}
		for k, vs := range base {
			f[k] = append([]string(nil), vs...)
		}
		f.Set(change.key, change.value)
		if _, err := telemetryRetentionEdit(f, time.Second); err == nil {
			t.Fatalf("accepted %s=%s", change.key, change.value)
		}
	}
	fields := map[string]json.RawMessage{"unrelated": json.RawMessage(`{"keep":true}`), telemetryRetentionSection: json.RawMessage(`{"invalid":true}`)}
	original := append([]byte(nil), fields["unrelated"]...)
	edit, err := telemetryRetentionEdit(base, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if err = edit(fields); err != nil {
		t.Fatal(err)
	}
	p, err := parseRetention(fields[telemetryRetentionSection], time.Second)
	if err != nil || p.MaxAge != 24*time.Hour || p.SweepInterval != time.Hour || p.BatchRows != 1000 || p.BatchTimeout != time.Second {
		t.Fatal("wrong native policy", p, err)
	}
	disable, err := telemetryRetentionEdit(url.Values{"mode": {"disable"}}, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if err = disable(fields); err != nil {
		t.Fatal(err)
	}
	if _, ok := fields[telemetryRetentionSection]; ok || !bytes.Equal(original, fields["unrelated"]) {
		t.Fatal("unrelated configuration changed")
	}
}

func TestTelemetryRetentionPresentation(t *testing.T) {
	tpl, err := newPanelTemplate()
	if err != nil {
		t.Fatal(err)
	}
	for _, lang := range []string{"en", "fa"} {
		for _, state := range []string{"configured", "disabled", "invalid", "unknown"} {
			v := panelPresentationFixture(lang, "monitoring_retention")
			v.TelemetryRetention.State = state
			v.ConfigWritable = state != "unknown"
			var b bytes.Buffer
			if err := tpl.ExecuteTemplate(&b, "panel.html", v); err != nil {
				t.Fatal(err)
			}
			out := b.String()
			if !strings.Contains(out, `data-telemetry-retention="`+state+`"`) || !strings.Contains(out, panelText(lang, "monitoring_retention")) {
				t.Fatal("missing policy state")
			}
			if v.ConfigWritable != strings.Contains(out, `name="confirm" value="yes" required`) {
				t.Fatal("missing/unauthorized confirmation")
			}
			if state == "unknown" && strings.Contains(out, `action="/monitoring/retention"`) {
				t.Fatal("unknown policy mutation controls")
			}
		}
	}
}

// Real private PostgreSQL, a real generation manager, protected config file
// and the ordinary Owner HTTP form. No installed Controller or live data.
func TestNativePanelTelemetryRetention(t *testing.T) {
	dsn := os.Getenv("NODRIX_TEST_TELEMETRY_RETENTION_DSN")
	if dsn == "" {
		t.Skip("requires private PostgreSQL telemetry retention fixture")
	}
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil || cfg.Database != "nodrix_stage_b_test_telemetry_retention" || !filepath.IsAbs(cfg.Host) || cfg.Password != "" {
		t.Fatal("select empty private retention database")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	must := func(e error) {
		t.Helper()
		if e != nil {
			t.Fatal(e)
		}
	}
	db, err := pgx.ConnectConfig(ctx, cfg)
	must(err)
	defer db.Close(ctx)
	var count int
	must(db.QueryRow(ctx, "SELECT count(*) FROM pg_catalog.pg_tables WHERE schemaname='public'").Scan(&count))
	if count != 0 {
		t.Fatal("fixture not empty")
	}
	root := t.TempDir()
	const epoch, node, stream = "fixture-retention-epoch", "fixture-retention-node", "fixture-retention-stream"
	material := recoveryRuntimeMaterial(t, root, epoch, dsn)
	path := installRecoveryRuntimeMaterial(t, root, material)
	r, err := openControllerRuntime(ctx, path)
	must(err)
	defer r.store.Close()
	s := r.store
	secret, cert := strings.Repeat("fixture-retention-join-", 4), protocol.Digest([]byte(node))
	must(s.Register(ctx, protocol.NodeRegistration{Node: node, CertificateSHA256: cert, JoinSHA256: protocol.Digest([]byte(secret)), ExpiresAt: time.Now().Add(time.Hour).Format(time.RFC3339)}))
	n, err := s.Inventory(ctx, node)
	must(err)
	_, err = s.Join(ctx, cert, protocol.Join{Version: protocol.Version, Node: node, Epoch: epoch, WriterGeneration: n.WriterGeneration, Secret: secret})
	must(err)
	must(s.Enqueue(ctx, protocol.Command{ID: "fixture-retention-job", Node: node, Action: "ensure", Resource: protocol.Resource{Engine: "address", Instance: "fixture", Address: &protocol.LogicalAddress{IP: "192.0.2.1"}}}, "fixture-owner"))
	polled, err := s.Poll(ctx, node, protocol.PollRequest{Version: protocol.Version, Node: node, Epoch: epoch, WriterGeneration: n.WriterGeneration, ConfiguredAdapters: []string{"address"}})
	must(err)
	if len(polled.Commands) != 1 {
		t.Fatal("missing fixture command")
	}
	receipt := protocol.NewReceipt(polled.Commands[0], "verified", "synthetic retention fixture")
	receipt.Observed = "present"
	must(s.AcceptReceipt(ctx, node, receipt))
	jobs, err := s.ListJobs(ctx, controller.BrowseQuery{Node: node})
	must(err)
	publish := func(seq int64) {
		t.Helper()
		now := time.Now().UTC()
		sample := evidence.NodeResourceEvidence{Node: node, Epoch: epoch, Resource: protocol.TelemetryNodeResource, StartedAt: now.Add(-time.Second), ObservedAt: now, BootID: opsReading("fixture-boot"), MountNamespace: opsReading("mnt:[1]"), NetworkNamespace: opsReading("net:[2]"), TimeNamespace: opsReading("time:[3]"), Memory: opsReading(evidence.NodeMemoryReading{Source: "linux_proc_meminfo", Total: opsPtr(uint64(1000)), Available: opsPtr(uint64(500))}), CPU: evidence.ResourceReading[evidence.NodeCPUReading]{State: "unknown", Reason: "fixture"}, Network: evidence.ResourceReading[evidence.NodeNetworkReading]{State: "unknown", Reason: "fixture"}, Filesystems: []evidence.NodeFilesystemObservation{}}
		raw, e := json.Marshal(sample)
		must(e)
		_, e = s.AcceptTelemetry(ctx, node, protocol.TelemetryPublication{TelemetryPosition: protocol.TelemetryPosition{Version: protocol.Version, Node: node, Epoch: epoch, Stream: stream, Sequence: seq, LastSequence: seq, PayloadSHA256: protocol.Digest(raw)}, Observation: raw})
		must(e)
	}
	publish(1)
	publish(2)
	publish(3)
	age := func(seq int64) {
		t.Helper()
		_, e := db.Exec(ctx, "UPDATE telemetry_observations SET received_at=clock_timestamp()-interval '3 hours' WHERE node=$1 AND stream=$2 AND sequence=$3", node, stream, seq)
		must(e)
	}
	age(1)
	age(2)
	history := func() []controller.TelemetryHistoryRow {
		t.Helper()
		page, e := s.ListTelemetryHistory(ctx, node, url.Values{"limit": {"100"}})
		must(e)
		return page.Observations
	}
	m := newBackupManager(r, path)
	runCtx, stop := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { defer close(done); m.run(runCtx) }()
	defer func() { stop(); <-done }()
	<-m.ready
	p := openPanelTestClient(t, ctx, panelTestConfig(t, root), m, "")
	p.login()
	g, _ := m.snapshot()
	if !g.telemetryRetentionInvalid || g.telemetryRetention != nil {
		t.Fatal("invalid policy activated")
	}
	requirePanelText(t, p.get("/monitoring/retention?lang=en", 200), "Invalid policy; automatic deletion disabled")
	// An unrelated settings edit preserves invalid optional retention.
	must(m.apply(ctx, g.revision, func(fields map[string]json.RawMessage) error {
		return updatePolicyRow(fields, "backup_schedules", "", func(row map[string]json.RawMessage) error {
			setPolicy(row, "catalog", root)
			setPolicy(row, "interval", "24h")
			setPolicy(row, "paused", true)
			return nil
		})
	}))
	g, _ = m.snapshot()
	if !g.telemetryRetentionInvalid || len(history()) != 3 {
		t.Fatal("unrelated edit changed retention")
	}
	form := url.Values{"revision": {g.revision}, "mode": {"enable"}, "max_age": {"1h"}, "sweep_interval": {"1h"}, "batch_rows": {"1"}}
	p.post("/monitoring/retention", form, 422)
	form.Set("confirm", "yes")
	form.Set("max_age", "bad")
	failed, _ := p.post("/monitoring/retention", form, 422)
	requirePanelText(t, failed, `name="max_age"`)
	requirePanelText(t, failed, `value="bad"`)
	localized := switchFixtureView(t, p, failed, "fa", 422)
	requirePanelText(t, localized, `value="bad"`)
	form.Set("max_age", "1h")
	form.Set("revision", "stale")
	p.post("/monitoring/retention", form, 422)
	current, _ := m.snapshot()
	if current.revision != g.revision || len(history()) != 3 {
		t.Fatal("invalid or stale request changed policy/history")
	}
	form.Set("revision", g.revision)
	p.post("/monitoring/retention", form, 303)
	g, _ = m.snapshot()
	if g.telemetryRetention == nil || g.telemetryRetention.MaxAge != time.Hour || g.telemetryRetention.BatchRows != 1 {
		t.Fatal("effective policy not saved")
	}
	requirePanelText(t, p.get("/monitoring/retention?lang=en", 200), "Automatic deletion configured")
	deadline := time.Now().Add(5 * time.Second)
	for len(history()) != 1 {
		if time.Now().After(deadline) {
			t.Fatal("retention did not drain expired history")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if history()[0].Sequence != 3 {
		t.Fatal("fresh observation not preserved")
	}
	page, err := s.ListTelemetryStreams(ctx, node, "limit=100")
	must(err)
	if len(page.Streams) != 1 || page.Streams[0].AcceptedSequence != 3 || page.Streams[0].PrunedCount != 2 {
		t.Fatal("stream frontier not preserved")
	}
	// Make the last observation eligible only for a NEW cutoff, even if
	// the first sweep still has a final zero-row batch in flight.
	_, err = db.Exec(ctx, "UPDATE telemetry_observations SET received_at=clock_timestamp()-interval '1 hour' WHERE node=$1 AND stream=$2 AND sequence=3", node, stream)
	must(err)
	must(m.apply(ctx, g.revision, func(fields map[string]json.RawMessage) error {
		return updatePolicyRow(fields, "backup_schedules", g.schedules[0].ID, func(row map[string]json.RawMessage) error {
			setPolicy(row, "interval", "12h")
			return nil
		})
	}))
	g, _ = m.snapshot()
	time.Sleep(120 * time.Millisecond)
	if rows := history(); len(rows) != 1 || rows[0].Sequence != 3 {
		t.Fatal("unrelated settings edit triggered telemetry deletion before the next sweep")
	}
	_, err = db.Exec(ctx, "UPDATE telemetry_observations SET received_at=clock_timestamp() WHERE node=$1 AND stream=$2 AND sequence=3", node, stream)
	must(err)
	p.post("/monitoring/retention", url.Values{"revision": {g.revision}, "mode": {"disable"}}, 303)
	g, _ = m.snapshot()
	if g.telemetryRetention != nil || g.telemetryRetentionInvalid {
		t.Fatal("policy not disabled")
	}
	requirePanelText(t, p.get("/monitoring/retention?lang=en", 200), "Automatic deletion disabled")
	publish(4)
	age(4)
	time.Sleep(120 * time.Millisecond)
	if len(history()) != 2 {
		t.Fatal("old worker continued after disable")
	}
	// A generation change drains one admitted SQL batch, not the whole
	// expired backlog. Hold an observation row (not its stream lock)
	// to establish the exact in-flight DELETE boundary.
	publish(5)
	age(5)
	observer, err := pgx.ConnectConfig(ctx, cfg)
	must(err)
	defer observer.Close(ctx)
	hold, err := db.Begin(ctx)
	must(err)
	defer hold.Rollback(ctx)
	var locked int64
	must(hold.QueryRow(ctx, "SELECT sequence FROM telemetry_observations WHERE node=$1 AND stream=$2 AND sequence=4 FOR UPDATE", node, stream).Scan(&locked))
	form.Set("revision", g.revision)
	form.Set("sweep_interval", "20ms")
	p.post("/monitoring/retention", form, 303)
	g, _ = m.snapshot()
	wait := func(what string, predicate func() bool) {
		t.Helper()
		deadline := time.Now().Add(2 * time.Second)
		for !predicate() {
			if time.Now().After(deadline) {
				t.Fatal(what)
			}
			time.Sleep(5 * time.Millisecond)
		}
	}
	wait("admitted deletion did not wait for row lock", func() bool {
		var blocked int
		must(observer.QueryRow(ctx, "SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() AND pid<>pg_backend_pid() AND wait_event_type='Lock' AND query LIKE '%DELETE FROM telemetry_observations%'").Scan(&blocked))
		return blocked > 0
	})
	disable, err := telemetryRetentionEdit(url.Values{"mode": {"disable"}}, time.Second)
	must(err)
	disabled := make(chan error, 1)
	go func(rev string) { disabled <- m.apply(ctx, rev, disable) }(g.revision)
	wait("generation did not close admission", func() bool { _, applying, uncertain := m.generationState(); return applying && !uncertain })
	select {
	case err := <-disabled:
		t.Fatalf("policy changed before admitted batch drained: %v", err)
	default:
	}
	disk, err := os.ReadFile(path)
	must(err)
	if !bytes.Equal(disk, g.material.Config) {
		t.Fatal("configuration published before drain")
	}
	must(hold.Rollback(ctx))
	select {
	case err := <-disabled:
		must(err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	g, _ = m.snapshot()
	rows := history()
	if len(rows) != 2 || rows[0].Sequence != 5 && rows[1].Sequence != 5 || g.telemetryRetention != nil {
		t.Fatal("old generation admitted another batch after stop")
	}
	after, err := s.ListJobs(ctx, controller.BrowseQuery{Node: node})
	must(err)
	if !reflect.DeepEqual(jobs.Items, after.Items) {
		t.Fatal("retention touched management records")
	}
	raw, err := os.ReadFile(path)
	must(err)
	if !bytes.Equal(raw, g.material.Config) || strings.Contains(string(raw), `"telemetry_retention"`) || len(g.schedules) != 1 || !g.schedules[0].Paused {
		t.Fatal("persisted generation/other settings mismatch")
	}
	t.Log("NATIVE_TELEMETRY_RETENTION_PANEL_PASS: protected generation, invalid and stale rejection, explicit confirmation, actual receipt-age pruning, unrelated edit preserved cadence, retained frontier/jobs, disable, admitted batch drain and persisted readback")
}
