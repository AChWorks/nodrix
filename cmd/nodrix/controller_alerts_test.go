package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/AChWorks/nodrix/internal/recovery"
	"github.com/jackc/pgx/v5"
)

func fixtureAlertConfig(base, tokenFile string) json.RawMessage {
	raw, _ := json.Marshal(map[string]any{
		"enabled": false, "activation": "fixture-a",
		"channels": []any{map[string]any{"id": "telegram", "interval": "5ms", "retry_initial": "10ms", "retry_maximum": "1s", "paused": true, "telegram": map[string]any{"base_url": base, "bot_id": 123, "chat_id": "-123", "token_file": tokenFile}}},
		"routes":   []any{map[string]any{"channel": "telegram", "match": map[string]any{"policy": "fixture-policy", "events": []string{"open", "resolved"}}}},
	})
	return raw
}
func fixtureAlertControllerConfig(alerts json.RawMessage) []byte {
	return []byte(`{"epoch":"alert-config-fixture","request_bytes":4096,"request_timeout":"5s","alerting":` + string(alerts) + `}`)
}
func TestAlertConfigurationAndRestore(t *testing.T) {
	raw := fixtureAlertConfig("http://127.0.0.1:9/private-fixture", "/private/credential-reference")
	c, err := parseAlertConfiguration(raw)
	if err != nil || c == nil || c.enabled || len(c.channels) != 1 || !c.channels[0].paused || len(c.routing.Routes) != 1 {
		t.Fatal(c, err)
	}
	if v, err := parseAlertConfiguration(nil); v != nil || err != nil {
		t.Fatal(v, err)
	}
	for _, bad := range []string{
		`{}`, strings.ReplaceAll(string(raw), `"interval":"5ms"`, `"interval":"0s"`),
		strings.ReplaceAll(string(raw), `"events":["open","resolved"]`, `"events":["invalid"]`),
		strings.ReplaceAll(string(raw), `"token_file":`, `"raw_token":`),
		strings.ReplaceAll(string(raw), `"channel":"telegram"`, `"channel":"missing"`),
	} {
		if v, err := parseAlertConfiguration(json.RawMessage(bad)); err == nil || v != nil {
			t.Fatal("invalid configuration accepted")
		}
	}
	original := fixtureAlertControllerConfig(raw)
	runtime, err := decodeControllerRuntimeConfig(original)
	if err != nil {
		t.Fatal(err)
	}
	g := backupGenerationFor(runtime, recovery.Material{Config: original})
	if g.alerts == nil || len(g.failures) != 0 {
		t.Fatal(g.failures)
	}
	m := &backupManager{current: g}
	report, err := m.alertConfiguration(context.Background())
	if err != nil || !report.Configured || report.Enabled || len(report.Channels) != 1 || !report.Channels[0].Paused {
		t.Fatal(report, err)
	}
	encoded, _ := json.Marshal(report)
	if bytes.Contains(encoded, []byte("private-fixture")) || bytes.Contains(encoded, []byte("credential-reference")) || bytes.Contains(encoded, []byte("-123")) {
		t.Fatal("sensitive channel configuration exposed")
	}
	staged, err := prepareControllerRestoreConfig(original, "/tmp/staged", controllerRestoreBinding{})
	if err != nil {
		t.Fatal(err)
	}
	restored, err := decodeControllerRuntimeConfig(staged)
	if err != nil || len(restored.Alerting) != 0 || bytes.Contains(staged, []byte("credential-reference")) {
		t.Fatal("archived alert authority restored", err)
	}
	// Invalid alert settings must not prevent independent policy parsing.
	runtime.Alerting = json.RawMessage(`{"enabled":true}`)
	g = backupGenerationFor(runtime, recovery.Material{Config: original})
	m.current = g
	report, err = m.alertConfiguration(context.Background())
	if err != nil || report.Configured || !report.Invalid {
		t.Fatal(report, err)
	}
}

// Existing generation manager and owner-local API with real PostgreSQL
// and a loopback Bot API. No installed or production config is touched.
func TestConfiguredAlertOwnerWorkflow(t *testing.T) {
	dsn := os.Getenv("NODRIX_TEST_ALERT_CONFIG_DSN")
	if dsn == "" {
		t.Skip("requires private alert configuration fixture")
	}
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil || cfg.Database != "nodrix_stage_b_test_alert_config" || !filepath.IsAbs(cfg.Host) {
		t.Fatal("select private empty alert fixture")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)
	var count int
	if err = conn.QueryRow(ctx, "SELECT count(*) FROM pg_catalog.pg_tables WHERE schemaname='public'").Scan(&count); err != nil || count != 0 {
		t.Fatal("fixture must be empty", err)
	}
	store, err := controller.Open(ctx, dsn, "alert-config-fixture")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	var calls atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/bot123:fixture-config-secret/sendMessage" {
			t.Error("wrong fixture provider")
			w.WriteHeader(400)
			return
		}
		n := calls.Add(1)
		fmt.Fprintf(w, `{"ok":true,"result":{"message_id":%d,"chat":{"id":-123}}}`, n)
	}))
	defer server.Close()
	dir := t.TempDir()
	token := filepath.Join(dir, "credential")
	if err = os.WriteFile(token, []byte("123:fixture-config-secret"), 0600); err != nil {
		t.Fatal(err)
	}
	raw := fixtureAlertControllerConfig(fixtureAlertConfig(server.URL, token))
	path := filepath.Join(dir, "controller.json")
	if err = os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	runtime, err := decodeControllerRuntimeConfig(raw)
	if err != nil {
		t.Fatal(err)
	}
	m := newBackupManager(&controllerRuntime{loadedController: &loadedController{config: runtime, material: recovery.Material{Config: raw}}, store: store}, path)
	stop, halt := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { defer close(done); m.run(stop) }()
	defer func() { halt(); <-done }()
	<-m.ready
	h := store.Local(5*time.Second, controller.AlertLocalOperations{Configuration: m.alertConfiguration, Test: m.testAlert})
	request := func(method, path string, value any, want int) *httptest.ResponseRecorder {
		t.Helper()
		raw, _ := json.Marshal(value)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(method, path, bytes.NewReader(raw)))
		if w.Code != want {
			t.Fatal(method, path, w.Code, w.Body.String())
		}
		return w
	}
	var report controller.AlertConfigurationReport
	w := request("GET", "/v1/monitoring/alert-configuration", nil, 200)
	if json.Unmarshal(w.Body.Bytes(), &report) != nil || report.Enabled || len(report.Channels) != 1 || !report.Channels[0].Paused || bytes.Contains(w.Body.Bytes(), []byte(token)) || bytes.Contains(w.Body.Bytes(), []byte("fixture-config-secret")) {
		t.Fatal("safe configured report", w.Body.String())
	}
	d := report.Channels[0].Destination
	q := controller.AlertTestRequest{ID: "fixture-test", Activation: report.Routing.Activation, Channel: d.ID, DestinationKey: d.Key}
	bad := q
	bad.DestinationKey = protocol.Digest([]byte("wrong"))
	request("POST", "/v1/monitoring/alert-test", bad, 409)
	request("POST", "/v1/monitoring/alert-test", map[string]any{"id": "fixture", "token": "raw"}, 400)
	if calls.Load() != 0 {
		t.Fatal("invalid test sent")
	}
	// Queue a distinct obligation; a disabled/paused generation performs
	// no automatic work. The explicit test sends only its selected row.
	queued, err := store.EnqueueAlertTest(ctx, report.Routing, d.ID, "fixture-queued")
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(30 * time.Millisecond)
	if calls.Load() != 0 {
		t.Fatal("disabled generation dispatched")
	}
	var test controller.AlertDelivery
	w = request("POST", "/v1/monitoring/alert-test", q, 200)
	if json.Unmarshal(w.Body.Bytes(), &test) != nil || test.State != controller.DeliveryDelivered || calls.Load() != 1 || test.ID == queued.ID {
		t.Fatal("targeted test", w.Body.String())
	}
	request("POST", "/v1/monitoring/alert-test", q, 200)
	if calls.Load() != 1 {
		t.Fatal("duplicate owner test")
	}
	g, _ := m.snapshot()
	if err = m.apply(ctx, g.revision, func(fields map[string]json.RawMessage) error {
		var v map[string]any
		if err := json.Unmarshal(fields["alerting"], &v); err != nil {
			return err
		}
		v["enabled"] = true
		v["channels"].([]any)[0].(map[string]any)["paused"] = false
		fields["alerting"], err = json.Marshal(v)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	for ctx.Err() == nil {
		v, err := store.ReadAlertDelivery(ctx, queued.ID, 0, 1)
		if err != nil {
			t.Fatal(err)
		}
		if v.Delivery.State == controller.DeliveryDelivered {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if ctx.Err() != nil || calls.Load() != 2 {
		t.Fatal("enabled generation did not dispatch exactly once", ctx.Err(), calls.Load())
	}
	dailyAlertPanelFixture(t, ctx, m, dailyAlertProbeFixture(t, ctx, m), &calls)
	t.Log("ALERT_CONFIGURED_OWNER_PASS disabled/paused, exact selected test, stable replay, redacted discovery, enabled generation and actual loopback worker delivery")
}
