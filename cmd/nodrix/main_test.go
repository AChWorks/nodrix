package main

import (
	"bytes"
	"context"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"encoding/pem"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
)

func TestManagementOnlyAgentStarts(t *testing.T) {
	for _, name := range []string{"disabled", "enabled", "retry", "independent-route"} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			socket := filepath.Join(dir, "s")
			journal := filepath.Join(dir, "journal.db")
			spoolPath := journal + ".telemetry"
			path := filepath.Join(dir, "agent.json")
			conf := map[string]any{
				"node": "management-only", "epoch": "test-epoch", "journal": journal,
				"socket": socket, "request_bytes": 65536, "effect_timeout": "1s",
			}
			if name == "independent-route" {
				conf["route_bindings"] = true
			}
			if name != "disabled" {
				conf["telemetry"] = map[string]any{"sample_delay": "20ms", "sample_timeout": "1s", "buffer_bytes": 4096}
			}
			if name == "retry" {
				// A foreign path blocks telemetry initialization only.
				if err := os.Mkdir(spoolPath, 0700); err != nil {
					t.Fatal(err)
				}
			}
			writeConfig(t, path, conf)
			stop := startConfigAgent(t, path, socket)
			defer stop()
			deadline := time.NewTimer(5 * time.Second)
			defer deadline.Stop()
			if name == "disabled" {
				if _, err := os.Stat(spoolPath); !os.IsNotExist(err) {
					t.Fatalf("omitted telemetry created spool: %v", err)
				}
				return
			}
			if name == "retry" {
				// Remove only the test-owned empty directory, leaving Agent running.
				if err := os.Remove(spoolPath); err != nil {
					t.Fatal(err)
				}
			}
			u := url.URL{Scheme: "file", Path: spoolPath, RawQuery: "mode=ro"}
			for {
				db, err := sql.Open("sqlite", u.String())
				var node, epoch, stream string
				if err == nil {
					err = db.QueryRow("SELECT node,epoch,stream FROM telemetry_identity").Scan(&node, &epoch, &stream)
					db.Close()
				}
				if err == nil && node == "management-only" && epoch == "test-epoch" && stream != "" {
					break
				}
				select {
				case <-deadline.C:
					t.Fatal("telemetry worker did not recover/init", err)
				case <-time.After(10 * time.Millisecond):
				}
			}
		})
	}
}

func TestRegistryOnlyRequiresActualDependencies(t *testing.T) {
	r, err := agentRegistry(agentConfig{})
	if err != nil || len(r.Configured()) != 0 || r.Configured() == nil {
		t.Fatal("empty registry should be available", r, err)
	}
	r, err = agentRegistry(agentConfig{LogicalAddressIP: "/opt/installed/bin/ip"})
	if err != nil || len(r.Configured()) != 1 || r.Configured()[0] != "address" {
		t.Fatal("operator-selected executable path was not retained", r, err)
	}
	r, err = agentRegistry(agentConfig{RouteBindings: true})
	if err != nil || !reflect.DeepEqual(r.Configured(), []string{"route"}) {
		t.Fatal("route registration must not require STL", r, err)
	}
	r, err = agentRegistry(agentConfig{RouteBindings: true, LogicalAddressIP: "/opt/installed/bin/ip"})
	if err != nil || !reflect.DeepEqual(r.Configured(), []string{"address", "route"}) {
		t.Fatal("route must reuse the selected independent native address client", r, err)
	}
	if _, err = r.ResolveRouteAttachment(context.Background(), protocol.AttachmentRef{Engine: "stl", Instance: "missing"}); err == nil {
		t.Fatal("route discovery must not invent an absent provider or attachment")
	}
}

func TestRegistryNativeInstanceSelections(t *testing.T) {
	raw := `{"backhaul":{"binary":"/default","instances":{"chosen":{"binary":"/selected","digest":"digest","template":"/selected@.service","template_digest":"template"}}},"frp":{"server":{"binary":"/server","instances":{"chosen":{"binary":"/frps","digest":"server","template":"/frps@.service","template_digest":"template"}}},"client":{"binary":"/client"}}}`
	var c agentConfig
	if err := decodeConfig(strings.NewReader(raw), &c); err != nil {
		t.Fatal(err)
	}
	r, err := agentRegistry(c)
	if err != nil {
		t.Fatal(err)
	}
	bh := r["backhaul"].(engine.Backhaul)
	frp := r["frp"].(engine.FRP)
	if bh.Binary != "/default" || bh.Instances["chosen"].Binary != "/selected" ||
		frp.Server.Instances["chosen"].Binary != "/frps" || frp.Client.Binary != "/client" || frp.Client.Instances != nil {
		t.Fatal("selected native deployment config not preserved")
	}
}

// Use the actual optional-section decoder, management socket and one-shot
// recovery path. Short fixture paths also exercise Linux Unix sockets when
// the Go build/test cache is placed in a deep work directory.
func TestOptionalTelemetryConfig(t *testing.T) {
	for _, tc := range []struct {
		name, raw string
		invalid   bool
	}{
		{"omit", "", false},
		{"null", "null", false},
		{"duration", `{"sample_delay":"1s","sample_timeout":"bad","buffer_bytes":4096}`, true},
		{"type", `{"sample_delay":"1s","sample_timeout":"1s","buffer_bytes":"4096"}`, true},
		{"scalar", `42`, true},
		{"unknown", `{"sample_delay":"1s","sample_timeout":"1s","buffer_bytes":4096,"unexpected":true}`, true},
		{"missing", `{"sample_timeout":"1s","buffer_bytes":4096}`, true},
		{"nonpositive", `{"sample_delay":"0s","sample_timeout":"1s","buffer_bytes":4096}`, true},
		{"negative", `{"sample_delay":"1s","sample_timeout":"1s","buffer_bytes":-1}`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, err := os.MkdirTemp("", "ndx-")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := os.RemoveAll(dir); err != nil {
					t.Error(err)
				}
			})
			journal := filepath.Join(dir, "j")
			path := filepath.Join(dir, "c")
			socket := filepath.Join(dir, "s")
			conf := map[string]any{
				"node": "management-only", "epoch": "test-epoch", "journal": journal,
				"socket": socket, "request_bytes": 65536, "effect_timeout": "1s",
			}
			if tc.raw != "" {
				conf["telemetry"] = json.RawMessage(tc.raw)
			}
			writeConfig(t, path, conf)
			var decoded agentConfig
			if err := config(path, &decoded); err != nil {
				t.Fatal("optional section broke strict outer config", err)
			}
			if got, err := parseTelemetry(decoded.Telemetry); got != nil || (err != nil) != tc.invalid {
				t.Fatalf("parse telemetry %+v %v", got, err)
			}
			if err := runNetworkRestore(context.Background(), path); err != nil {
				t.Fatal("optional telemetry blocked boot restore", err)
			}
			var logs bytes.Buffer
			previous := slog.Default()
			slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
			t.Cleanup(func() { slog.SetDefault(previous) })
			stop := startConfigAgent(t, path, socket)
			stop()
			if tc.invalid && (!strings.Contains(logs.String(), "telemetry disabled; invalid optional configuration") || !strings.Contains(logs.String(), "error=")) {
				t.Fatalf("missing disabled-telemetry diagnostic: %s", logs.String())
			}
			if _, err := os.Stat(journal + ".telemetry"); !os.IsNotExist(err) {
				t.Fatalf("disabled telemetry created a spool: %v", err)
			}
		})
	}
}

func writeConfig(t *testing.T, path string, value any) {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
}

func startConfigAgent(t *testing.T, path, socket string) func() {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- runAgent(ctx, path) }()
	stopped := false
	stop := func() {
		if stopped {
			return
		}
		stopped = true
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(5 * time.Second):
			t.Error("agent did not stop")
		}
	}
	t.Cleanup(stop)
	deadline := time.NewTimer(5 * time.Second)
	defer deadline.Stop()
	for {
		conn, err := net.DialTimeout("unix", socket, 50*time.Millisecond)
		if err == nil {
			conn.Close()
			break
		}
		select {
		case err := <-done:
			stopped = true
			cancel()
			t.Fatalf("agent stopped before serving: %v", err)
		case <-deadline.C:
			t.Fatal("management socket unavailable")
		case <-time.After(10 * time.Millisecond):
		}
	}
	tr := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", socket)
	}}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: time.Second}
	resp, err := client.Post("http://local/v1/operations", "application/json", strings.NewReader("invalid"))
	if err != nil {
		t.Fatal("local management request failed", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("local management handler returned %d", resp.StatusCode)
	}
	return stop
}

func TestRequiredConfigRemainsStrict(t *testing.T) {
	dir, err := os.MkdirTemp("", "ndx-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(dir); err != nil {
			t.Error(err)
		}
	})
	path := filepath.Join(dir, "config")
	journal, socket := filepath.Join(dir, "j"), filepath.Join(dir, "s")
	for _, fixture := range []struct {
		fields      string
		decodeFails bool
	}{
		{`"effect_timeout":"bad"`, true},
		{`"effect_timeout":0`, true},
		{`"effect_timeout":"0s"`, false},
		{`"effect_timeout":"1s","unknown_outer_field":true`, true},
		{`"effect_timeout":"1s","tls":{"unknown_nested_field":true}`, true},
	} {
		raw := `{"node":"node-a","epoch":"epoch-a","journal":"` + journal + `","socket":"` + socket + `","request_bytes":4096,"telemetry":{"sample_timeout":"bad"},` + fixture.fields + `}`
		if err := os.WriteFile(path, []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
		var decoded agentConfig
		if err := config(path, &decoded); (err != nil) != fixture.decodeFails {
			t.Fatalf("strict outer config changed for %s: %v", fixture.fields, err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		agentErr := runAgent(ctx, path)
		cancel()
		if agentErr == nil {
			t.Fatalf("agent accepted %s", fixture.fields)
		}
		if err := runNetworkRestore(context.Background(), path); err == nil {
			t.Fatalf("restore accepted %s", fixture.fields)
		}
	}
	if _, err := os.Stat(journal); !os.IsNotExist(err) {
		t.Fatal("invalid mandatory config opened journal", err)
	}
}

func TestTelemetryRemoteSync(t *testing.T) {
	dir, err := os.MkdirTemp("", "ndx-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(dir); err != nil {
			t.Error(err)
		}
	})
	var conflict, transient, advertised atomic.Bool
	var latest atomic.Pointer[protocol.AgentRuntimeReport]
	var sends atomic.Int32
	// This is a trusted loopback TLS session/poll fixture, not a test of
	// deployed PKI, enrollment, or Controller database behavior.
	newServer := func(t *testing.T, polled chan struct{}, published chan protocol.TelemetryPublication) (*httptest.Server, string, string) {
		t.Helper()
		server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/v1/session":
				json.NewEncoder(w).Encode(protocol.JoinResult{Version: protocol.Version, Node: "node-a", Epoch: "epoch-a", AgentRuntime: true, TelemetryRuntime: advertised.Load(), AgentUpdate: advertised.Load(), TelemetryChanges: advertised.Load()})
			case "/v1/poll":
				var req protocol.PollRequest
				if json.NewDecoder(r.Body).Decode(&req) != nil || req.Validate() != nil || req.Node != "node-a" || req.Epoch != "epoch-a" {
					http.Error(w, "invalid poll", 400)
					return
				}
				latest.Store(req.Runtime)
				json.NewEncoder(w).Encode(protocol.PollResult{Version: protocol.Version, Epoch: "epoch-a"})
				select {
				case polled <- struct{}{}:
				default:
				}
			case "/v1/telemetry":
				var p protocol.TelemetryPublication
				if json.NewDecoder(r.Body).Decode(&p) != nil || p.Validate() != nil || p.Node != "node-a" || p.Epoch != "epoch-a" {
					http.Error(w, "invalid telemetry", 400)
					return
				}
				sends.Add(1)
				if conflict.Load() {
					http.Error(w, "fixture restore conflict", 409)
				} else if transient.Load() {
					http.Error(w, "fixture transient failure", 503)
				} else {
					json.NewEncoder(w).Encode(p.TelemetryPosition)
				}
				select {
				case published <- p:
				default:
				}
			default:
				http.NotFound(w, r)
			}
		}))
		t.Cleanup(server.Close)
		cert := filepath.Join(t.TempDir(), "cert.pem")
		key := filepath.Join(t.TempDir(), "key.pem")
		pair := server.TLS.Certificates[0]
		encodedKey, err := x509.MarshalPKCS8PrivateKey(pair.PrivateKey)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: pair.Certificate[0]}), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(key, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: encodedKey}), 0600); err != nil {
			t.Fatal(err)
		}
		return server, cert, key
	}
	for _, fixture := range []struct {
		name, raw string
		enabled   bool
	}{
		{"disabled", `null`, false},
		{"invalid", `{"sample_timeout":"bad"}`, false},
		{"legacy", `null`, false},
		{"spool-retry", `{"sample_delay":"20ms","sample_timeout":"1s","buffer_bytes":4096,"stl_links":false}`, true},
		{"delivery-retry", `{"sample_delay":"20ms","sample_timeout":"1s","buffer_bytes":4096,"stl_links":false}`, true},
		{"node", `{"sample_delay":"20ms","sample_timeout":"1s","buffer_bytes":1048576,"stl_links":"PRIVATE_INVALID_STL","node_resources":{}}`, true},
		{"valid", `{"sample_delay":"20ms","sample_timeout":"1s","buffer_bytes":4096,"stl_links":false}`, true},
		{"conflicted", `{"sample_delay":"20ms","sample_timeout":"1s","buffer_bytes":4096,"stl_links":false}`, true},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			polled := make(chan struct{}, 1)
			published := make(chan protocol.TelemetryPublication, 1)
			server, cert, key := newServer(t, polled, published)
			sub := filepath.Join(dir, fixture.name)
			if err := os.Mkdir(sub, 0700); err != nil {
				t.Fatal(err)
			}
			journal, socket, path := filepath.Join(sub, "j"), filepath.Join(sub, "s"), filepath.Join(sub, "c")
			writeConfig(t, path, map[string]any{
				"node": "node-a", "epoch": "epoch-a", "journal": journal, "socket": socket,
				"request_bytes": 65536, "effect_timeout": "1s", "request_timeout": "1s",
				"poll_interval": "20ms", "parallelism": 1, "controller_url": server.URL,
				"tls":       tlsFiles{Cert: cert, Key: key, CA: cert},
				"telemetry": json.RawMessage(fixture.raw),
			})
			conflict.Store(fixture.name == "conflicted")
			transient.Store(fixture.name == "delivery-retry")
			advertised.Store(fixture.name != "legacy")
			latest.Store(nil)
			if fixture.name == "spool-retry" {
				if err := os.Mkdir(journal+".telemetry", 0700); err != nil {
					t.Fatal(err)
				}
			}
			waitReport := func(what string, predicate func(*protocol.AgentRuntimeReport) bool) {
				t.Helper()
				deadline := time.Now().Add(8 * time.Second)
				for {
					if r := latest.Load(); r != nil && predicate(r) {
						return
					}
					if time.Now().After(deadline) {
						t.Fatalf("%s: report=%+v", what, latest.Load())
					}
					time.Sleep(10 * time.Millisecond)
				}
			}
			waitTelemetry := func(what string, predicate func(*protocol.TelemetryRuntimeReport) bool) {
				t.Helper()
				waitReport(what, func(r *protocol.AgentRuntimeReport) bool {
					return r.Telemetry != nil && r.Telemetry.Validate() == nil && predicate(r.Telemetry)
				})
			}
			var c agentConfig
			if err := config(path, &c); err != nil {
				t.Fatal(err)
			}
			base := baseTelemetryConfiguration(c)
			stop := startConfigAgent(t, path, socket)
			defer stop()
			select {
			case <-polled:
			case <-time.After(5 * time.Second):
				t.Fatal("telemetry blocked remote sync")
			}
			if fixture.name != "legacy" {
				waitReport("negotiated exact selection", func(r *protocol.AgentRuntimeReport) bool {
					return r.TelemetryChanges && r.Telemetry != nil && r.Telemetry.MatchesSelection(base)
				})
			}
			switch fixture.name {
			case "legacy":
				waitReport("legacy peer", func(r *protocol.AgentRuntimeReport) bool { return r.Telemetry == nil })
			case "disabled", "invalid":
				waitTelemetry("explicit disabled or invalid selection", func(r *protocol.TelemetryRuntimeReport) bool {
					return r.Configuration == fixture.name && r.Collector == "disabled" && r.Delivery == "disabled" && r.Settings == nil
				})
			case "spool-retry":
				waitTelemetry("actual spool error", func(r *protocol.TelemetryRuntimeReport) bool {
					return r.Collector == "spool_unavailable" && r.Delivery == "not_started"
				})
				if err := os.Remove(journal + ".telemetry"); err != nil {
					t.Fatal(err)
				}
			case "delivery-retry":
				waitTelemetry("actual delivery retry", func(r *protocol.TelemetryRuntimeReport) bool {
					return r.Delivery == "retrying" && r.Collector == "running"
				})
				transient.Store(false)
			}
			if fixture.enabled {
				var initial protocol.TelemetryPublication
				select {
				case initial = <-published:
					if fixture.name != "node" && (initial.Sequence != 0 || initial.LastSequence != 0 || initial.Dropped != 0 || !protocol.ValidID(initial.Stream)) {
						t.Fatal("unexpected initial status", initial)
					}
				case <-time.After(5 * time.Second):
					t.Fatal("valid telemetry runtime did not publish")
				}
				switch fixture.name {
				case "conflicted":
					waitTelemetry("durable conflict reported", func(r *protocol.TelemetryRuntimeReport) bool {
						return r.Delivery == "reconciliation_required" && r.Collector == "running"
					})
				case "node":
					// A data source may publish before its first status.
					// Prove an actual observation separately from status-only cases.
					deadline := time.After(5 * time.Second)
					for initial.Sequence == 0 {
						select {
						case initial = <-published:
						case <-deadline:
							t.Fatal("node resource observation was not published")
						}
					}
					if len(initial.Observation) == 0 {
						t.Fatal("node resource publication missing observation", initial)
					}
					waitTelemetry("native collection after partial config", func(r *protocol.TelemetryRuntimeReport) bool {
						return r.Configuration == "partial" && r.Collector == "running" && r.LastCollection == "buffered" && r.Delivery == "acknowledged" && r.Settings.Sources.NodeResources == "enabled" && r.Settings.Sources.STLLinks == "invalid"
					})
				default:
					waitTelemetry("active collector and status acknowledgement without samples", func(r *protocol.TelemetryRuntimeReport) bool {
						return r.Configuration == "configured" && r.Collector == "running" && r.LastCollection == "none" && r.Delivery == "acknowledged" && r.Settings.Sources.NodeResources == "disabled"
					})
				}
				if fixture.name == "conflicted" {
					// The handler event alone does not prove the client
					// received the response. Observe the durable latch
					// before restarting; cancellation-at-response is
					// independently covered by the sender regression.
					check := func() bool {
						t.Helper()
						db, err := sql.Open("sqlite", journal+".telemetry")
						if err != nil {
							t.Fatal(err)
						}
						defer db.Close()
						var found bool
						err = db.QueryRow("SELECT conflicted_at IS NOT NULL FROM telemetry_delivery WHERE singleton=1").Scan(&found)
						return err == nil && found
					}
					deadline := time.Now().Add(5 * time.Second)
					for !check() {
						if time.Now().After(deadline) {
							t.Fatal("runtime conflict not persisted")
						}
						time.Sleep(5 * time.Millisecond)
					}
					stop()
					before := sends.Load()
					conflict.Store(false)
					select {
					case <-polled:
					default:
					}
					var logs bytes.Buffer
					prior := slog.Default()
					slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
					t.Cleanup(func() { slog.SetDefault(prior) })
					latest.Store(nil)
					restarted := startConfigAgent(t, path, socket)
					waitTelemetry("persisted conflict after restart", func(r *protocol.TelemetryRuntimeReport) bool {
						return r.Delivery == "reconciliation_required" && r.Collector == "running"
					})
					for n := 0; n < 3; n++ {
						select {
						case <-polled:
						case <-time.After(5 * time.Second):
							t.Fatal("conflict prevented restarted management")
						}
					}
					restarted()
					if sends.Load() != before {
						t.Fatal("restarted Agent published conflicted stream")
					}
					if !strings.Contains(logs.String(), "telemetry stream requires explicit reconciliation") {
						t.Fatal("persisted conflict not diagnosed on startup", logs.String())
					}
					if !check() {
						t.Fatal("restart lost durable conflict")
					}
				}
			} else {
				stop()
				if _, err := os.Stat(journal + ".telemetry"); !os.IsNotExist(err) {
					t.Fatal("invalid config created spool", err)
				}
				select {
				case p := <-published:
					t.Fatal("invalid telemetry published", p)
				default:
				}
			}
		})
	}
	t.Run("override-lifecycle", func(t *testing.T) {
		polled := make(chan struct{}, 1)
		published := make(chan protocol.TelemetryPublication, 1)
		sub := filepath.Join(dir, "override")
		if err := os.Mkdir(sub, 0700); err != nil {
			t.Fatal(err)
		}
		journal, socket, path := filepath.Join(sub, "j"), filepath.Join(sub, "s"), filepath.Join(sub, "c")
		startReceiver := func() *httptest.Server {
			server, cert, key := newServer(t, polled, published)
			writeConfig(t, path, map[string]any{"node": "node-a", "epoch": "epoch-a", "journal": journal, "socket": socket, "request_bytes": 65536, "effect_timeout": "1s", "request_timeout": "1s", "poll_interval": "20ms", "parallelism": 1, "controller_url": server.URL, "tls": tlsFiles{Cert: cert, Key: key, CA: cert}})
			return server
		}
		server := startReceiver()
		var c agentConfig
		if err := config(path, &c); err != nil {
			t.Fatal(err)
		}
		base := baseTelemetryConfiguration(c)
		conflict.Store(false)
		transient.Store(false)
		advertised.Store(true)
		wait := func(what string, p func(*protocol.TelemetryRuntimeReport) bool) {
			t.Helper()
			end := time.Now().Add(8 * time.Second)
			for time.Now().Before(end) {
				if r := latest.Load(); r != nil && r.TelemetryChanges && r.Telemetry != nil && p(r.Telemetry) {
					return
				}
				time.Sleep(10 * time.Millisecond)
			}
			t.Fatal(what)
		}
		save := func(selection protocol.TelemetryConfiguration) {
			t.Helper()
			file := filepath.Join(sub, "selection.json")
			writeConfig(t, file, selection)
			var out bytes.Buffer
			if e := runLocalTelemetryConfiguration(context.Background(), []string{"set", "-config", path, "-selection", file}, &out, &out); e != nil {
				t.Fatal(e, out.String())
			}
		}
		latest.Store(nil)
		stop := startConfigAgent(t, path, socket)
		wait("initial inherited disabled selection", func(r *protocol.TelemetryRuntimeReport) bool {
			return r.Configuration == "disabled" && r.MatchesSelection(base)
		})
		stop()
		desired := base.Clone()
		on := true
		off := false
		desired.Override = &protocol.TelemetryOverride{Enabled: true, SampleDelay: "20ms", SampleTimeout: "1s", BufferBytes: 1048576, NodeResources: &on, STLLinks: &off}
		save(desired)
		latest.Store(nil)
		stop = startConfigAgent(t, path, socket)
		wait("loaded enabled override with native acquisition", func(r *protocol.TelemetryRuntimeReport) bool {
			return r.MatchesSelection(desired) && r.LastCollection == "buffered" && r.Delivery == "acknowledged"
		})
		stop()
		// A canceled client can exit while the receiver still decodes its
		// final publication. Drain that receiver before counting sends from
		// the disabled restart. Only the test transport changes.
		server.Close()
		before, e := os.Stat(journal + ".telemetry")
		if e != nil {
			t.Fatal(e)
		}
		desired.Override.Enabled = false
		save(desired)
		server = startReceiver()
		latest.Store(nil)
		count := sends.Load()
		stop = startConfigAgent(t, path, socket)
		wait("loaded disabled override", func(r *protocol.TelemetryRuntimeReport) bool {
			return r.MatchesSelection(desired) && r.Configuration == "disabled"
		})
		time.Sleep(100 * time.Millisecond)
		stop()
		server.Close()
		after, e := os.Stat(journal + ".telemetry")
		if e != nil {
			t.Fatal(e)
		}
		if !os.SameFile(before, after) {
			t.Error("disable changed spool identity")
		}
		if delta := sends.Load() - count; delta != 0 {
			t.Errorf("disabled Agent sent %d telemetry publications", delta)
		}
	})
}

func TestOptionalRetentionConfig(t *testing.T) {
	for _, fixture := range []struct {
		name, raw        string
		enabled, invalid bool
	}{
		{"omitted", "", false, false},
		{"null", "null", false, false},
		{"valid", `{"max_age":"720h","sweep_interval":"5m","batch_rows":2000}`, true, false},
		{"zero_age", `{"max_age":"0s","sweep_interval":"5m","batch_rows":2000}`, false, true},
		{"unknown", `{"max_age":"720h","sweep_interval":"5m","batch_rows":2000,"typo":1}`, false, true},
		{"wrong_type", `{"max_age":7,"sweep_interval":"5m","batch_rows":2000}`, false, true},
		{"missing", `{"max_age":"720h","sweep_interval":"5m"}`, false, true},
		{"array", `[]`, false, true},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			raw := `{"epoch":"epoch-a","request_timeout":"3s","request_bytes":4096}`
			if fixture.raw != "" {
				raw = strings.TrimSuffix(raw, "}") + `,"telemetry_retention":` + fixture.raw + "}"
			}
			var c controllerConfig
			if err := decodeConfig(strings.NewReader(raw), &c); err != nil {
				t.Fatal("optional policy prevented strict outer decode", err)
			}
			p, err := parseRetention(c.TelemetryRetention, time.Duration(c.RequestTimeout))
			if (err != nil) != fixture.invalid || (p != nil) != fixture.enabled {
				t.Fatal(p, err)
			}
			if p != nil && (p.MaxAge != 720*time.Hour || p.SweepInterval != 5*time.Minute || p.BatchRows != 2000 || p.BatchTimeout != 3*time.Second) {
				t.Fatal(p)
			}
			if err = decodeConfig(strings.NewReader(strings.TrimSuffix(raw, "}")+`,"typo":1}`), &c); err == nil {
				t.Fatal("unknown outer field accepted")
			}
		})
	}
}

func TestTypedTelemetrySourceConfig(t *testing.T) {
	for _, tc := range []struct {
		raw                        string
		node, backhaul, stl, route bool
		paths                      []string
	}{
		{`{"sample_delay":"2s","sample_timeout":"5s","buffer_bytes":4096}`, false, false, true, false, nil},
		{`{"sample_delay":"2s","sample_timeout":"5s","buffer_bytes":4096,"backhaul_runtime":true,"node_resources":{"filesystem_paths":["/","/var/lib"]}}`, true, true, true, false, []string{"/", "/var/lib"}},
		{`{"sample_delay":"2s","sample_timeout":"5s","buffer_bytes":4096,"stl_links":false,"node_resources":{}}`, true, false, false, false, nil},
		{`{"sample_delay":"2s","sample_timeout":"5s","buffer_bytes":4096,"stl_links":false}`, false, false, false, false, nil},
		{`{"sample_delay":"2s","sample_timeout":"5s","buffer_bytes":4096,"stl_links":false,"route_selection":true}`, false, false, false, true, nil},
	} {
		got, err := parseTelemetry(json.RawMessage(tc.raw))
		if err != nil || got == nil || (got.NodeResources != nil) != tc.node || got.BackhaulRuntime != tc.backhaul || got.RouteSelection != tc.route ||
			(got.STLLinks == nil || *got.STLLinks) != tc.stl {
			t.Fatal("source selection", got, err)
		}
		if got.NodeResources != nil && !reflect.DeepEqual(got.NodeResources.FilesystemPaths, tc.paths) {
			t.Fatal("filesystem selection", got.NodeResources)
		}
	}
}

// Opt-in native runtime fixture on the authorized worker. Proves the
// actual config -> scheduler -> spool path on a management-only node.
func TestNativeTypedTelemetryRuntime(t *testing.T) {
	if os.Getenv("NODRIX_TEST_NATIVE_NODE_RESOURCES") != "1" {
		t.Skip("requires explicit native host validation")
	}
	dir := t.TempDir()
	socket := filepath.Join(dir, "s")
	journal := filepath.Join(dir, "journal.db")
	path := filepath.Join(dir, "agent.json")
	writeConfig(t, path, map[string]any{
		"node": "management-only", "epoch": "test-epoch", "journal": journal, "socket": socket,
		"request_bytes": 65536, "effect_timeout": "1s",
		"telemetry": map[string]any{"sample_delay": "50ms", "sample_timeout": "2s", "buffer_bytes": 1048576,
			"stl_links": false, "node_resources": map[string]any{"filesystem_paths": []string{dir}}},
	})
	stop := startConfigAgent(t, path, socket)
	defer stop()
	deadline := time.NewTimer(5 * time.Second)
	defer deadline.Stop()
	u := url.URL{Scheme: "file", Path: journal + ".telemetry", RawQuery: "mode=ro"}
	for {
		db, err := sql.Open("sqlite", u.String())
		var raws [][]byte
		if err == nil {
			rows, e := db.Query("SELECT payload FROM telemetry_outbox ORDER BY seq LIMIT 2")
			err = e
			if err == nil {
				for rows.Next() {
					var raw []byte
					if err = rows.Scan(&raw); err != nil {
						break
					}
					raws = append(raws, raw)
				}
				if err == nil {
					err = rows.Err()
				}
				rows.Close()
			}
			db.Close()
		}
		if err == nil && len(raws) == 2 {
			var samples []evidence.NodeResourceEvidence
			for i, raw := range raws {
				var id evidence.TelemetryIdentity
				var sample evidence.NodeResourceEvidence
				if json.Unmarshal(raw, &id) != nil || id.ValidatePayload(raw) != nil || id.Node != "management-only" ||
					id.Resource != protocol.TelemetryNodeResource || json.Unmarshal(raw, &sample) != nil ||
					sample.CounterSeries == "" || sample.CounterSequence != uint64(i+1) ||
					sample.CPU.Value == nil || len(sample.CPU.Value.LogicalCPUIDs) == 0 || sample.Memory.Value == nil || sample.Network.Value == nil ||
					len(sample.Filesystems) != 1 || sample.Filesystems[0].Path != dir || sample.Filesystems[0].Reading.Value == nil {
					t.Fatal("native typed runtime spool evidence unavailable")
				}
				samples = append(samples, sample)
			}
			if samples[0].CounterSeries != samples[1].CounterSeries {
				t.Fatal("collector changed lineage between sequential samples")
			}
			t.Log("actual configured management-only Agent, two native node acquisitions with independent sequence/CPU IDs, typed durable spool and local management PASS")
			return
		}
		select {
		case <-deadline.C:
			t.Fatal("native typed telemetry worker did not collect", err)
		case <-time.After(10 * time.Millisecond):
		}
	}
}
