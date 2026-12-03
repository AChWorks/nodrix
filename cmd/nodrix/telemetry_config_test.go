package main

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
)

func localProbeConfig(id, interval string, port uint16) map[string]any {
	return map[string]any{
		"interval": interval,
		"spec":     evidence.NativeProbeSpec{ID: id, Kind: "tcp", Layer: "endpoint", Address: "127.0.0.1", Port: port},
	}
}

func TestOptionalTelemetrySourceIsolation(t *testing.T) {
	const common = `"sample_delay":"2s","sample_timeout":"5s","buffer_bytes":4096`
	p := func(id, interval string) string {
		return fmt.Sprintf(`{"interval":%q,"spec":{"id":%q,"kind":"tcp","layer":"endpoint","address":"127.0.0.1","port":80}}`, interval, id)
	}
	raw := `{` + common + `,"stl_links":"PRIVATE_INVALID_STL","backhaul_runtime":true,"route_selection":true,"node_resources":{},"engine_capabilities":{"interval":"PRIVATE_INVALID_CAPABILITY"},"reachability":{"probes":[` +
		strings.Join([]string{
			p("valid-probe", "1s"), p("bad-interval", "PRIVATE_INVALID_INTERVAL"),
			p("duplicate", "2s"), `{"interval":123,"spec":{"id":"duplicate","unexpected_private_value":true}}`,
			`{"interval":"1s","spec":{"id":"bad-shape","kind":"tcp","layer":"endpoint","address":"127.0.0.1","port":80,"PRIVATE_UNKNOWN_FIELD":"PRIVATE_UNKNOWN_VALUE"}}`,
			p("valid-after", "2s"),
		}, ",") + `]}}`
	got, err := parseTelemetry(json.RawMessage(raw))
	if err != nil || got == nil {
		t.Fatal("optional failure disabled telemetry", got, err)
	}
	if got.STLLinks == nil || *got.STLLinks || !got.BackhaulRuntime || !got.RouteSelection || got.NodeResources == nil || got.EngineCapabilities != nil || got.Reachability == nil {
		t.Fatal("unaffected sources or invalid source fallback", got)
	}
	if len(got.Reachability.Probes) != 2 || got.Reachability.Probes[0].Spec.ID != "valid-probe" || got.Reachability.Probes[1].Spec.ID != "valid-after" {
		t.Fatal("valid probes not isolated or ambiguous duplicate survived", got.Reachability)
	}
	if err := got.Reachability.Validate(); err != nil {
		t.Fatal("collector cannot use filtered selection", err)
	}
	if len(got.SourceIssues) != 6 {
		t.Fatal("missing source or definition diagnostics", got.SourceIssues)
	}
	diagnostics := fmt.Sprint(got.SourceIssues)
	for _, want := range []string{"stl_links", "engine_capabilities", "bad-interval", "duplicate", "bad-shape", "probes[3]"} {
		if !strings.Contains(diagnostics, want) {
			t.Fatal("missing diagnostic scope", want, diagnostics)
		}
	}
	if strings.Contains(diagnostics, "PRIVATE_") {
		t.Fatal("invalid raw input leaked", diagnostics)
	}

	for _, raw := range []string{
		`{"parallelism":-1,"probes":[]}`,
		`{"ping_binary":"PRIVATE_RELATIVE","probes":[]}`,
		`{"probes":"PRIVATE_BAD_LIST"}`,
		`{"unexpected_PRIVATE_KEY":true}`,
	} {
		cfg, err := parseTelemetry(json.RawMessage(`{` + common + `,"node_resources":{},"reachability":` + raw + `}`))
		if err != nil || cfg == nil || cfg.Reachability != nil || cfg.NodeResources == nil || cfg.STLLinks != nil || len(cfg.SourceIssues) != 1 {
			t.Fatal("reachability-global failure did not isolate", cfg, err)
		}
		if strings.Contains(fmt.Sprint(cfg.SourceIssues), "PRIVATE_") {
			t.Fatal("invalid reachability input leaked", cfg.SourceIssues)
		}
	}
	cfg, err := parseTelemetry(json.RawMessage(`{` + common + `,"stl_links":null,"node_resources":null,"engine_capabilities":null,"reachability":null}`))
	if err != nil || cfg == nil || cfg.STLLinks != nil || cfg.NodeResources != nil || cfg.EngineCapabilities != nil || cfg.Reachability != nil || len(cfg.SourceIssues) != 0 {
		t.Fatal("null/omitted source semantics changed", cfg, err)
	}
}

// Exercise actual startup, native loopback probes, SQLite spool, and
// independent node acquisition with mixed valid/invalid optional inputs.
func TestOptionalTelemetryIsolationRuntime(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	acceptDone := make(chan struct{})
	go func() {
		defer close(acceptDone)
		for {
			c, e := listener.Accept()
			if e != nil {
				return
			}
			c.Close()
		}
	}()
	defer func() { listener.Close(); <-acceptDone }()
	port := uint16(listener.Addr().(*net.TCPAddr).Port)
	dir := t.TempDir()
	socket := filepath.Join(dir, "s")
	journal := filepath.Join(dir, "journal.db")
	path := filepath.Join(dir, "agent.json")
	writeConfig(t, path, map[string]any{
		"node": "management-only", "epoch": "test-epoch", "journal": journal,
		"socket": socket, "request_bytes": 65536, "effect_timeout": "1s",
		"telemetry": map[string]any{
			"sample_delay": "20ms", "sample_timeout": "1s", "buffer_bytes": 1048576,
			"stl_links": "PRIVATE_INVALID_STL", "node_resources": map[string]any{},
			"engine_capabilities": map[string]any{"interval": "PRIVATE_INVALID_CAPABILITY"},
			"reachability": map[string]any{"probes": []any{
				localProbeConfig("valid-probe", "1h", port),
				localProbeConfig("bad-probe", "PRIVATE_BAD_DURATION", port),
				localProbeConfig("duplicate", "1h", port),
				localProbeConfig("duplicate", "PRIVATE_BAD_DUPLICATE", port),
			}},
		},
	})
	var logs bytes.Buffer
	// slog's handler may log concurrently. Serialize both writing and the
	// final inspection by stopping the runtime before reading the buffer.
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	defer slog.SetDefault(previous)
	stop := startConfigAgent(t, path, socket)
	stopped := false
	defer func() {
		if !stopped {
			stop()
		}
	}()
	deadline := time.Now().Add(5 * time.Second)
	u := url.URL{Scheme: "file", Path: journal + ".telemetry", RawQuery: "mode=ro"}
	for {
		db, err := sql.Open("sqlite", u.String())
		seenNode, seenProbe := false, false
		if err == nil {
			rows, e := db.Query("SELECT payload FROM telemetry_outbox ORDER BY seq")
			if e == nil {
				for rows.Next() {
					var raw []byte
					if err = rows.Scan(&raw); err != nil {
						break
					}
					var id evidence.TelemetryIdentity
					if json.Unmarshal(raw, &id) != nil || id.ValidatePayload(raw) != nil {
						t.Fatal("invalid spool evidence")
					}
					switch id.Resource {
					case protocol.TelemetryNodeResource:
						seenNode = true
					case "probe:valid-probe":
						probe, e := evidence.DecodeProbeEvidence(raw)
						if e != nil || probe.Outcome != "success" || !probe.Connected {
							t.Fatal("native probe failed", probe, e)
						}
						seenProbe = true
					default:
						t.Fatalf("disabled source published: %s", id.Resource)
					}
				}
				if err == nil {
					err = rows.Err()
				}
				rows.Close()
			} else {
				err = e
			}
			db.Close()
		}
		if err == nil && seenNode && seenProbe {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("unaffected telemetry missing", err)
		}
		time.Sleep(15 * time.Millisecond)
	}
	stop()
	stopped = true
	got := logs.String()
	for _, want := range []string{"optional telemetry configuration partially unavailable", "stl_links", "engine_capabilities", "bad-probe", "duplicate"} {
		if !strings.Contains(got, want) {
			t.Fatal("missing runtime diagnostic", want, got)
		}
	}
	if strings.Contains(got, "PRIVATE_") {
		t.Fatal("raw invalid input logged", got)
	}
	t.Log("NATIVE_OPTIONAL_SOURCE_ISOLATION_PASS valid native TCP and node acquisition persist in the same spool; malformed sources and both duplicate definitions excluded")
}
