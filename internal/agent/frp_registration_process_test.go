package agent

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// Use the existing actual crash-at-effect helper with the FRP claim
// family. The native effect is intentionally a private marker file.
type registrationCrashAdapter struct{ crashAdapter }

func (registrationCrashAdapter) Claims(v protocol.Resource) []string { return (engine.FRP{}).Claims(v) }

func registrationStorageCommand(generation string) protocol.Command {
	v := frpServerResource("registration-storage", "127.0.0.1:7000", "127.0.0.1")
	v.FRP.Server.Registration = &protocol.FRPRegistrationConfig{Bind: "127.0.0.1:7500", Credential: "fixture-observer"}
	c := cmd("registration-crash", "ensure", v, 0)
	c.Version = c.WireVersion()
	c.WriterGeneration = generation
	return c
}

func TestFRPRegistrationCrashHelper(t *testing.T) {
	path := os.Getenv("NODRIX_REGISTRATION_CRASH_PATH")
	if path == "" {
		t.Skip("subprocess helper")
	}
	ctx := context.Background()
	j, err := Open(ctx, path, "node-a", "epoch-a", engine.Registry{
		"frp": registrationCrashAdapter{crashAdapter{filepath.Join(filepath.Dir(path), "effect"), true}},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	_, _ = j.Execute(ctx, registrationStorageCommand(j.writerGeneration), "remote", nil)
	t.Fatal("expected interruption at private effect boundary")
}

type registrationStorageIntent struct {
	Version                                       int
	State, Fingerprint, Command, Receipt, Pending string
}

func readRegistrationStorageIntent(t *testing.T, path string) (out registrationStorageIntent) {
	t.Helper()
	db, err := sql.Open("sqlite", sqliteRecoveryURI(path, "ro", false))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err = db.QueryRow("PRAGMA user_version").Scan(&out.Version); err != nil {
		t.Fatal(err)
	}
	if err = db.QueryRow(`SELECT o.state,o.fingerprint,CAST(o.command AS TEXT),
		coalesce(CAST(o.receipt AS TEXT),''),coalesce(r.pending,'')
		FROM operations o JOIN resources r ON r.key='frp:registration-storage'
		WHERE o.id='remote:registration-crash'`).Scan(&out.State, &out.Fingerprint, &out.Command, &out.Receipt, &out.Pending); err != nil {
		t.Fatal(err)
	}
	return
}

func registrationAgentConfig(t *testing.T, path string, telemetry bool) (string, string) {
	t.Helper()
	dir := filepath.Dir(path)
	socket := filepath.Join(dir, "agent.sock")
	p := filepath.Join(dir, "agent.json")
	cfg := map[string]any{"node": "node-a", "epoch": "epoch-a", "journal": path, "socket": socket,
		"request_bytes": 1048576, "effect_timeout": "2s"}
	if telemetry {
		cfg["telemetry"] = map[string]any{"sample_delay": "100ms", "sample_timeout": "1s",
			"buffer_bytes": 1048576, "stl_links": false,
			"node_resources": map[string]any{"filesystem_paths": []string{dir}}}
	}
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(p, raw, 0600); err != nil {
		t.Fatal(err)
	}
	return p, socket
}

// Actual local-only Agent; use the fixture-owned socket and graceful
// process termination. Spool incompatibility intentionally preserves the
// local management listener instead of refusing all Agent operation.
func qualifyRegistrationLocalAgent(t *testing.T, binary, journal string, telemetry bool, marker string) {
	t.Helper()
	cfg, socket := registrationAgentConfig(t, journal, telemetry)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	log, err := os.CreateTemp(filepath.Dir(journal), "agent-log-")
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	p := exec.CommandContext(ctx, binary, "agent", "-config", cfg)
	p.Stdout, p.Stderr = log, log
	if err = p.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- p.Wait() }()
	reaped := false
	defer func() {
		if !reaped {
			_ = p.Process.Kill()
			<-done
		}
	}()
	for {
		raw, e := os.ReadFile(log.Name())
		if e != nil {
			t.Fatal(e)
		}
		if strings.Contains(string(raw), "agent local executor ready") && strings.Contains(string(raw), marker) {
			conn, e := net.DialTimeout("unix", socket, time.Second)
			if e == nil {
				conn.Close()
				break
			}
		}
		select {
		case e := <-done:
			reaped = true
			t.Fatalf("actual Agent exited before qualification: %v; %s", e, raw)
		case <-ctx.Done():
			t.Fatalf("actual Agent did not reach expected local state: %s", raw)
		case <-time.After(20 * time.Millisecond):
		}
	}
	if err = p.Process.Signal(os.Interrupt); err != nil {
		t.Fatal(err)
	}
	select {
	case err = <-done:
		reaped = true
		if err != nil {
			t.Fatal("Agent did not shut down cleanly", err)
		}
	case <-ctx.Done():
		t.Fatal("Agent shutdown timed out")
	}
}

func TestFRPRegistrationActualPredecessor(t *testing.T) {
	old := os.Getenv("NODRIX_TEST_PRE_REGISTRATION_AGENT")
	current := os.Getenv("NODRIX_TEST_REGISTRATION_AGENT")
	if old == "" && current == "" {
		t.Skip("requires exact predecessor and compatible Agent executables")
	}
	for _, selection := range []struct{ path, digest string }{
		{old, os.Getenv("NODRIX_TEST_PRE_REGISTRATION_AGENT_SHA256")},
		{current, os.Getenv("NODRIX_TEST_REGISTRATION_AGENT_SHA256")},
	} {
		if !filepath.IsAbs(selection.path) || !protocol.ValidDigest(selection.digest) || fileDigest(t, selection.path) != selection.digest {
			t.Fatal("select independently verified actual Agent executable")
		}
		t.Logf("verified actual Agent %s", selection.digest)
	}
	ctx := context.Background()
	for _, bound := range []bool{false, true} {
		t.Run(fmt.Sprintf("journal-bound-%t", bound), func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "journal.db")
			j, err := Open(ctx, path, "node-a", "epoch-a", nil)
			if err != nil {
				t.Fatal(err)
			}
			j.Close()
			generation := ""
			want := journalVersionedCommands
			if bound {
				generation = protocol.Digest([]byte("registration-fixture-writer"))
				if _, err = BindWriterGeneration(ctx, path, "node-a", "epoch-a", "", generation); err != nil {
					t.Fatal(err)
				}
				want = journalVersionedCommandsBound
			}
			// Both actual executables can open the same compatible
			// state before any new versioned command is retained.
			qualifyRegistrationLocalAgent(t, current, path, false, "local-only operation configured")
			qualifyRegistrationLocalAgent(t, old, path, false, "local-only operation configured")
			crash := exec.Command(os.Args[0], "-test.run=^TestFRPRegistrationCrashHelper$")
			crash.Env = append(os.Environ(), "NODRIX_REGISTRATION_CRASH_PATH="+path)
			out, err := crash.CombinedOutput()
			var exit *exec.ExitError
			if !errors.As(err, &exit) || exit.ExitCode() != 73 {
				t.Fatalf("expected actual process interruption: %v %s", err, out)
			}
			c := registrationStorageCommand(generation)
			before := readRegistrationStorageIntent(t, path)
			if before.Version != want || before.State != "pending" || before.Receipt != "" ||
				before.Fingerprint != c.Fingerprint() || before.Pending != "remote:"+c.ID {
				t.Fatal("durable pending command lost identity", before)
			}
			cfg, socket := registrationAgentConfig(t, path, false)
			waitCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
			defer cancel()
			out, err = exec.CommandContext(waitCtx, old, "agent", "-config", cfg).CombinedOutput()
			if !errors.As(err, &exit) || exit.ExitCode() != 1 ||
				!strings.Contains(string(out), fmt.Sprintf("unsupported SQLite schema %d", want)) {
				t.Fatalf("actual predecessor did not refuse schema %d: %v %s", want, err, out)
			}
			if _, err = os.Stat(socket); !os.IsNotExist(err) {
				t.Fatal("incompatible Journal admitted local executor", err)
			}
			if after := readRegistrationStorageIntent(t, path); after != before {
				t.Fatal("predecessor modified pending command", after)
			}
			qualifyRegistrationLocalAgent(t, current, path, false, "local-only operation configured")
			after := readRegistrationStorageIntent(t, path)
			var receipt protocol.Receipt
			if after.Version != want || after.Command != before.Command || after.Fingerprint != before.Fingerprint ||
				after.Pending != before.Pending || after.State != "uncertain" ||
				json.Unmarshal([]byte(after.Receipt), &receipt) != nil || !receipt.Match(c) || receipt.State != "uncertain" {
				t.Fatal("compatible process failed exact pending recovery", after)
			}
			if marker, err := os.ReadFile(filepath.Join(filepath.Dir(path), "effect")); err != nil || string(marker) != "verified local effect" {
				t.Fatal("private native-effect marker changed", err)
			}
			t.Logf("FRP_REGISTRATION_ACTUAL_JOURNAL_PASS schema %d: actual pre-record rollback, predecessor refusal, exact compatible uncertain recovery", want)
		})
	}

	t.Run("spool", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "journal.db")
		a := &frpFixtureAdapter{routeFixtureEngine{state: map[string]bool{}}}
		j, err := Open(ctx, path, "node-a", "epoch-a", engine.Registry{"frp": a})
		if err != nil {
			t.Fatal(err)
		}
		// A compatible independent Journal, with a synthetic typed
		// sample used only to qualify the separate spool boundary.
		v := frpServerResource("spool", "127.0.0.1:7000", "127.0.0.1")
		execute(t, j, cmd("legacy-frp", "ensure", v, 0), "remote", "verified")
		sample, err := j.ObserveManagedFRP(ctx, v)
		j.Close()
		if err != nil || sample.Reading == nil {
			t.Fatal("missing fixture observation", err)
		}
		sample.Reading.Registration = &engine.FRPRegistrationReading{
			Source: engine.FRPRegistrationSource, State: "observed",
			Listener: engine.ListenerEvidence{State: "verified", OwnedMatch: true},
			Clients:  []engine.FRPRegisteredClient{}, Proxies: []engine.FRPRegisteredProxy{},
		}
		qualifyRegistrationLocalAgent(t, old, path, true, "telemetry collection active")
		sp := openSpool(t, path, 1<<20)
		assertSQLiteVersion(t, sp.db, 2)
		// Retire only the fixture's legacy samples, not production data.
		for {
			record, ok, e := sp.Peek(ctx)
			if e != nil {
				sp.Close()
				t.Fatal(e)
			}
			if !ok {
				break
			}
			if e = sp.Ack(ctx, record.Stream, record.Sequence); e != nil {
				sp.Close()
				t.Fatal(e)
			}
		}
		if _, lost, e := sp.Append(ctx, sample); e != nil || lost {
			sp.Close()
			t.Fatal("registration append", lost, e)
		}
		p, fresh, send, err := sp.prepareDelivery(ctx, protocol.TelemetryPosition{})
		if err != nil || !fresh || !send || p.ResourceFeature != protocol.ResourceFeatureFRPRegistration || p.Validate() != nil {
			sp.Close()
			t.Fatal("missing exact registration delivery", err)
		}
		assertSQLiteVersion(t, sp.db, telemetryRegistration)
		sp.Close()
		hash := fileDigest(t, path+".telemetry")
		qualifyRegistrationLocalAgent(t, old, path, true, "unsupported SQLite schema 4")
		if fileDigest(t, path+".telemetry") != hash {
			t.Fatal("predecessor altered incompatible spool")
		}
		qualifyRegistrationLocalAgent(t, current, path, true, "telemetry collection active")
		sp = openSpool(t, path, 1<<20)
		defer sp.Close()
		got, conflict, exists, err := readDelivery(ctx, sp.db)
		if err != nil || conflict || !exists || !reflect.DeepEqual(p, got) {
			t.Fatal("exact registration delivery lost", err)
		}
		record, ok, err := sp.Peek(ctx)
		if err != nil || !ok || record.Stream != p.Stream || record.Sequence != p.Sequence ||
			protocol.Digest(record.Payload) != p.PayloadSHA256 {
			t.Fatal("registration queue lost", err)
		}
		assertSQLiteVersion(t, sp.db, telemetryRegistration)
		t.Log("FRP_REGISTRATION_ACTUAL_SPOOL_PASS schema 4: old local executor available, spool refused unchanged; compatible process retains exact queue and delivery")
	})
}
