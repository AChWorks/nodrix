package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
	"golang.org/x/sys/unix"
)

func TestControllerPreflightConflictingListeners(t *testing.T) {
	existing, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer existing.Close()
	address := existing.Addr().String()
	for _, tc := range []struct{ name, machine, dashboard, stage string }{
		{"external machine", address, "127.0.0.1:0", "machine"},
		{"external dashboard", "127.0.0.1:0", address, "dashboard"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := preflightControllerListeners(context.Background(), controllerHostSelection{Listen: tc.machine, PanelListen: tc.dashboard})
			d := diagnostic.Describe(e)
			if e == nil || d.Stage != "deployment.controller_setup.host_bind."+tc.stage || !strings.Contains(d.Cause, address) {
				t.Fatalf("unexpected bind error: %#v", d)
			}
			conn, e := net.Dial("tcp", address)
			if e != nil {
				t.Fatal("foreign listener was disturbed:", e)
			}
			conn.Close()
		})
	}
	if err = existing.Close(); err != nil {
		t.Fatal(err)
	}
	if err = preflightControllerListeners(context.Background(), controllerHostSelection{Listen: address, PanelListen: address}); err == nil {
		t.Fatal("overlapping selected listeners were accepted")
	}
	if err = preflightControllerListeners(context.Background(), controllerHostSelection{Listen: address, PanelListen: "127.0.0.1:0"}); err != nil {
		t.Fatal(err)
	}
	if err = preflightControllerListeners(context.Background(), controllerHostSelection{Listen: address, PanelListen: "127.0.0.1:0"}); err != nil {
		t.Fatal("preflight did not release sockets:", err)
	}
}

func TestControllerIngressEffectiveSelectionReplayAndRetry(t *testing.T) {
	ctx := context.Background()
	for _, initialOrigin := range []string{"https://panel.example.test", "https://192.0.2.7"} {
		t.Run(initialOrigin, func(t *testing.T) {
			dir := t.TempDir()
			state, intentDir := filepath.Join(dir, "state"), filepath.Join(dir, "setup")
			if err := os.Mkdir(state, 0700); err != nil {
				t.Fatal(err)
			}
			dsn := filepath.Join(dir, "dsn")
			if err := os.WriteFile(dsn, []byte("fixture-dsn"), 0600); err != nil {
				t.Fatal(err)
			}
			occupied, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer occupied.Close()
			machine, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			machineAddr := machine.Addr().String()
			replacement, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			replacementAddr := replacement.Addr().String()
			machine.Close()
			replacement.Close()
			_, oldPort, _ := net.SplitHostPort(occupied.Addr().String())
			_, newPort, _ := net.SplitHostPort(replacementAddr)
			base := []string{"-version", "preview", "-sha256", protocol.Digest([]byte("fixture binary")), "-controller-url", "https://machine.example.test:7790", "-listen", machineAddr, "-dsn-file", dsn}
			initialArgs := append(append([]string{}, base...), "-panel-listen", occupied.Addr().String(), "-panel-url", initialOrigin)
			initial, err := parseControllerHostSelection(initialArgs, io.Discard, 0)
			if err != nil {
				t.Fatal(err)
			}
			wantIP := ""
			if initialOrigin == "https://192.0.2.7" {
				wantIP = "192.0.2.7"
			}
			if initial.selection.IP != wantIP || initial.selectionSource != (controllerSelectionSource{command: true, omittedIP: true, panelListenSet: true}) {
				t.Fatalf("initial parser provenance: %+v source=%v", initial.selection, initial.selectionSource)
			}
			var output bytes.Buffer
			answers := []string{"3", "192.0.2.8", "443", oldPort}
			credentials := setupCredentials{terminal: &output, read: func(_ context.Context, prompt string, _ bool) ([]byte, error) {
				if len(answers) == 0 {
					t.Fatalf("unexpected prompt: %s", prompt)
				}
				answer := answers[0]
				answers = answers[1:]
				return []byte(answer), nil
			}}
			selected, retry, err := retryControllerDashboard(ctx, initial.selection, credentials)
			if err != nil || !retry || len(answers) != 0 || selected.IP != wantIP {
				t.Fatalf("initial guided ingress: %+v retry=%v err=%v", selected, retry, err)
			}
			// Omitted credential flags must also be reconciled before a failed
			// preflight returns the effective selection to the retry menu.
			selected.Owner = "retained-owner"
			intent := controllerHostIntent{Epoch: "controller-retained-epoch", Selection: selected}
			if err = publishControllerHostIntent(ctx, intentDir, intent, []byte(panelTestPassword)); err != nil {
				t.Fatal(err)
			}
			intentPath := filepath.Join(intentDir, "intent.json")
			replayArgs := append(append([]string{}, base...), "-panel-listen", selected.PanelListen, "-panel-url", selected.PanelURL)
			parseReplay := func(extra ...string) parsedControllerHostSelection {
				t.Helper()
				parsed, e := parseControllerHostSelection(append(append([]string{}, replayArgs...), extra...), io.Discard, 0)
				if e != nil {
					t.Fatal(e)
				}
				return parsed
			}
			// This is the same locked read/reconciliation/preflight path and
			// retry loop as host setup, without native host installation.
			var stages []string
			attempt := func(unpublished bool, calls *[]controllerSelectionSource) func(*controllerHostSelection, controllerSelectionSource) (controllerHostResult, error) {
				return func(p *controllerHostSelection, source controllerSelectionSource) (controllerHostResult, error) {
					*calls = append(*calls, source)
					lock, e := os.Open(intentDir)
					if e != nil {
						t.Fatal(e)
					}
					defer lock.Close()
					if e = unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); e != nil {
						t.Fatal(e)
					}
					defer unix.Flock(int(lock.Fd()), unix.LOCK_UN)
					var retained controllerHostIntent
					if e = readSelectedConfig(intentPath, &retained); e != nil {
						t.Fatal(e)
					}
					_, e = prepareRetainedControllerSelection(ctx, p, &retained, intentPath, state, credentials, source, &output, func() (bool, error) { return unpublished, nil })
					if e != nil {
						stages = append(stages, diagnostic.Describe(e).Stage)
					}
					return controllerHostResult{State: retained.Epoch}, e
				}
			}
			replay := parseReplay()
			if !replay.selectionSource.omittedIP || replay.selection.IP != "192.0.2.8" {
				t.Fatalf("replay parser provenance: %+v", replay)
			}
			var calls []controllerSelectionSource
			// Exact published replay reconciles the inferred IP but does not
			// preflight or change the retained intent.
			result, err := runControllerDashboardSetup(ctx, &replay.selection, setupCredentials{}, replay.selectionSource, attempt(false, &calls))
			if err != nil || result.State != intent.Epoch || replay.selection != selected {
				t.Fatalf("exact replay: result=%+v selection=%+v err=%v", result, replay.selection, err)
			}
			for _, extra := range [][]string{{"-ip", "192.0.2.7"}, {"-ip", "192.0.2.8"}, {"-controller-url", "https://other.example.test:7790"}} {
				changed := parseReplay(extra...)
				if extra[0] == "-ip" && extra[1] == wantIP {
					continue // An explicit selection equal to the retained one is not a mismatch.
				}
				_, e := runControllerDashboardSetup(ctx, &changed.selection, setupCredentials{}, changed.selectionSource, attempt(false, &calls))
				if e == nil || diagnostic.Describe(e).Stage != "deployment.controller_setup.host_conflict" {
					t.Fatalf("published machine mismatch: %v err=%v", extra, e)
				}
			}
			changed := parseReplay("-panel-listen", replacementAddr)
			if _, e := runControllerDashboardSetup(ctx, &changed.selection, setupCredentials{}, changed.selectionSource, attempt(false, &calls)); e == nil || diagnostic.Describe(e).Stage != "deployment.controller_setup.host_conflict" {
				t.Fatalf("published dashboard correction: %v", e)
			}
			replay = parseReplay()
			answers = []string{"3", "192.0.2.8", "443", newPort}
			calls = nil
			stages = nil
			result, err = runControllerDashboardSetup(ctx, &replay.selection, credentials, replay.selectionSource, attempt(true, &calls))
			if err != nil || result.State != intent.Epoch || len(answers) != 0 || len(calls) != 2 || !calls[0].omittedIP || calls[1].command || len(stages) != 1 || stages[0] != "deployment.controller_setup.host_bind.dashboard" {
				t.Fatalf("occupied retry: result=%+v calls=%v stages=%v answers=%v err=%v output=%s", result, calls, stages, answers, err, output.String())
			}
			expected := selected
			expected.PanelListen = replacementAddr
			var retained controllerHostIntent
			if err = readSelectedConfig(intentPath, &retained); err != nil || retained.Epoch != intent.Epoch || retained.Selection != expected || replay.selection != expected {
				t.Fatalf("corrected selection: retained=%+v effective=%+v err=%v", retained, replay.selection, err)
			}
			for _, explicit := range []string{"192.0.2.8", "192.0.2.9"} {
				changed = parseReplay("-panel-listen", replacementAddr, "-ip", explicit)
				if _, e := runControllerDashboardSetup(ctx, &changed.selection, setupCredentials{}, changed.selectionSource, attempt(true, &calls)); e == nil || diagnostic.Describe(e).Stage != "deployment.controller_setup.host_conflict" {
					t.Fatalf("unpublished explicit machine mismatch %s: %v", explicit, e)
				}
			}
			panel := hostControllerSetupPanel(retained.Selection)
			panel.PasswordFile = filepath.Join(intentDir, "owner-password")
			cfg := panelConfig{Listen: panel.Listen, PublicURL: panel.PublicURL, State: filepath.Join(dir, "panel-state"), Catalog: filepath.Join(dir, "backups"), Owner: panel.Owner}
			panelPath := filepath.Join(state, "panel.json")
			if err = panelCommand(ctx, controllerPanelInitArgs(panelPath, cfg, panel), strings.NewReader(""), &output); err != nil {
				t.Fatal(err)
			}
			cfg, err = loadPanelConfig(panelPath)
			if err != nil {
				t.Fatal(err)
			}
			tlsConfig, err := panelTLS(cfg)
			if err != nil || tlsConfig != nil || cfg.Listen != replacementAddr || cfg.PublicURL != selected.PanelURL {
				t.Fatalf("HTTP backend: %+v TLS=%v err=%v", cfg, tlsConfig != nil, err)
			}
			changed = parseReplay("-panel-listen", replacementAddr, "-panel-url", "https://192.0.2.9:443")
			if _, e := runControllerDashboardSetup(ctx, &changed.selection, setupCredentials{}, changed.selectionSource, attempt(true, &calls)); e == nil || diagnostic.Describe(e).Stage != "deployment.controller_setup.host_conflict" {
				t.Fatalf("published panel configuration correction: %v", e)
			}
			if err = readSelectedConfig(intentPath, &retained); err != nil || retained.Epoch != intent.Epoch || retained.Selection != expected {
				t.Fatalf("rejected correction changed retained intent: %+v err=%v", retained, err)
			}
		})
	}
}

func TestControllerACMERetryReplacesFailedBind(t *testing.T) {
	ctx := context.Background()
	occupied, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer occupied.Close()
	replacement, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer replacement.Close()
	replacementAddr := replacement.Addr().String()
	machine, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	machineAddr := machine.Addr().String()
	machine.Close()
	replacement.Close()
	prior := controllerHostSelection{Instance: "test-controller", Listen: machineAddr, PanelListen: occupied.Addr().String(), PanelURL: "https://panel.example.test", ACMEDomain: "panel.example.test", AcceptACMETerms: true, Owner: "owner"}
	bindErr := preflightControllerListeners(ctx, prior)
	if bindErr == nil || !retryableDashboardSelection(bindErr) {
		t.Fatalf("expected retryable dashboard bind failure: %v", bindErr)
	}
	answers := []string{"2", "", "/back", "2", "", "bad-bind", "2", "", replacementAddr, "y"}
	var output bytes.Buffer
	c := setupCredentials{terminal: &output, read: func(_ context.Context, prompt string, _ bool) ([]byte, error) {
		if len(answers) == 0 {
			t.Fatalf("unexpected prompt: %s", prompt)
		}
		if strings.HasPrefix(prompt, "Local TLS bind") && !strings.Contains(prompt, "["+prior.PanelListen+"]") {
			t.Fatalf("missing prior bind default: %s", prompt)
		}
		answer := answers[0]
		answers = answers[1:]
		return []byte(answer), nil
	}}
	next, retry, err := retryControllerDashboard(ctx, prior, c)
	if err != nil || !retry || len(answers) != 0 || next.PanelListen != replacementAddr || next.PanelURL != prior.PanelURL || next.ACMEDomain != prior.ACMEDomain || !next.AcceptACMETerms || !sameControllerNonPanelSelection(prior, next) {
		t.Fatalf("unexpected retry: %+v retry=%v err=%v", next, retry, err)
	}
	if !strings.Contains(output.String(), "Select a local bind address") {
		t.Fatal("invalid bind was not explained")
	}
	if err = preflightControllerListeners(ctx, next); err != nil {
		t.Fatal("replacement bind cannot be preflighted:", err)
	}
	dir := t.TempDir()
	state, intentDir := filepath.Join(dir, "state"), filepath.Join(dir, "setup")
	if err = os.Mkdir(state, 0700); err != nil {
		t.Fatal(err)
	}
	intent := controllerHostIntent{Epoch: "controller-retained-epoch", Selection: prior}
	if err = publishControllerHostIntent(ctx, intentDir, intent, []byte(panelTestPassword)); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(intentDir, "intent.json")
	if err = correctUnpublishedControllerIntent(path, state, intent, next); err != nil {
		t.Fatal(err)
	}
	var retained controllerHostIntent
	if err = readSelectedConfig(path, &retained); err != nil || retained.Epoch != intent.Epoch || retained.Selection != next {
		t.Fatalf("replacement not retained: %+v err=%v", retained, err)
	}
	panel := hostControllerSetupPanel(retained.Selection)
	panel.PasswordFile = filepath.Join(intentDir, "owner-password")
	selected := panelConfig{Listen: panel.Listen, PublicURL: panel.PublicURL, State: filepath.Join(dir, "panel-state"), Catalog: filepath.Join(dir, "backups"), Owner: panel.Owner, ACMEDomain: panel.ACMEDomain, ACMEEmail: panel.ACMEEmail, AcceptACMETerms: panel.AcceptACMETerms}
	panelPath := filepath.Join(dir, "panel.json")
	if err = panelCommand(ctx, controllerPanelInitArgs(panelPath, selected, panel), strings.NewReader(""), &output); err != nil {
		t.Fatal(err)
	}
	cfg, err := loadPanelConfig(panelPath)
	if err != nil || cfg.Listen != replacementAddr || cfg.PublicURL != prior.PanelURL || cfg.ACMEDomain != prior.ACMEDomain || !cfg.AcceptACMETerms {
		t.Fatalf("incorrect initialized ACME listener: %+v err=%v", cfg, err)
	}
	tlsConfig, err := panelTLS(cfg)
	if err != nil || tlsConfig == nil {
		t.Fatalf("automatic TLS not configured: TLS=%v err=%v", tlsConfig != nil, err)
	}
	listener, err := panelListener(cfg)
	if err != nil {
		t.Fatal("initialized replacement listener failed:", err)
	}
	if listener.Addr().String() != replacementAddr {
		t.Fatalf("listener bound %s, want %s", listener.Addr(), replacementAddr)
	}
	listener.Close()
}

func TestControllerIngressReplayParsesOmittedIP(t *testing.T) {
	ctx := context.Background()
	baseArgs := []string{"-version", "preview", "-sha256", protocol.Digest([]byte("fixture binary")), "-controller-url", "https://machine.example.test:7790", "-panel-listen", "127.0.0.1:7788", "-panel-url", "https://panel.example.test", "-non-interactive"}
	initial, err := parseControllerHostSelection(baseArgs, io.Discard, 0)
	if err != nil || initial.selection.IP != "" || !initial.selectionSource.omittedIP || !initial.nonInteractive {
		t.Fatalf("initial arguments: %+v err=%v", initial.selection, err)
	}
	answers := []string{"3", "192.0.2.7", "443", "7788"}
	var output bytes.Buffer
	c := setupCredentials{terminal: &output, read: func(_ context.Context, prompt string, _ bool) ([]byte, error) {
		if len(answers) == 0 {
			t.Fatalf("unexpected prompt: %s", prompt)
		}
		answer := answers[0]
		answers = answers[1:]
		return []byte(answer), nil
	}}
	selected, retry, err := retryControllerDashboard(ctx, initial.selection, c)
	if err != nil || !retry || len(answers) != 0 || selected.IP != "" || !selected.DashboardIngress {
		t.Fatalf("guided ingress: %+v retry=%v err=%v", selected, retry, err)
	}
	dir := t.TempDir()
	state, intentDir := filepath.Join(dir, "state"), filepath.Join(dir, "setup")
	if err = os.Mkdir(state, 0700); err != nil {
		t.Fatal(err)
	}
	intent := controllerHostIntent{Epoch: "controller-retained-epoch", Selection: initial.selection}
	if err = publishControllerHostIntent(ctx, intentDir, intent, []byte(panelTestPassword)); err != nil {
		t.Fatal(err)
	}
	intentPath := filepath.Join(intentDir, "intent.json")
	if err = correctUnpublishedControllerIntent(intentPath, state, intent, selected); err != nil {
		t.Fatal(err)
	}
	var retained controllerHostIntent
	if err = readSelectedConfig(intentPath, &retained); err != nil {
		t.Fatal(err)
	}
	replayArgs := []string{"-version", "preview", "-sha256", protocol.Digest([]byte("fixture binary")), "-controller-url", "https://machine.example.test:7790", "-panel-listen", selected.PanelListen, "-panel-url", selected.PanelURL, "-non-interactive"}
	replay, err := parseControllerHostSelection(replayArgs, io.Discard, 0)
	if err != nil || !replay.selectionSource.omittedIP || replay.selection.IP != "192.0.2.7" || !replay.nonInteractive {
		t.Fatalf("replay parsing: %+v err=%v", replay.selection, err)
	}
	resumeControllerDashboardSelection(&replay.selection, retained.Selection, replay.selectionSource)
	if replay.selection != retained.Selection || retained.Epoch != intent.Epoch || replay.selection.ControllerURL != initial.selection.ControllerURL {
		t.Fatalf("replay changed retained machine selection or epoch: %+v", retained)
	}
	for _, extra := range [][]string{{"-ip", "192.0.2.8"}, {"-ip", "192.0.2.7"}, {"-controller-url", "https://other.example.test:7790"}} {
		changed, e := parseControllerHostSelection(append(append([]string{}, replayArgs...), extra...), io.Discard, 0)
		if e != nil {
			t.Fatal(e)
		}
		resumeControllerDashboardSelection(&changed.selection, retained.Selection, changed.selectionSource)
		if changed.selection == retained.Selection || correctUnpublishedControllerIntent(intentPath, state, retained, changed.selection) == nil {
			t.Fatalf("changed explicit machine selection accepted: %v", extra)
		}
	}
	panel := hostControllerSetupPanel(replay.selection)
	panel.PasswordFile = filepath.Join(intentDir, "owner-password")
	config := panelConfig{Listen: panel.Listen, PublicURL: panel.PublicURL, State: filepath.Join(dir, "panel-state"), Catalog: filepath.Join(dir, "backups"), Owner: panel.Owner}
	panelPath := filepath.Join(state, "panel.json")
	if err = panelCommand(ctx, controllerPanelInitArgs(panelPath, config, panel), strings.NewReader(""), &output); err != nil {
		t.Fatal(err)
	}
	cfg, err := loadPanelConfig(panelPath)
	if err != nil {
		t.Fatal(err)
	}
	tlsConfig, err := panelTLS(cfg)
	if err != nil || tlsConfig != nil || cfg.Listen != selected.PanelListen || cfg.PublicURL != selected.PanelURL {
		t.Fatalf("replay did not preserve HTTP ingress backend: %+v TLS=%v err=%v", cfg, tlsConfig != nil, err)
	}
	if err = readSelectedConfig(intentPath, &retained); err != nil || retained.Epoch != intent.Epoch || retained.Selection != selected {
		t.Fatalf("retained intent changed: %+v err=%v", retained, err)
	}
	changed := retained.Selection
	changed.PanelListen = "127.0.0.1:9999"
	if correctUnpublishedControllerIntent(intentPath, state, retained, changed) == nil {
		t.Fatal("published panel allowed correction")
	}
}

func TestCorrectUnpublishedControllerIntentPreservesIdentity(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	if err := os.Mkdir(state, 0700); err != nil {
		t.Fatal(err)
	}
	intentDir := filepath.Join(dir, "setup")
	original := controllerHostIntent{Epoch: "controller-retained-epoch", Selection: controllerHostSelection{Instance: "selected-controller", Version: "preview", IP: "192.0.2.1", ControllerURL: "https://192.0.2.1:7790", Listen: ":7790", Owner: "test", PanelListen: ":443", PanelURL: "https://panel.example.test", ACMEDomain: "panel.example.test", AcceptACMETerms: true}}
	if err := publishControllerHostIntent(ctx, intentDir, original, []byte("fixture-password")); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(intentDir, "intent.json")
	pw := filepath.Join(intentDir, "owner-password")
	before, err := os.Stat(pw)
	if err != nil {
		t.Fatal(err)
	}
	next := original.Selection
	next.PanelListen, next.PanelURL, next.ACMEDomain, next.AcceptACMETerms = ":7788", "https://panel.example.test:7788", "", false
	next.Certificate, next.Key = "/selected/cert", "/selected/key"
	if err = correctUnpublishedControllerIntent(path, state, original, next); err != nil {
		t.Fatal(err)
	}
	var got controllerHostIntent
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err = json.Unmarshal(b, &got); err != nil {
		t.Fatal(err)
	}
	if got.Epoch != original.Epoch || got.Selection != next {
		t.Fatalf("wrong intent: %#v", got)
	}
	raw, err := os.ReadFile(pw)
	if err != nil || string(raw) != "fixture-password" {
		t.Fatal("password changed")
	}
	after, err := os.Stat(pw)
	if err != nil || !os.SameFile(before, after) || after.Mode().Perm() != 0600 {
		t.Fatal("password identity changed")
	}
	changed := next
	changed.Listen = ":7880"
	if err = correctUnpublishedControllerIntent(path, state, got, changed); err == nil {
		t.Fatal("changed machine identity accepted")
	}
	if err = os.WriteFile(filepath.Join(state, "panel.json"), []byte("protected panel"), 0600); err != nil {
		t.Fatal(err)
	}
	if err = correctUnpublishedControllerIntent(path, state, got, original.Selection); err == nil {
		t.Fatal("already published panel selection replaced")
	}
	retained, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(b, retained) {
		t.Fatal("rejected correction changed selection")
	}
}

func TestControllerDashboardRetrySelection(t *testing.T) {
	prior := controllerHostSelection{IP: "192.0.2.1", ControllerURL: "https://192.0.2.1:7790", Listen: ":7790", PanelURL: "https://panel.example.test", PanelListen: ":443", ACMEDomain: "panel.example.test", AcceptACMETerms: true, Owner: "owner", Version: "preview"}
	answers := []string{"bogus", "4", "", "70000", "4", "", "7788", "/selected/cert", "/selected/key"}
	var out bytes.Buffer
	c := setupCredentials{terminal: &out, read: func(context.Context, string, bool) ([]byte, error) {
		if len(answers) == 0 {
			t.Fatal("unexpected prompt")
		}
		value := answers[0]
		answers = answers[1:]
		return []byte(value), nil
	}}
	next, retry, err := retryControllerDashboard(context.Background(), prior, c)
	if err != nil || !retry || len(answers) != 0 {
		t.Fatalf("retry %v %v", retry, err)
	}
	if !sameControllerNonPanelSelection(prior, next) || next.PanelListen != ":7788" || next.PanelURL != "https://panel.example.test:7788" || next.ACMEDomain != "" || next.AcceptACMETerms || next.Certificate != "/selected/cert" || next.Key != "/selected/key" {
		t.Fatalf("wrong selection: %#v", next)
	}
	if !strings.Contains(out.String(), "Select a TCP port") {
		t.Fatal("missing inline invalid port guidance")
	}
	answers = []string{"0"}
	if _, retry, err := retryControllerDashboard(context.Background(), prior, c); retry || err != nil {
		t.Fatal("cancel did not stop retry")
	}

	for _, tc := range []struct {
		name, method, dashboard string
		tls                     bool
	}{
		{"forwarded ACME", "2", "panel.example.test", true},
		{"ingress on machine IP", "3", "127.0.0.1", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			addr := listener.Addr().String()
			listener.Close()
			_, port, _ := net.SplitHostPort(addr)
			prior := controllerHostSelection{IP: "127.0.0.1", ControllerURL: "https://127.0.0.1:7790", Listen: ":7790", PanelListen: addr, Owner: "owner"}
			answers := []string{tc.method, tc.dashboard}
			if tc.tls {
				answers = append(answers, "", "y")
			} else {
				answers = append(answers, "443", port)
			}
			var output bytes.Buffer
			credentials := setupCredentials{terminal: &output, read: func(context.Context, string, bool) ([]byte, error) {
				if len(answers) == 0 {
					t.Fatal("unexpected prompt")
				}
				answer := answers[0]
				answers = answers[1:]
				return []byte(answer), nil
			}}
			next, retry, err := retryControllerDashboard(context.Background(), prior, credentials)
			if err != nil || !retry || len(answers) != 0 || !sameControllerNonPanelSelection(prior, next) {
				t.Fatalf("retry=%v selection=%+v err=%v", retry, next, err)
			}
			raw, err := json.Marshal(next)
			if err != nil {
				t.Fatal(err)
			}
			var retained controllerHostSelection
			if err = json.Unmarshal(raw, &retained); err != nil {
				t.Fatal(err)
			}
			if !tc.tls {
				resumed := retained
				resumed.DashboardIngress = false
				resumeControllerDashboardSelection(&resumed, retained, controllerSelectionSource{command: true})
				if resumed != retained {
					t.Fatal("matching retained ingress choice was not resumed")
				}
				resumed.PanelListen = "127.0.0.1:9999"
				resumed.DashboardIngress = false
				resumeControllerDashboardSelection(&resumed, retained, controllerSelectionSource{command: true})
				if !resumed.DashboardIngress {
					t.Fatal("loopback bind correction lost retained ingress choice")
				}
			}
			panel := hostControllerSetupPanel(retained)
			if panel.Listen != addr || panel.InitialIP != "" {
				t.Fatalf("native selection: %+v", panel)
			}
			root := t.TempDir()
			panel.PasswordFile = filepath.Join(root, "password")
			if err = os.WriteFile(panel.PasswordFile, []byte(panelTestPassword), 0600); err != nil {
				t.Fatal(err)
			}
			selected := panelConfig{Listen: panel.Listen, PublicURL: panel.PublicURL, State: filepath.Join(root, "state"), Catalog: filepath.Join(root, "backups"), Owner: panel.Owner, Cert: panel.Certificate, Key: panel.Key, ACMEDomain: panel.ACMEDomain, ACMEEmail: panel.ACMEEmail, AcceptACMETerms: panel.AcceptACMETerms}
			path := filepath.Join(root, "panel.json")
			if err = panelCommand(context.Background(), controllerPanelInitArgs(path, selected, panel), strings.NewReader(""), &output); err != nil {
				t.Fatal(err)
			}
			cfg, err := loadPanelConfig(path)
			if err != nil {
				t.Fatal(err)
			}
			tlsConfig, err := panelTLS(cfg)
			if err != nil || cfg.Listen != addr || cfg.PublicURL != panel.PublicURL || (tlsConfig != nil) != tc.tls || cfg.Cert != "" || cfg.Key != "" {
				t.Fatalf("initialized listener=%q origin=%q acme=%q cert=%q TLS=%v err=%v", cfg.Listen, cfg.PublicURL, cfg.ACMEDomain, cfg.Cert, tlsConfig != nil, err)
			}
			if tc.tls && cfg.ACMEDomain != tc.dashboard || !tc.tls && cfg.ACMEDomain != "" {
				t.Fatalf("wrong native TLS mode: %+v", cfg)
			}
		})
	}
}

func TestHumanSetupErrorPlainAndStructuredSelection(t *testing.T) {
	t.Setenv("NO_COLOR", "1")
	var out bytes.Buffer
	writeHumanCommandError(&out, "Setup", setupError("host_bind.dashboard", "choose a different port"))
	if got := out.String(); strings.Contains(got, "\x1b") || !strings.Contains(got, "choose a different port") || !strings.HasSuffix(got, "\n") {
		t.Fatalf("bad human error %q", got)
	}
	if !setupStructuredOutput([]string{"controller", "-json"}) || !setupStructuredOutput([]string{"agent", "-non-interactive=true"}) || setupStructuredOutput([]string{"controller", "-json=false"}) {
		t.Fatal("structured output selection changed")
	}
}
