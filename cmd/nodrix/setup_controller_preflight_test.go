package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/AChWorks/nodrix/internal/diagnostic"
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
