package main

import (
	"context"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
	"golang.org/x/sys/unix"
)

func TestControllerEmptyIPParser(t *testing.T) {
	base := []string{"-version", "preview", "-sha256", protocol.Digest([]byte("fixture binary")), "-controller-url", "https://192.0.2.7:7790"}
	for _, tc := range []struct {
		name, machine, initial, listen, origin string
		args                                   []string
	}{
		{"omitted default", "192.0.2.7", "192.0.2.7", ":7788", "", nil},
		{"empty default", "", "192.0.2.7", ":7788", "", []string{"-ip="}},
		{"explicit default", "192.0.2.8", "192.0.2.8", ":7788", "", []string{"-ip", "192.0.2.8"}},
		{"omitted override", "192.0.2.9", "192.0.2.9", ":7788", "https://192.0.2.9:8443", []string{"-panel-url", "https://192.0.2.9:8443"}},
		{"empty override", "", "192.0.2.9", ":7788", "https://192.0.2.9:8443", []string{"-ip=", "-panel-url", "https://192.0.2.9:8443"}},
		{"empty IPv6 override", "", "2001:db8::9", ":7788", "https://[2001:db8::9]:8443", []string{"-ip=", "-panel-url", "https://[2001:db8::9]:8443"}},
		{"explicit matching override", "192.0.2.9", "192.0.2.9", ":7788", "https://192.0.2.9:8443", []string{"-ip", "192.0.2.9", "-panel-url", "https://192.0.2.9:8443"}},
		{"explicit different override", "192.0.2.8", "", "127.0.0.1:7788", "https://192.0.2.9:8443", []string{"-ip", "192.0.2.8", "-panel-url", "https://192.0.2.9:8443"}},
		{"domain ingress", "", "", "127.0.0.1:7788", "https://panel.example.test", []string{"-ip=", "-panel-url", "https://panel.example.test"}},
		{"certificate default", "", "", ":7788", "https://192.0.2.7:7788", []string{"-ip=", "-panel-cert", "/cert", "-panel-key", "/key"}},
		{"certificate override", "", "", ":7788", "https://192.0.2.9", []string{"-ip=", "-panel-url", "https://192.0.2.9", "-panel-cert", "/cert", "-panel-key", "/key"}},
		{"ACME", "", "", ":443", "https://panel.example.test", []string{"-ip=", "-acme-domain", "panel.example.test", "-accept-acme-terms"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, err := parseControllerHostSelection(append(append([]string{}, base...), tc.args...), io.Discard, 0)
			if err != nil {
				t.Fatal(err)
			}
			if p.selection.IP != tc.machine || hostPanelInitialIP(p.selection) != tc.initial || p.selection.PanelListen != tc.listen || p.selection.PanelURL != tc.origin {
				t.Fatalf("unexpected selection: %+v", p.selection)
			}
		})
	}
	t.Run("empty IPv6 controller default", func(t *testing.T) {
		args := []string{"-version", "preview", "-sha256", protocol.Digest([]byte("fixture binary")), "-controller-url", "https://[2001:db8::7]:7790", "-ip="}
		p, err := parseControllerHostSelection(args, io.Discard, 0)
		if err != nil {
			t.Fatal(err)
		}
		if p.selection.IP != "" || hostPanelInitialIP(p.selection) != "2001:db8::7" || p.selection.PanelListen != ":7788" || p.selection.PanelURL != "" {
			t.Fatalf("unexpected selection: %+v", p.selection)
		}
	})
}

func TestControllerCurrentIngressDefaultsAndReplay(t *testing.T) {
	base := []string{"-version", "preview", "-sha256", protocol.Digest([]byte("fixture binary")), "-controller-url", "https://machine.example.test:7790"}
	parse := func(extra ...string) parsedControllerHostSelection {
		t.Helper()
		p, err := parseControllerHostSelection(append(append([]string{}, base...), extra...), io.Discard, 0)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	// A DNS origin is already a native HTTPS ingress selection, without a
	// guided-method marker. Its ordinary default and replay remain unchanged.
	dns := parse("-ip=", "-panel-url", "https://panel.example.test")
	if dns.selection.DashboardIngress || dns.selection.PanelListen != "127.0.0.1:7788" || hostPanelInitialIP(dns.selection) != "" {
		t.Fatalf("DNS ingress defaults: %+v", dns.selection)
	}
	dnsReplay := parse("-ip=", "-panel-url", "https://panel.example.test")
	resumeControllerDashboardSelection(&dnsReplay.selection, dns.selection, dnsReplay.selectionSource)
	if dnsReplay.selection != dns.selection {
		t.Fatalf("DNS ingress replay: %+v", dnsReplay.selection)
	}

	for _, host := range []string{"192.0.2.9", "2001:db8::9", "panel.example.test"} {
		t.Run(host, func(t *testing.T) {
			answers := []string{"3", host, "443", "7788"}
			credentials := setupCredentials{terminal: io.Discard, read: func(context.Context, string, bool) ([]byte, error) {
				if len(answers) == 0 {
					t.Fatal("unexpected guided prompt")
				}
				answer := answers[0]
				answers = answers[1:]
				return []byte(answer), nil
			}}
			retained, retry, err := retryControllerDashboard(context.Background(), dns.selection, credentials)
			if err != nil || !retry || len(answers) != 0 || !retained.DashboardIngress {
				t.Fatalf("guided ingress: %+v retry=%v err=%v", retained, retry, err)
			}
			for _, ipArgs := range [][]string{nil, {"-ip="}} {
				args := append([]string{"-panel-url", retained.PanelURL}, ipArgs...)
				replay := parse(args...)
				resumeControllerDashboardSelection(&replay.selection, retained, replay.selectionSource)
				if replay.selection != retained || hostPanelInitialIP(replay.selection) != "" {
					t.Fatalf("guided ingress replay %v: %+v", ipArgs, replay.selection)
				}
				explicit := parse(append(args, "-panel-listen", ":7788")...)
				resumeControllerDashboardSelection(&explicit.selection, retained, explicit.selectionSource)
				if explicit.selection.PanelListen != ":7788" {
					t.Fatalf("explicit listener overwritten: %+v", explicit.selection)
				}
			}
		})
	}
}

func TestControllerEmptyIPNativeTLSAndReplay(t *testing.T) {
	for _, tc := range []struct {
		name, controller, dashboard, mismatch string
		override                              bool
	}{
		{"IPv4 default", "127.0.0.1", "127.0.0.1", "192.0.2.99", false},
		{"IPv4 override", "127.0.0.1", "127.0.0.2", "192.0.2.99", true},
		{"IPv6 default", "2001:db8::7", "2001:db8::7", "2001:db8::99", false},
		{"IPv6 override", "2001:db8::7", "2001:db8::9", "2001:db8::99", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			// Reserve both selections together, then release only these
			// task-owned sockets before the native preflight and panel init.
			machine, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			panelListener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				machine.Close()
				t.Fatal(err)
			}
			machineAddr, panelAddr := machine.Addr().String(), panelListener.Addr().String()
			machine.Close()
			panelListener.Close()
			dir := t.TempDir()
			state, intentDir := filepath.Join(dir, "state"), filepath.Join(dir, "setup")
			if err := os.Mkdir(state, 0700); err != nil {
				t.Fatal(err)
			}
			dsn := filepath.Join(dir, "dsn")
			if err := os.WriteFile(dsn, []byte("fixture-dsn"), 0600); err != nil {
				t.Fatal(err)
			}
			args := []string{"-version", "preview", "-sha256", protocol.Digest([]byte("fixture binary")), "-controller-url", "https://" + net.JoinHostPort(tc.controller, "7790"), "-ip=", "-listen", machineAddr, "-panel-listen", panelAddr, "-dsn-file", dsn}
			if tc.override {
				args = append(args, "-panel-url", "https://"+net.JoinHostPort(tc.dashboard, "8443"))
			}
			parse := func(args []string) parsedControllerHostSelection {
				t.Helper()
				p, err := parseControllerHostSelection(args, io.Discard, 0)
				if err != nil {
					t.Fatal(err)
				}
				return p
			}
			p := parse(args)
			if p.selection.IP != "" || p.selection.DashboardInitialIP != tc.dashboard || p.selectionSource.omittedIP {
				t.Fatalf("wrong inferred selection: %+v", p)
			}
			intent := controllerHostIntent{Epoch: "controller-retained-epoch", Selection: p.selection}
			if err := publishControllerHostIntent(ctx, intentDir, intent, []byte(panelTestPassword)); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(intentDir, "intent.json")
			before, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			attempt := func(candidate *parsedControllerHostSelection, targetDir string, unpublished bool) error {
				t.Helper()
				lock, err := os.Open(targetDir)
				if err != nil {
					t.Fatal(err)
				}
				defer lock.Close()
				if err := unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
					t.Fatal(err)
				}
				defer unix.Flock(int(lock.Fd()), unix.LOCK_UN)
				targetPath := filepath.Join(targetDir, "intent.json")
				var stored controllerHostIntent
				if err := readSelectedConfig(targetPath, &stored); err != nil {
					t.Fatal(err)
				}
				_, err = prepareRetainedControllerSelection(ctx, &candidate.selection, &stored, targetPath, state, setupCredentials{}, candidate.selectionSource, io.Discard, func() (bool, error) { return unpublished, nil })
				return err
			}
			var omittedArgs []string
			for _, arg := range args {
				if arg != "-ip=" {
					omittedArgs = append(omittedArgs, arg)
				}
			}
			omittedIntentDir := filepath.Join(dir, "setup-omitted")
			omittedIntent := controllerHostIntent{Epoch: "controller-retained-epoch", Selection: parse(omittedArgs).selection}
			if err := publishControllerHostIntent(ctx, omittedIntentDir, omittedIntent, []byte(panelTestPassword)); err != nil {
				t.Fatal(err)
			}
			for _, unpublished := range []bool{false, true} {
				replay := parse(args)
				if err := attempt(&replay, intentDir, unpublished); err != nil || replay.selection != intent.Selection {
					t.Fatalf("exact replay unpublished=%v: %+v err=%v", unpublished, replay.selection, err)
				}
				omitted := parse(omittedArgs)
				if err := attempt(&omitted, intentDir, unpublished); err != nil || omitted.selection != intent.Selection {
					t.Fatalf("omitted replay unpublished=%v: %+v err=%v", unpublished, omitted.selection, err)
				}
				mismatch := parse(append(append([]string{}, args...), "-ip", tc.mismatch))
				err := attempt(&mismatch, intentDir, unpublished)
				if err == nil || diagnostic.Describe(err).Stage != "deployment.controller_setup.host_conflict" {
					t.Fatalf("explicit mismatch unpublished=%v: %v", unpublished, err)
				}
				emptyMismatch := parse(args)
				err = attempt(&emptyMismatch, omittedIntentDir, unpublished)
				if err == nil || diagnostic.Describe(err).Stage != "deployment.controller_setup.host_conflict" {
					t.Fatalf("empty mismatch unpublished=%v: %v", unpublished, err)
				}
			}
			after, err := os.ReadFile(path)
			if err != nil || string(before) != string(after) {
				t.Fatalf("retained intent changed: %v", err)
			}
			panel := hostControllerSetupPanel(intent.Selection)
			panel.PasswordFile = filepath.Join(intentDir, "owner-password")
			cfg := panelConfig{Listen: panel.Listen, PublicURL: panel.PublicURL, State: filepath.Join(dir, "panel-state"), Catalog: filepath.Join(dir, "backups"), Owner: panel.Owner}
			panelPath := filepath.Join(state, "panel.json")
			if err := panelCommand(ctx, controllerPanelInitArgs(panelPath, cfg, panel), strings.NewReader(""), io.Discard); err != nil {
				t.Fatal(err)
			}
			cfg, err = loadPanelConfig(panelPath)
			if err != nil {
				t.Fatal(err)
			}
			pair, err := panelTLS(cfg)
			if err != nil || pair == nil {
				t.Fatalf("native TLS: %v", err)
			}
			cert, err := os.ReadFile(cfg.Cert)
			if err != nil {
				t.Fatal(err)
			}
			roots := x509.NewCertPool()
			if !roots.AppendCertsFromPEM(cert) {
				t.Fatal("missing native certificate")
			}
			client := panelTLSFixtureServe(t, cfg, roots)
			resp, err := client.Get(cfg.PublicURL + "/login")
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK || resp.TLS == nil || len(resp.TLS.VerifiedChains) == 0 || resp.TLS.PeerCertificates[0].VerifyHostname(tc.dashboard) != nil {
				t.Fatalf("native HTTPS identity/status: %s", resp.Status)
			}
			replay := parse(args)
			if err := attempt(&replay, intentDir, false); err != nil || replay.selection != intent.Selection {
				t.Fatalf("published native replay: %+v err=%v", replay.selection, err)
			}
		})
	}
}
