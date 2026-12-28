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
	"time"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
	"golang.org/x/sys/unix"
)

func TestControllerRetryDirectIPPrecedence(t *testing.T) {
	for _, tc := range []struct {
		name string
		p    controllerHostSelection
		want string
	}{
		{"effective direct", controllerHostSelection{DashboardInitialIP: "192.0.2.1", IP: "192.0.2.2", PanelURL: "https://192.0.2.3", ControllerURL: "https://192.0.2.4"}, "192.0.2.1"},
		{"manual uses selected", controllerHostSelection{Certificate: "/cert", DashboardInitialIP: "192.0.2.1", IP: "192.0.2.2", PanelURL: "https://192.0.2.3", ControllerURL: "https://192.0.2.4"}, "192.0.2.2"},
		{"manual uses panel", controllerHostSelection{Certificate: "/cert", PanelURL: "https://[2001:db8::3]", ControllerURL: "https://[2001:db8::4]"}, "2001:db8::3"},
		{"ACME uses controller", controllerHostSelection{ACMEDomain: "panel.example.test", PanelURL: "https://panel.example.test", ControllerURL: "https://[2001:db8::4]"}, "2001:db8::4"},
		{"ingress uses panel", controllerHostSelection{DashboardIngress: true, PanelURL: "https://192.0.2.3", ControllerURL: "https://192.0.2.4"}, "192.0.2.3"},
		{"unspecified skipped", controllerHostSelection{DashboardInitialIP: "::", IP: "0.0.0.0", PanelURL: "https://[::]", ControllerURL: "https://192.0.2.4"}, "192.0.2.4"},
		{"no numeric address", controllerHostSelection{Certificate: "/cert", PanelURL: "https://panel.example.test", ControllerURL: "https://machine.example.test"}, ""},
		{"no usable address", controllerHostSelection{PanelURL: "https://0.0.0.0", ControllerURL: "https://[::]"}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := retryControllerDirectIP(tc.p); got != tc.want {
				t.Fatalf("direct IP = %q, want %q", got, tc.want)
			}
			answers := []string{"1", "8443"}
			if tc.want == "" {
				answers[1] = "0"
			}
			credentials := setupCredentials{terminal: io.Discard, read: func(_ context.Context, prompt string, _ bool) ([]byte, error) {
				if len(answers) == 0 {
					t.Fatalf("unexpected prompt: %s", prompt)
				}
				answer := answers[0]
				answers = answers[1:]
				return []byte(answer), nil
			}}
			next, retry, err := retryControllerDashboard(context.Background(), tc.p, credentials)
			if err != nil || len(answers) != 0 || retry != (tc.want != "") {
				t.Fatalf("retry=%v answers=%v err=%v", retry, answers, err)
			}
			if tc.want == "" {
				if next != tc.p {
					t.Fatalf("unavailable IP changed selection: %+v", next)
				}
			} else if !sameControllerNonPanelSelection(tc.p, next) || next.PanelURL != "https://"+net.JoinHostPort(tc.want, "8443") || hostPanelInitialIP(next) != tc.want || next.Certificate != "" || next.ACMEDomain != "" || next.DashboardIngress {
				t.Fatalf("direct selection: %+v", next)
			}
		})
	}
}

func TestControllerEmptyIPFailedCertificateDirectRetryNativeTLS(t *testing.T) {
	for _, host := range []string{"127.0.0.1", "2001:db8::7"} {
		t.Run(host, func(t *testing.T) {
			ctx := context.Background()
			machine, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			panelListener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				machine.Close()
				t.Fatal(err)
			}
			machineAddr := machine.Addr().String()
			_, port, err := net.SplitHostPort(panelListener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			machine.Close()
			panelListener.Close()

			dir := t.TempDir()
			state, intentDir := filepath.Join(dir, "state"), filepath.Join(dir, "setup")
			if err := os.Mkdir(state, 0700); err != nil {
				t.Fatal(err)
			}
			dsn, cert, key := filepath.Join(dir, "dsn"), filepath.Join(dir, "cert"), filepath.Join(dir, "key")
			panelTLSFixtureWrite(t, dsn, []byte("fixture-dsn"))
			ca := newPanelTLSFixtureCA(t)
			pair := ca.issue(t, 2, panelTLSFixtureHost, ca.now.Add(-time.Hour), ca.now.AddDate(0, 1, 0))
			panelTLSFixtureWrite(t, cert, pair.cert)
			panelTLSFixtureWrite(t, key, pair.key)
			base := []string{"-version", "preview", "-sha256", protocol.Digest([]byte("fixture binary")), "-controller-url", "https://" + net.JoinHostPort(host, "7790"), "-ip=", "-listen", machineAddr, "-dsn-file", dsn}
			initialArgs := append(append([]string{}, base...), "-panel-listen", ":"+port, "-panel-cert", cert, "-panel-key", key)
			parse := func(args []string) parsedControllerHostSelection {
				t.Helper()
				p, err := parseControllerHostSelection(args, io.Discard, 0)
				if err != nil {
					t.Fatal(err)
				}
				return p
			}
			initial := parse(initialArgs)
			if initial.selection.IP != "" || initial.selection.DashboardInitialIP != "" || initial.selection.PanelURL != "https://"+net.JoinHostPort(host, port) {
				t.Fatalf("initial manual selection: %+v", initial.selection)
			}
			intent := controllerHostIntent{Epoch: "controller-retained-epoch", Selection: initial.selection}
			if err := publishControllerHostIntent(ctx, intentDir, intent, []byte(panelTestPassword)); err != nil {
				t.Fatal(err)
			}
			intentPath := filepath.Join(intentDir, "intent.json")
			var stages []string
			var sources []controllerSelectionSource
			attempt := func(unpublished bool) func(*controllerHostSelection, controllerSelectionSource) (controllerHostResult, error) {
				return func(p *controllerHostSelection, source controllerSelectionSource) (controllerHostResult, error) {
					t.Helper()
					sources = append(sources, source)
					lock, err := os.Open(intentDir)
					if err != nil {
						t.Fatal(err)
					}
					defer lock.Close()
					if err := unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
						t.Fatal(err)
					}
					defer unix.Flock(int(lock.Fd()), unix.LOCK_UN)
					var retained controllerHostIntent
					if err := readSelectedConfig(intentPath, &retained); err != nil {
						t.Fatal(err)
					}
					_, err = prepareRetainedControllerSelection(ctx, p, &retained, intentPath, state, setupCredentials{}, source, io.Discard, func() (bool, error) { return unpublished, nil })
					if err != nil {
						stages = append(stages, diagnostic.Describe(err).Stage)
					}
					return controllerHostResult{State: retained.Epoch}, err
				}
			}
			answers := []string{"1", port}
			credentials := setupCredentials{terminal: io.Discard, read: func(_ context.Context, prompt string, _ bool) ([]byte, error) {
				if len(answers) == 0 {
					t.Fatalf("unexpected prompt: %s", prompt)
				}
				answer := answers[0]
				answers = answers[1:]
				return []byte(answer), nil
			}}
			result, err := runControllerDashboardSetup(ctx, &initial.selection, credentials, initial.selectionSource, attempt(true))
			if err != nil || result.State != intent.Epoch || len(answers) != 0 || len(stages) != 1 || stages[0] != "deployment.controller_setup.host_certificate/panel.tls.hostname" || len(sources) != 2 || !sources[0].command || sources[1].command {
				t.Fatalf("retry: result=%+v stages=%v sources=%v answers=%v err=%v", result, stages, sources, answers, err)
			}
			var retained controllerHostIntent
			if err := readSelectedConfig(intentPath, &retained); err != nil {
				t.Fatal(err)
			}
			if retained.Epoch != intent.Epoch || retained.Selection != initial.selection || retained.Selection.IP != "" || retained.Selection.DashboardInitialIP != host || hostPanelInitialIP(retained.Selection) != host || retained.Selection.Certificate != "" || retained.Selection.Key != "" || !sameControllerNonPanelSelection(intent.Selection, retained.Selection) {
				t.Fatalf("retry selection: %+v", retained)
			}
			replayArgs := append(append([]string{}, base...), "-panel-listen", ":"+port, "-panel-url", retained.Selection.PanelURL)
			for _, unpublished := range []bool{true, false} {
				replay := parse(replayArgs)
				_, err := runControllerDashboardSetup(ctx, &replay.selection, setupCredentials{}, replay.selectionSource, attempt(unpublished))
				if err != nil || replay.selection != retained.Selection {
					t.Fatalf("exact replay unpublished=%v: %+v err=%v", unpublished, replay.selection, err)
				}
				mismatch := parse(append(append([]string{}, replayArgs...), "-ip", "192.0.2.99"))
				_, err = runControllerDashboardSetup(ctx, &mismatch.selection, setupCredentials{}, mismatch.selectionSource, attempt(unpublished))
				if err == nil || diagnostic.Describe(err).Stage != "deployment.controller_setup.host_conflict" {
					t.Fatalf("machine mismatch unpublished=%v: %v", unpublished, err)
				}
			}

			panel := hostControllerSetupPanel(retained.Selection)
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
			certPEM, err := os.ReadFile(cfg.Cert)
			if err != nil {
				t.Fatal(err)
			}
			roots := x509.NewCertPool()
			if !roots.AppendCertsFromPEM(certPEM) {
				t.Fatal("missing native certificate")
			}
			client := panelTLSFixtureServe(t, cfg, roots)
			resp, err := client.Get(cfg.PublicURL + "/login")
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK || resp.TLS == nil || len(resp.TLS.VerifiedChains) == 0 || resp.TLS.PeerCertificates[0].VerifyHostname(host) != nil {
				t.Fatalf("native HTTPS identity/status: %s", resp.Status)
			}
			replay := parse(replayArgs)
			_, err = runControllerDashboardSetup(ctx, &replay.selection, setupCredentials{}, replay.selectionSource, attempt(false))
			if err != nil || replay.selection != retained.Selection {
				t.Fatalf("published native replay: %+v err=%v", replay.selection, err)
			}
		})
	}
}
