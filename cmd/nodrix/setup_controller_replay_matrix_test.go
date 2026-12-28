package main

import (
	"bytes"
	"context"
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

func TestControllerIngressReplayMatrix(t *testing.T) {
	ctx := context.Background()
	for _, origins := range []struct{ name, initial, destination string }{
		{"IP to DNS", "192.0.2.7", "panel.example.test"},
		{"DNS to IP", "panel.example.test", "192.0.2.8"},
		{"IP to IP", "192.0.2.7", "192.0.2.8"},
		{"same IP", "192.0.2.7", "192.0.2.7"},
	} {
		for _, bind := range []string{"exact", "loopback IPv4", "loopback IPv6"} {
			t.Run(origins.name+"/"+bind, func(t *testing.T) {
				free := func(address string) string {
					t.Helper()
					l, err := net.Listen("tcp", address)
					if err != nil {
						if address == "[::1]:0" {
							t.Skipf("IPv6 loopback unavailable: %v", err)
						}
						t.Fatal(err)
					}
					addr := l.Addr().String()
					l.Close()
					return addr
				}
				machine, oldBind := free("127.0.0.1:0"), free("127.0.0.1:0")
				newBind := oldBind
				switch bind {
				case "loopback IPv4":
					for newBind == oldBind || newBind == machine {
						newBind = free("127.0.0.1:0")
					}
				case "loopback IPv6":
					newBind = free("[::1]:0")
				}
				for machine == oldBind || machine == newBind {
					machine = free("127.0.0.1:0")
				}
				dir := t.TempDir()
				state, intentDir := filepath.Join(dir, "state"), filepath.Join(dir, "setup")
				if err := os.Mkdir(state, 0700); err != nil {
					t.Fatal(err)
				}
				dsn := filepath.Join(dir, "dsn")
				if err := os.WriteFile(dsn, []byte("fixture-dsn"), 0600); err != nil {
					t.Fatal(err)
				}
				base := []string{"-version", "preview", "-sha256", protocol.Digest([]byte("fixture binary")), "-controller-url", "https://machine.example.test:7790", "-listen", machine, "-dsn-file", dsn}
				parse := func(extra ...string) parsedControllerHostSelection {
					t.Helper()
					p, err := parseControllerHostSelection(append(append([]string{}, base...), extra...), io.Discard, 0)
					if err != nil {
						t.Fatal(err)
					}
					return p
				}
				initial := parse("-panel-url", "https://"+origins.initial, "-panel-listen", oldBind)
				_, port, _ := net.SplitHostPort(oldBind)
				answers := []string{"3", origins.destination, "443", port}
				var output bytes.Buffer
				credentials := setupCredentials{terminal: &output, read: func(context.Context, string, bool) ([]byte, error) {
					if len(answers) == 0 {
						t.Fatal("unexpected guided prompt")
					}
					answer := answers[0]
					answers = answers[1:]
					return []byte(answer), nil
				}}
				selected, retry, err := retryControllerDashboard(ctx, initial.selection, credentials)
				if err != nil || !retry || len(answers) != 0 || !selected.DashboardIngress {
					t.Fatalf("guided selection: %+v retry=%v err=%v", selected, retry, err)
				}
				intent := controllerHostIntent{Epoch: "controller-retained-epoch", Selection: selected}
				if err = publishControllerHostIntent(ctx, intentDir, intent, []byte(panelTestPassword)); err != nil {
					t.Fatal(err)
				}
				path := filepath.Join(intentDir, "intent.json")
				attempt := func(p *parsedControllerHostSelection, unpublished bool) error {
					t.Helper()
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
					if e = readSelectedConfig(path, &retained); e != nil {
						t.Fatal(e)
					}
					_, e = prepareRetainedControllerSelection(ctx, &p.selection, &retained, path, state, setupCredentials{}, p.selectionSource, &output, func() (bool, error) { return unpublished, nil })
					if retained.Epoch != intent.Epoch {
						t.Fatal("installation epoch changed")
					}
					return e
				}
				exact := parse("-panel-url", selected.PanelURL, "-panel-listen", oldBind)
				if err = attempt(&exact, false); err != nil || exact.selection != selected {
					t.Fatalf("published exact replay: %+v err=%v", exact.selection, err)
				}
				explicit := parse("-panel-url", selected.PanelURL, "-panel-listen", oldBind, "-ip", selected.IP)
				if explicit.selectionSource.omittedIP || attempt(&explicit, false) != nil || explicit.selection != selected {
					t.Fatalf("matching explicit IP replay: %+v", explicit.selection)
				}
				for _, extra := range [][]string{{"-ip", "192.0.2.99"}, {"-controller-url", "https://other.example.test:7790"}} {
					for _, unpublished := range []bool{false, true} {
						args := append([]string{"-panel-url", selected.PanelURL, "-panel-listen", oldBind}, extra...)
						mismatch := parse(args...)
						err = attempt(&mismatch, unpublished)
						if err == nil || diagnostic.Describe(err).Stage != "deployment.controller_setup.host_conflict" {
							t.Fatalf("mismatch %v unpublished=%v: %v", extra, unpublished, err)
						}
					}
				}
				// An explicit empty IP is not an omitted IP and must not be
				// inferred from the destination.
				empty := parse("-panel-url", selected.PanelURL, "-panel-listen", oldBind, "-ip", "")
				if empty.selectionSource.omittedIP || empty.selection.IP != "" {
					t.Fatalf("explicit empty IP: %+v", empty)
				}
				if selected.IP != "" && attempt(&empty, false) == nil {
					t.Fatal("explicit empty machine IP accepted")
				}
				origin := selected.PanelURL
				if bind != "exact" {
					origin = "https://" + strings.ToUpper(origins.destination) + "/"
					published := parse("-panel-url", origin, "-panel-listen", newBind)
					if err = attempt(&published, false); err == nil {
						t.Fatal("published bind correction accepted")
					}
				}
				replay := parse("-panel-url", origin, "-panel-listen", newBind)
				if err = attempt(&replay, true); err != nil || replay.selection.IP != selected.IP || !replay.selection.DashboardIngress {
					t.Fatalf("unpublished replay: %+v err=%v", replay.selection, err)
				}
				var retained controllerHostIntent
				if err = readSelectedConfig(path, &retained); err != nil || retained.Epoch != intent.Epoch || retained.Selection != replay.selection {
					t.Fatalf("intent: %+v err=%v", retained, err)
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
				if err != nil || tlsConfig != nil || cfg.Listen != newBind || cfg.PublicURL != origin || panel.InitialIP != "" {
					t.Fatalf("native ingress: %+v TLS=%v err=%v", cfg, tlsConfig != nil, err)
				}
			})
		}
	}
}

func TestControllerReplayModeAndProvenance(t *testing.T) {
	base := controllerHostSelection{IP: "192.0.2.7", ControllerURL: "https://machine.example.test:7790", PanelURL: "https://192.0.2.7:443", PanelListen: "127.0.0.1:7788", DashboardIngress: true}
	for _, tc := range []struct {
		name    string
		edit    func(*controllerHostSelection)
		source  controllerSelectionSource
		ingress bool
	}{
		{"equivalent IPv4 origin", func(p *controllerHostSelection) { p.PanelURL = "https://192.0.2.7/"; p.PanelListen = "[::1]:9999" }, controllerSelectionSource{command: true}, true},
		{"different origin", func(p *controllerHostSelection) { p.PanelURL = "https://192.0.2.8:443" }, controllerSelectionSource{command: true}, false},
		{"different port", func(p *controllerHostSelection) { p.PanelURL = "https://192.0.2.7:8443" }, controllerSelectionSource{command: true}, false},
		{"non-loopback", func(p *controllerHostSelection) { p.PanelListen = "0.0.0.0:9999" }, controllerSelectionSource{command: true}, false},
		{"manual certificate", func(p *controllerHostSelection) { p.Certificate, p.Key = "/cert", "/key" }, controllerSelectionSource{command: true}, false},
		{"automatic TLS", func(p *controllerHostSelection) { p.ACMEDomain = "panel.example.test" }, controllerSelectionSource{command: true}, false},
		{"guided direct TLS", func(*controllerHostSelection) {}, controllerSelectionSource{}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			next := base
			next.DashboardIngress = false
			tc.edit(&next)
			resumeControllerDashboardSelection(&next, base, tc.source)
			if next.DashboardIngress != tc.ingress {
				t.Fatalf("unexpected method: %+v", next)
			}
		})
	}
	// A newly inferred browser IP remains the selected direct TLS IP,
	// rather than silently becoming the retained machine IP or HTTP.
	next := base
	next.IP, next.PanelURL, next.DashboardIngress = "192.0.2.8", "https://192.0.2.8", false
	resumeControllerDashboardSelection(&next, base, controllerSelectionSource{command: true, omittedIP: true})
	if next.IP != base.IP || hostPanelInitialIP(next) != "192.0.2.8" {
		t.Fatalf("machine/dashboard identity conflated: %+v", next)
	}
	answers := []string{"1", "443"}
	var out bytes.Buffer
	credentials := setupCredentials{terminal: &out, read: func(context.Context, string, bool) ([]byte, error) {
		if len(answers) == 0 {
			t.Fatal("unexpected guided prompt")
		}
		answer := answers[0]
		answers = answers[1:]
		return []byte(answer), nil
	}}
	guided, retry, err := retryControllerDashboard(context.Background(), base, credentials)
	if err != nil || !retry || len(answers) != 0 {
		t.Fatalf("guided TLS: %+v retry=%v err=%v", guided, retry, err)
	}
	resumeControllerDashboardSelection(&guided, base, controllerSelectionSource{})
	if guided.DashboardIngress || hostPanelInitialIP(guided) != base.IP {
		t.Fatalf("guided TLS choice was undone: %+v", guided)
	}
	for _, tc := range []struct {
		a, b string
		want bool
	}{
		{"https://PANEL.example.test/", "https://panel.example.test:443", true},
		{"https://[2001:db8::7]", "https://[2001:0db8::7]:443/", true},
		{"https://[2001:db8::7]:444", "https://[2001:db8::7]", false},
		{"https://panel.example.test", "https://other.example.test", false},
	} {
		if got := sameControllerDashboardOrigin(tc.a, tc.b); got != tc.want {
			t.Errorf("origins %q, %q: %v", tc.a, tc.b, got)
		}
	}
	for _, tc := range []struct {
		name string
		args []string
	}{
		{"certificate", []string{"-panel-cert", "/selected/cert", "-panel-key", "/selected/key"}},
		{"ACME", []string{"-acme-domain", "panel.example.test", "-accept-acme-terms"}},
	} {
		t.Run(tc.name+" parser", func(t *testing.T) {
			prior := base
			prior.PanelURL = "https://panel.example.test"
			args := []string{"-version", "preview", "-sha256", protocol.Digest([]byte("fixture binary")), "-controller-url", prior.ControllerURL, "-ip", prior.IP, "-panel-url", prior.PanelURL, "-panel-listen", prior.PanelListen}
			p, e := parseControllerHostSelection(append(args, tc.args...), io.Discard, 0)
			if e != nil {
				t.Fatal(e)
			}
			resumeControllerDashboardSelection(&p.selection, prior, p.selectionSource)
			if p.selection.DashboardIngress || hostPanelInitialIP(p.selection) != "" ||
				(tc.name == "certificate" && (p.selection.Certificate == "" || p.selection.Key == "")) ||
				(tc.name == "ACME" && p.selection.ACMEDomain == "") {
				t.Fatalf("explicit TLS selection lost: %+v", p.selection)
			}
		})
	}
}

func TestControllerReplayNonLoopbackHTTPRejectedByNativePanel(t *testing.T) {
	root := t.TempDir()
	password := filepath.Join(root, "password")
	if err := os.WriteFile(password, []byte(panelTestPassword), 0600); err != nil {
		t.Fatal(err)
	}
	prior := controllerHostSelection{IP: "192.0.2.7", ControllerURL: "https://machine.example.test:7790", PanelURL: "https://panel.example.test", PanelListen: "127.0.0.1:7788", DashboardIngress: true}
	next := prior
	next.PanelListen, next.DashboardIngress = "0.0.0.0:7788", false
	resumeControllerDashboardSelection(&next, prior, controllerSelectionSource{command: true})
	panel := hostControllerSetupPanel(next)
	panel.PasswordFile = password
	cfg := panelConfig{Listen: panel.Listen, PublicURL: panel.PublicURL, State: filepath.Join(root, "state"), Catalog: filepath.Join(root, "backups"), Owner: "owner"}
	path := filepath.Join(root, "panel.json")
	if err := panelCommand(context.Background(), controllerPanelInitArgs(path, cfg, panel), strings.NewReader(""), io.Discard); err == nil {
		t.Fatal("untrusted non-loopback HTTP accepted")
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatalf("panel configuration unexpectedly published: %v", err)
	}
}

func TestControllerReplayKeepsInferredDashboardTLSIP(t *testing.T) {
	ctx := context.Background()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	bind := l.Addr().String()
	l.Close()
	machine := bind
	for machine == bind {
		l, err = net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		machine = l.Addr().String()
		l.Close()
	}
	dir := t.TempDir()
	state, intentDir := filepath.Join(dir, "state"), filepath.Join(dir, "setup")
	if err = os.Mkdir(state, 0700); err != nil {
		t.Fatal(err)
	}
	dsn := filepath.Join(dir, "dsn")
	if err = os.WriteFile(dsn, []byte("fixture-dsn"), 0600); err != nil {
		t.Fatal(err)
	}
	base := []string{"-version", "preview", "-sha256", protocol.Digest([]byte("fixture binary")), "-controller-url", "https://machine.example.test:7790", "-listen", machine, "-dsn-file", dsn, "-panel-listen", bind}
	parse := func(origin string) parsedControllerHostSelection {
		t.Helper()
		p, e := parseControllerHostSelection(append(append([]string{}, base...), "-panel-url", origin), io.Discard, 0)
		if e != nil {
			t.Fatal(e)
		}
		return p
	}
	initial := parse("https://192.0.2.7")
	intent := controllerHostIntent{Epoch: "controller-retained-epoch", Selection: initial.selection}
	if err = publishControllerHostIntent(ctx, intentDir, intent, []byte(panelTestPassword)); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(intentDir, "intent.json")
	run := func(p *parsedControllerHostSelection, unpublished bool) error {
		t.Helper()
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
		if e = readSelectedConfig(path, &retained); e != nil {
			t.Fatal(e)
		}
		_, e = prepareRetainedControllerSelection(ctx, &p.selection, &retained, path, state, setupCredentials{}, p.selectionSource, io.Discard, func() (bool, error) { return unpublished, nil })
		return e
	}
	next := parse("https://127.0.0.1")
	if err = run(&next, true); err != nil || next.selection.IP != "192.0.2.7" || hostPanelInitialIP(next.selection) != "127.0.0.1" {
		t.Fatalf("changed dashboard: %+v err=%v", next.selection, err)
	}
	replay := parse("https://127.0.0.1")
	if err = run(&replay, false); err != nil || replay.selection != next.selection {
		t.Fatalf("direct TLS replay: %+v err=%v", replay.selection, err)
	}
	panel := hostControllerSetupPanel(replay.selection)
	panel.PasswordFile = filepath.Join(intentDir, "owner-password")
	cfg := panelConfig{Listen: panel.Listen, PublicURL: panel.PublicURL, State: filepath.Join(dir, "panel-state"), Catalog: filepath.Join(dir, "backups"), Owner: panel.Owner}
	path = filepath.Join(state, "panel.json")
	if err = panelCommand(ctx, controllerPanelInitArgs(path, cfg, panel), strings.NewReader(""), io.Discard); err != nil {
		t.Fatal(err)
	}
	cfg, err = loadPanelConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	tlsConfig, err := panelTLS(cfg)
	if err != nil || tlsConfig == nil || cfg.PublicURL != panel.PublicURL {
		t.Fatalf("native direct TLS: %+v TLS=%v err=%v", cfg, tlsConfig != nil, err)
	}
}
