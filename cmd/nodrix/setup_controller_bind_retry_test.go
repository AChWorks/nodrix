package main

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func bindAnswers(t *testing.T, answers ...string) setupCredentials {
	return setupCredentials{terminal: io.Discard, read: func(_ context.Context, prompt string, _ bool) ([]byte, error) {
		if len(answers) == 0 {
			t.Fatalf("unexpected prompt %s", prompt)
		}
		a := answers[0]
		answers = answers[1:]
		return []byte(a), nil
	}}
}

func TestControllerRestrictedBindRetry(t *testing.T) {
	for _, tc := range []struct {
		bind, origin, cert string
		answers            []string
		wantBind, wantURL  string
	}{
		{"127.0.0.1:7788", "https://192.0.2.1:7788", "", []string{"1", "8888", ""}, "127.0.0.1:8888", "https://192.0.2.1:8888"},
		{"[::1]:7788", "https://panel.example.test", "/old", []string{"4", "", "", "", "/new", "/key"}, "[::1]:7788", "https://panel.example.test:443"},
		{"127.0.0.1:7788", "https://192.0.2.1:9443", "", []string{"1", "", "127.0.0.1:8888"}, "127.0.0.1:8888", "https://192.0.2.1:9443"},
		{"[::1]:8080", "https://panel.example.test:9443", "", []string{"3", "", "", ""}, "[::1]:8080", "https://panel.example.test:9443"},
		{"192.0.2.99:7788", "https://192.0.2.1:7788", "", []string{"1", "", "127.0.0.1:7788"}, "127.0.0.1:7788", "https://192.0.2.1:7788"},
	} {
		p := controllerHostSelection{IP: "192.0.2.1", PanelListen: tc.bind, PanelURL: tc.origin, Certificate: tc.cert}
		got, retry, err := retryControllerDashboard(context.Background(), p, bindAnswers(t, tc.answers...))
		if err != nil || !retry || got.PanelListen != tc.wantBind || got.PanelURL != tc.wantURL || tc.cert != "" && got.Certificate != "/new" {
			t.Errorf("%s: got %+v err %v", tc.bind, got, err)
		}
	}
}

func TestControllerFreshMachineBindRetry(t *testing.T) {
	listen := func() net.Listener {
		l, e := net.Listen("tcp", "127.0.0.1:0")
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { l.Close() })
		return l
	}
	busy, free, panel := listen(), listen(), listen()
	addr := free.Addr().String()
	_, port, _ := net.SplitHostPort(addr)
	free.Close()
	panel.Close()
	p := controllerHostSelection{IP: "192.0.2.1", Listen: busy.Addr().String(), PanelListen: panel.Addr().String(), ControllerURL: "https://example.test:9443", Owner: "owner"}
	for _, derived := range []bool{true, false} {
		next := p
		if err := preflightFreshControllerListeners(context.Background(), &next, bindAnswers(t, "bad", addr), derived); err != nil {
			t.Fatal(err)
		}
		want := p
		want.Listen = addr
		if derived {
			want.ControllerURL = "https://192.0.2.1:" + port
		}
		if next != want {
			t.Fatalf("selection %+v want %+v", next, want)
		}
	}
	next := p
	if err := preflightFreshControllerListeners(context.Background(), &next, bindAnswers(t, "/back"), false); !errors.Is(err, context.Canceled) || next != p {
		t.Fatalf("cancel: %v", err)
	}
	if err := preflightFreshControllerListeners(context.Background(), &next, setupCredentials{}, false); err == nil || next != p {
		t.Fatal("noninteractive conflict lost")
	}
}

func TestControllerForwardedACMEToManual(t *testing.T) {
	prior := controllerHostSelection{ACMEDomain: "panel.example.test", AcceptACMETerms: true, PanelURL: "https://panel.example.test", PanelListen: ":8443"}
	got, ok, err := retryControllerDashboard(context.Background(), prior, bindAnswers(t, "4", "", "", "", "/cert", "/key"))
	if err != nil || !ok || got.PanelListen != prior.PanelListen || got.PanelURL != "https://panel.example.test:443" || got.ACMEDomain != "" || got.Certificate != "/cert" {
		t.Fatalf("selection %+v err %v", got, err)
	}
}

func TestControllerIngressRetryLoopbackOnly(t *testing.T) {
	prior := controllerHostSelection{DashboardIngress: true, PanelURL: "https://panel.example.test:9443", PanelListen: "[::1]:8080"}
	got, ok, err := retryControllerDashboard(context.Background(), prior, bindAnswers(t, "3", "", "", "0.0.0.0:8080", "3", "", "", "127.0.0.1:8080"))
	if err != nil || !ok || got.PanelListen != "127.0.0.1:8080" || got.PanelURL != prior.PanelURL || !got.DashboardIngress {
		t.Fatalf("selection %+v err %v", got, err)
	}
}

func TestControllerDomainRetryBeforeTLS(t *testing.T) {
	prior := controllerHostSelection{IP: "192.0.2.1", PanelURL: "https://192.0.2.1", Certificate: "/cert", Key: "/key", Owner: "owner"}
	label := strings.Repeat("a", 63)
	invalid := []string{
		"192.0.2.7", "2001:db8::7", "999.1.2.3", "a..test", "a-.test", "a.-test",
		"_bad.test", "panel.test:443", "panel", "*.test", "panel.test.", "panel.test/path",
		label + "x.test", strings.Repeat(label+".", 3) + strings.Repeat("z", 62),
		"１９２.０.２.７", "https://panel.test", "panel.test?x", "panel@test.test",
	}
	for _, name := range append(invalid, "panel.test ") {
		p := controllerHostSelection{ACMEDomain: name, AcceptACMETerms: true}
		if selectHostACME(&p) == nil {
			t.Errorf("accepted malformed ACME domain %q", name)
		}
	}
	for _, valid := range []string{"Panel-1.test", "bücher.test", "xn--bcher-kva.test", strings.Repeat(label+".", 3) + strings.Repeat("Z", 61)} {
		answers := append([]string{"2"}, invalid...)
		answers = append(answers, valid, "", "y")
		c := bindAnswers(t, answers...)
		read := c.read
		var prompts []string
		c.read = func(ctx context.Context, prompt string, secret bool) ([]byte, error) {
			prompts = append(prompts, prompt)
			return read(ctx, prompt, secret)
		}
		got, retry, err := retryControllerDashboard(context.Background(), prior, c)
		if err != nil || !retry || !sameControllerNonPanelSelection(prior, got) || got.ACMEDomain != strings.ToLower(strings.ReplaceAll(valid, "bücher", "xn--bcher-kva")) || !got.AcceptACMETerms || len(prompts) != len(answers) {
			t.Fatalf("selection %+v retry %v err %v prompts %v", got, retry, err, prompts)
		}
		for _, prompt := range prompts[1 : len(prompts)-2] {
			if !strings.HasPrefix(prompt, "Dashboard domain") || strings.Contains(prompt, prior.IP) {
				t.Fatalf("expected only DNS correction before bind and consent, got %q", prompt)
			}
		}
	}
	for _, answers := range [][]string{{"2", "a..test", "/back", "0"}, {"2", "192.0.2.7", "panel.test", "", "n", "0"}} {
		got, retry, err := retryControllerDashboard(context.Background(), prior, bindAnswers(t, answers...))
		if err != nil || retry || got != prior {
			t.Fatalf("cancellation changed selection: %+v retry %v err %v", got, retry, err)
		}
	}
}

func TestControllerManualHostsRemainSelectable(t *testing.T) {
	for _, host := range []string{"internal", "2001:db8::1", "192.0.2.1"} {
		for _, answers := range [][]string{{"3", host, "443", ""}, {"4", host, "443", "/cert", "/key"}} {
			got, retry, err := retryControllerDashboard(context.Background(), controllerHostSelection{}, bindAnswers(t, answers...))
			if err != nil || !retry || got.PanelURL != "https://"+net.JoinHostPort(host, "443") || got.AcceptACMETerms {
				t.Fatalf("manual selection %+v retry %v err %v", got, retry, err)
			}
		}
	}
}

func TestSetupIDNAOrigin(t *testing.T) {
	const dns = "xn--bcher-kva.test"
	for _, tc := range []struct{ domain, url string }{
		{"bücher.test", ""}, {"BÜCHER.test", "https://" + dns + ":443/"}, {dns, "https://bücher.test"},
	} {
		selected := controllerHostSelection{ACMEDomain: tc.domain, PanelURL: tc.url, AcceptACMETerms: true}
		if err := selectHostACME(&selected); err != nil {
			t.Fatal(err)
		}
		if selected.ACMEDomain != dns {
			t.Fatalf("noncanonical ACME domain %q", selected.ACMEDomain)
		}
		cfg := panelTestConfig(t, t.TempDir())
		cfg.PublicURL, cfg.ACMEDomain, cfg.AcceptACMETerms = selected.PanelURL, selected.ACMEDomain, true
		if err := cfg.validate(); err != nil {
			t.Fatal(err)
		}
		handler, err := newPanel(t.Context(), cfg, nil, "")
		if err != nil {
			t.Fatal(err)
		}
		for host, want := range map[string]int{dns: 200, dns + ":443": 200, "other.test": 400} {
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://"+host+"/login", nil))
			if rec.Code != want {
				t.Fatalf("Host %s returned %d, want %d", host, rec.Code, want)
			}
		}
	}
}
