package main

import (
	"context"
	"errors"
	"io"
	"net"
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
