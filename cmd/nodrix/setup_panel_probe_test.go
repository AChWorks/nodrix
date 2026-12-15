package main

import (
	"context"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestControllerSetupPanelProbeIngress(t *testing.T) {
	for _, code := range []int{http.StatusOK, http.StatusServiceUnavailable, http.StatusFound} {
		t.Run(http.StatusText(code), func(t *testing.T) {
			backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/login" || r.Host != "dashboard.example.test" || r.Header.Get("X-Forwarded-Proto") != "https" || r.Header.Get("Authorization") != "" || r.TLS != nil {
					t.Error("unexpected local backend request")
					w.WriteHeader(400)
					return
				}
				w.WriteHeader(code)
			}))
			defer backend.Close()
			p := panelConfig{Listen: strings.TrimPrefix(backend.URL, "http://"), PublicURL: "https://dashboard.example.test:443"}
			got, err := probeSetupPanel(context.Background(), p)
			if code == 200 {
				if err != nil || got != "local_backend_verified_public_ingress_unverified" {
					t.Fatal(got, err)
				}
			} else if err == nil || got != "" {
				t.Fatal("non-ready backend accepted", got, err)
			}
		})
	}
}

func TestControllerSetupPanelProbeTLS(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/login" || r.TLS == nil || r.Header.Get("Authorization") != "" || r.Header.Get("X-Forwarded-Proto") != "" {
			t.Error("unexpected local TLS request")
			w.WriteHeader(400)
			return
		}
		w.WriteHeader(200)
	}))
	defer server.Close()
	certPath := filepath.Join(t.TempDir(), "cert.pem")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	p := panelConfig{Listen: strings.TrimPrefix(server.URL, "https://"), PublicURL: server.URL, Cert: certPath}
	got, err := probeSetupPanel(context.Background(), p)
	if err != nil || got != "local_https_verified" {
		t.Fatal(got, err)
	}
	p.PublicURL = "https://wrong.example.test"
	if got, err = probeSetupPanel(context.Background(), p); err == nil || got != "" {
		t.Fatal("wrong TLS authority accepted", got, err)
	}
}

func TestControllerSetupPanelProbeLocalHTTP(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/login" || r.Header.Get("X-Forwarded-Proto") != "" {
			t.Error("unexpected local request")
			w.WriteHeader(400)
			return
		}
		w.WriteHeader(200)
	}))
	defer s.Close()
	p := panelConfig{Listen: strings.TrimPrefix(s.URL, "http://")}
	if got, err := probeSetupPanel(context.Background(), p); err != nil || got != "local_backend_verified_public_ingress_unverified" {
		t.Fatal(got, err)
	}
}
