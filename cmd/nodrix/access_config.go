package main

import (
	"context"
	"crypto/tls"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"path/filepath"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/diagnostic"
)

// An explicitly enabled separate machine listener, never an alternate
// Agent mTLS listener or an extension of the human panel session.
type remoteAccessConfig struct {
	Enabled bool   `json:"enabled"`
	Listen  string `json:"listen"`
	Cert    string `json:"cert"`
	Key     string `json:"key"`
}

// The read-only installer and the native listener share the selected
// TLS material validation; loading the pair is not a bind or client trust proof.
func loadRemoteAccessTLS(c remoteAccessConfig) (tls.Certificate, error) {
	if !c.Enabled || c.Listen == "" || !filepath.IsAbs(c.Cert) || !filepath.IsAbs(c.Key) {
		return tls.Certificate{}, diagnostic.Known("access.listener", "configuration", errors.New("select an enabled HTTPS address and absolute certificate/key paths"))
	}
	pair, err := tls.LoadX509KeyPair(c.Cert, c.Key)
	if err != nil {
		return tls.Certificate{}, diagnostic.Wrap("access.tls", err)
	}
	return pair, nil
}

func openRemoteAccess(c remoteAccessConfig, s *controller.Store, timeout time.Duration, requestBytes int64, source controller.AccessCatalogSource) (running, error) {
	pair, err := loadRemoteAccessTLS(c)
	if err != nil {
		return running{}, err
	}
	h, err := s.AccessHTTP(timeout, requestBytes, source)
	if err != nil {
		return running{}, diagnostic.Wrap("access.catalog", err)
	}
	l, err := net.Listen("tcp", c.Listen)
	if err != nil {
		return running{}, diagnostic.Wrap("access.listen", err)
	}
	t := &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{pair}}
	return running{&http.Server{Handler: h, ReadHeaderTimeout: timeout, ReadTimeout: timeout, WriteTimeout: timeout}, tls.NewListener(l, t)}, nil
}

// This records the actual bind result, never the TLS material or the raw
// error. A bound listener is not evidence of reachability or client trust.
type machineListenerObservation struct {
	Bound string
	Stage string
	Class string
}

func (m *backupManager) observeMachineListener(o machineListenerObservation) {
	m.mu.Lock()
	m.machineListener = o
	m.mu.Unlock()
}

func (m *backupManager) serveRemoteAccess(ctx context.Context, v running) {
	m.observeMachineListener(machineListenerObservation{Bound: v.listener.Addr().String()})
	defer m.observeMachineListener(machineListenerObservation{Stage: "access.serve"})
	slog.Info("delegated HTTPS access ready", "address", v.listener.Addr().String())
	if err := serve(ctx, []running{v}, nil); err != nil {
		slog.Error("delegated HTTPS access stopped", diagnostic.Describe(err).Attrs()...)
	}
}
