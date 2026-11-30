package agent

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/AChWorks/nodrix/internal/protocol"
)

type SyncConfig struct {
	URL, JoinFile                               string
	RequestTimeout, PollInterval, EffectTimeout time.Duration
	Parallelism                                 int
	TLS                                         *tls.Config
}
type Syncer struct {
	j      *Journal
	c      SyncConfig
	client *http.Client
	// An unbuffered opportunity is offered only after a successful
	// management cycle; absent/busy telemetry never delays the cycle.
	telemetryReady   chan struct{}
	telemetryAllowed atomic.Bool
}

func NewSyncer(j *Journal, c SyncConfig) (*Syncer, error) {
	u, e := url.Parse(c.URL)
	if e != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Path != "" && u.Path != "/" || c.TLS == nil || c.TLS.InsecureSkipVerify {
		return nil, errors.New("trusted HTTPS Controller URL required")
	}
	if c.RequestTimeout <= 0 || c.PollInterval <= 0 || c.EffectTimeout <= 0 || c.Parallelism <= 0 {
		return nil, errors.New("positive sync configuration required")
	}
	c.URL = strings.TrimRight(c.URL, "/")
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = nil
	tr.TLSClientConfig = c.TLS
	return &Syncer{j: j, c: c, client: &http.Client{Transport: tr, Timeout: c.RequestTimeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, telemetryReady: make(chan struct{})}, nil
}

type httpStatus int

func (h httpStatus) Error() string { return fmt.Sprintf("controller HTTP %d", h) }
func (s *Syncer) request(ctx context.Context, method, path string, in, out any) error {
	return s.requestAdmitted(ctx, method, path, in, out, nil)
}

// Admission is the linearization point for an optional network request.
// Prepare/marshal first; an atomic idle-window read never holds a lock
// across HTTP or makes management wait. An admitted request may finish
// independently when the next management cycle starts.
func (s *Syncer) requestAdmitted(ctx context.Context, method, path string, in, out any, admit func() bool) error {
	var body io.Reader
	if in != nil {
		b, e := json.Marshal(in)
		if e != nil {
			return e
		}
		body = bytes.NewReader(b)
	}
	req, e := http.NewRequestWithContext(ctx, method, s.c.URL+path, body)
	if e != nil {
		return e
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if admit != nil && !admit() {
		return errTelemetryPaused
	}
	resp, e := s.client.Do(req)
	if e != nil {
		return e
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("controller %s: %w", path, httpStatus(resp.StatusCode))
	}
	if out != nil {
		return json.NewDecoder(resp.Body).Decode(out)
	}
	_, e = io.Copy(io.Discard, resp.Body)
	return e
}
func (s *Syncer) session(ctx context.Context) error {
	var v protocol.JoinResult
	e := s.request(ctx, "GET", "/v1/session", nil, &v)
	if errors.Is(e, httpStatus(403)) && s.c.JoinFile != "" {
		secret, e2 := os.ReadFile(s.c.JoinFile)
		if e2 != nil {
			return errors.New("join credential unavailable")
		}
		e = s.request(ctx, "POST", "/v1/join", protocol.Join{Version: protocol.Version, Node: s.j.node, Epoch: s.j.epoch, Secret: strings.TrimSpace(string(secret))}, &v)
		if e != nil {
			return e
		}
	}
	if e != nil {
		return e
	}
	if v.Version != protocol.Version || v.Node != s.j.node || v.Epoch != s.j.epoch {
		return errors.New("controller/node identity or protocol mismatch")
	}
	return nil
}
func (s *Syncer) flush(ctx context.Context) error {
	out, e := s.j.Outbox(ctx)
	if e != nil {
		return e
	}
	for _, v := range out {
		path := "/v1/receipt"
		var payload any = v.Receipt
		if v.Source == "local" {
			path = "/v1/local-evidence"
			payload = protocol.LocalEvidence{Command: v.Command, Receipt: v.Receipt}
		}
		if e = s.request(ctx, "POST", path, payload, nil); e != nil {
			if errors.Is(e, httpStatus(409)) {
				slog.Error("receipt conflict retained", "operation", v.Command.ID)
				continue
			}
			return e
		}
		if e = s.j.MarkSent(ctx, v); e != nil {
			return e
		}
	}
	return nil
}
func (s *Syncer) cycle(ctx context.Context) error {
	if e := s.session(ctx); e != nil {
		return e
	}
	if e := s.flush(ctx); e != nil {
		return e
	}
	var p protocol.PollResult
	report := protocol.PollRequest{
		Version: protocol.Version, Node: s.j.node, Epoch: s.j.epoch,
		ConfiguredAdapters: s.j.adapters.Configured(),
	}
	if e := s.request(ctx, "POST", "/v1/poll", report, &p); e != nil {
		return e
	}
	if p.Version != protocol.Version || p.Epoch != s.j.epoch {
		return errors.New("controller poll identity mismatch")
	}
	sem := make(chan struct{}, s.c.Parallelism)
	var wg sync.WaitGroup
	for _, c := range p.Commands {
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			wg.Wait()
			return ctx.Err()
		}
		wg.Add(1)
		go func(c protocol.Command) {
			defer wg.Done()
			defer func() { <-sem }()
			op, cancel := context.WithTimeout(ctx, s.c.EffectTimeout)
			defer cancel()
			r, e := s.j.Execute(op, c, "remote", nil)
			if e != nil {
				slog.Error("remote operation journal failure", "operation", c.ID, "resource", c.Resource.Key(), "error", e.Error())
				return
			}
			slog.Info("local operation result", "operation", r.ID, "resource", r.Resource, "state", r.State, "detail", r.Detail)
		}(c)
	}
	wg.Wait()
	return s.flush(ctx)
}

// scheduledCycle closes network admission before starting management
// and opens it only on a successful complete session/receipt/poll cycle.
func (s *Syncer) scheduledCycle(ctx context.Context) error {
	s.telemetryAllowed.Store(false)
	if err := s.cycle(ctx); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	s.telemetryAllowed.Store(true)
	select {
	case s.telemetryReady <- struct{}{}:
	default:
	}
	return nil
}

func (s *Syncer) Run(ctx context.Context) {
	defer s.client.CloseIdleConnections()
	defer s.telemetryAllowed.Store(false)
	for {
		if err := s.scheduledCycle(ctx); err != nil && ctx.Err() == nil {
			slog.Warn("controller synchronization unavailable", "node", s.j.node, "error", err.Error())
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(s.c.PollInterval):
		}
	}
}
