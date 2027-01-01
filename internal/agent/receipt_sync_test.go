package agent

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// A standalone flush in the integration fixtures starts a fresh retry window.
func (s *Syncer) flush(ctx context.Context) error {
	return s.flushReceipts(ctx, make(map[string]bool))
}

func TestOversizedPathReceiptDoesNotBlockAnotherRun(t *testing.T) {
	ctx := t.Context()
	j := open(t, filepath.Join(t.TempDir(), "journal.db"), &fakeEngine{})
	defer j.Close()
	first := fixturePathCommand("large-report")
	second := fixturePathCommand("other-report")
	for _, c := range []protocol.Command{first, second} {
		if _, _, err := j.admitPath(ctx, c, true); err != nil {
			t.Fatal(err)
		}
	}
	s := telemetryFixtureSyncer(t, j, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		var r protocol.Receipt
		if err := json.NewDecoder(req.Body).Decode(&r); err != nil {
			t.Error(err)
		}
		if r.ID == first.ID {
			w.WriteHeader(http.StatusRequestEntityTooLarge)
			return
		}
		io.WriteString(w, `{"accepted":true}`)
	}))
	s.peerCommands.PathWorkload = true
	if err := s.flush(ctx); err != nil {
		t.Fatal(err)
	}
	if out, err := j.Outbox(ctx); err != nil || len(out) != 1 || out[0].Command.ID != first.ID {
		t.Fatal("only the oversized path receipt should remain", len(out), err)
	}
}

func TestReceiptEnvelopeRetry(t *testing.T) {
	for _, source := range []string{"remote", "local"} {
		t.Run(source, func(t *testing.T) {
			ctx := t.Context()
			path := filepath.Join(t.TempDir(), "journal.db")
			a := &fakeEngine{state: map[string]bool{}}
			j := open(t, path, a)
			defer func() { j.Close() }()
			v := link("11111111111111111111111111111111", "10.0.0.1/30", "10.0.0.2/30")
			op := cmd("first", "ensure", v, 0)
			route := "/v1/receipt"
			if source == "local" {
				op.Action = "takeover"
				route = "/v1/local-evidence"
			}
			r := execute(t, j, op, source, "verified")
			want := mustJSON(r)
			if source == "local" {
				want = mustJSON(protocol.LocalEvidence{Command: op, Receipt: r})
			}
			var polls, attempts atomic.Int32
			handler := http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				switch req.URL.Path {
				case "/v1/session":
					json.NewEncoder(w).Encode(protocol.JoinResult{Version: protocol.Version, Node: "node-a", Epoch: "epoch-a"})
				case "/v1/poll":
					polls.Add(1)
					json.NewEncoder(w).Encode(protocol.PollResult{Version: protocol.Version, Epoch: "epoch-a"})
				case route:
					body, err := io.ReadAll(req.Body)
					if err != nil || !bytes.Equal(body, want) {
						t.Error("receipt changed on replay", err)
					}
					switch attempts.Add(1) {
					case 1:
						w.WriteHeader(http.StatusBadRequest)
					case 2, 3:
						w.WriteHeader(http.StatusRequestEntityTooLarge)
					default:
						io.WriteString(w, `{"accepted":true}`)
					}
				default:
					http.NotFound(w, req)
				}
			})
			s := telemetryFixtureSyncer(t, j, handler)
			if err := s.scheduledCycle(ctx); !errors.Is(err, httpStatus(400)) || polls.Load() != 0 || s.telemetryAllowed.Load() {
				t.Fatal("ordinary malformed input treated as size rejection", err)
			}
			for i := int32(1); i <= 2; i++ {
				if err := s.scheduledCycle(ctx); err != nil {
					t.Fatal(err)
				}
				out, err := j.Outbox(ctx)
				if err != nil || len(out) != 1 || !bytes.Equal(out[0].raw, mustJSON(r)) || polls.Load() != i || attempts.Load() != i+1 || !s.telemetryAllowed.Load() {
					t.Fatal("size rejection stalled or lost exact receipt", polls.Load(), attempts.Load(), err)
				}
				if i == 1 {
					j.Close()
					j = open(t, path, a)
					s = telemetryFixtureSyncer(t, j, handler)
				}
			}
			if err := s.scheduledCycle(ctx); err != nil {
				t.Fatal(err)
			}
			if out, err := j.Outbox(ctx); err != nil || len(out) != 0 || attempts.Load() != 4 || polls.Load() != 3 {
				t.Fatal("exact receipt not drained after recovery", err)
			}
		})
	}
}

// Generate real, valid receipts larger than the management and telemetry requests.
type verboseAddressFixture struct{ *addressFixtureEngine }

func (a verboseAddressFixture) Inspect(ctx context.Context, v protocol.Resource) (engine.Observation, error) {
	o, err := a.addressFixtureEngine.Inspect(ctx, v)
	if v.Instance != "independent" {
		o.Detail = strings.Repeat("readback ", 1024)
	}
	return o, err
}

func testReceiptEnvelopeMTLS(t *testing.T, ctx context.Context, s *controller.Store, n *fixtureNode, cert tls.Certificate, pool *x509.CertPool) {
	// The fixture adapter is single-threaded.
	n.sync.c.Parallelism = 1
	n.registry["address"] = verboseAddressFixture{n.adapter}
	n.reopen(t, ctx)
	const limit = 4096
	server := httptest.NewUnstartedServer(http.MaxBytesHandler(s.Remote(5*time.Second), limit))
	server.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, ClientCAs: pool, ClientAuth: tls.RequireAndVerifyClientCert, MinVersion: tls.VersionTLS12}
	server.StartTLS()
	defer server.Close()
	normal := n.sync.c.URL
	n.sync.c.URL = server.URL
	for _, path := range []string{"/v1/receipt", "/v1/local-evidence"} {
		if err := n.sync.request(ctx, "POST", path, map[string]bool{"unknown": true}, nil); !errors.Is(err, httpStatus(400)) {
			t.Fatal(path, "malformed", err)
		}
	}
	local := n.command("envelope-local", "inspect", 0)
	execute(t, n.j, local, "local", "verified")
	execute(t, n.j, n.command("envelope-take", "takeover", 0), "local", "verified")
	remote := n.command("envelope-remote", "ensure", 0)
	remote.Resource.Instance = "remote"
	remote.Resource.Address = &protocol.LogicalAddress{IP: "192.0.2.192"}
	independent := n.command("envelope-other", "ensure", 0)
	independent.Resource.Instance = "independent"
	independent.Resource.Address = &protocol.LogicalAddress{IP: "192.0.2.193"}
	for _, c := range []protocol.Command{remote, independent} {
		if err := s.Enqueue(ctx, c, c.Actor); err != nil {
			t.Fatal(err)
		}
	}
	cycle := func() {
		t.Helper()
		if err := n.sync.scheduledCycle(ctx); err != nil {
			t.Fatal(err)
		}
	}
	cycle()
	held, err := n.j.Outbox(ctx)
	if err != nil || len(held) != 3 || held[0].Command.ID != local.ID || held[1].Command.ID != "envelope-take" || held[2].Command.ID != remote.ID || len(held[2].raw) <= limit {
		t.Fatal("receipt lost or overtaken", len(held), err)
	}
	if job, err := s.Job(ctx, independent.ID); err != nil || job.State != "verified" {
		t.Fatal("unrelated management stalled", job.State, err)
	}
	n.reopen(t, ctx)
	cycle()
	if out, err := n.j.Outbox(ctx); err != nil || !reflect.DeepEqual(out, held) || n.adapter.count != 2 {
		t.Fatal("restart changed pending operations or repeated effect", err)
	}
	spool, err := OpenTelemetrySpool(ctx, n.path, n.id, "epoch-a", 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	defer spool.Close()
	sample := fixtureObservation()
	sample.Node = n.id
	if _, _, err := spool.Append(ctx, sample); err != nil {
		t.Fatal(err)
	}
	if ack, err := n.sync.publishTelemetry(ctx, spool, protocol.TelemetryPosition{}); err != nil || ack.Sequence != 1 {
		t.Fatal("telemetry stalled", err)
	}
	n.sync.c.URL = normal
	cycle()
	if out, err := n.j.Outbox(ctx); err != nil || len(out) != 0 || n.adapter.count != 2 {
		t.Fatal("recovery failed or repeated effect", err)
	}
	if job, err := s.Job(ctx, remote.ID); err != nil || job.Receipt == nil || !job.Receipt.Equal(held[2].Receipt) {
		t.Fatal("remote receipt mismatch", err)
	}
	if auth, err := s.Authority(ctx, n.id, n.spec.Key()); err != nil || auth["fence"] != int64(1) || auth["local_authority"] != true {
		t.Fatal("takeover missing", err)
	}
}

func TestTypedReceiptAcrossPeerChangeAndRestart(t *testing.T) {
	ctx := t.Context()
	db := filepath.Join(t.TempDir(), "journal")
	a := &fakeEngine{state: map[string]bool{}}
	j := open(t, db, a)
	defer func() { j.Close() }()
	v := link("11111111111111111111111111111111", "10.0.0.1/30", "10.0.0.2/30")
	v.Link.Backend, v.Link.UDPPort = protocol.STLModeGREFou, 55347
	c := cmd("typed-retry", "ensure", v, 0)
	want := mustJSON(execute(t, j, c, "remote", "verified"))
	var compatible atomic.Bool
	var calls atomic.Int32
	handler := http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		switch req.URL.Path {
		case "/v1/session":
			session := protocol.JoinResult{Node: c.Node, Epoch: c.Epoch, Version: protocol.Version}
			if compatible.Load() {
				session.ResourceFeatures = []string{protocol.ResourceFeatureGREFou}
			}
			json.NewEncoder(w).Encode(session)
		case "/v1/poll":
			var p protocol.PollRequest
			if err := json.NewDecoder(req.Body).Decode(&p); err != nil || p.Validate() != nil || c.ResourceFeatureSupported(p.ResourceFeatures) != compatible.Load() {
				t.Error("poll did not reflect the authenticated peer", err)
			}
			// Simulate an already dispatched command in a retained response.
			json.NewEncoder(w).Encode(protocol.PollResult{Version: protocol.Version, Epoch: c.Epoch, Commands: []protocol.Command{c}})
		case "/v1/receipt":
			body, err := io.ReadAll(req.Body)
			if !compatible.Load() || err != nil || !bytes.Equal(body, want) {
				t.Error("incompatible or lossy receipt", err)
			}
			if calls.Add(1) == 1 {
				w.WriteHeader(http.StatusUnprocessableEntity)
				return
			}
			io.WriteString(w, `{"accepted":true}`)
		default:
			http.NotFound(w, req)
		}
	})
	s := telemetryFixtureSyncer(t, j, handler)
	if err := s.cycle(ctx); err != nil || calls.Load() != 0 || a.count != 1 {
		t.Fatal("gap lost", err)
	}
	out, err := j.Outbox(ctx)
	if err != nil || len(out) != 1 || !bytes.Equal(out[0].raw, want) {
		t.Fatal("missing exact receipt", err)
	}
	j.Close()
	j = open(t, db, a)
	compatible.Store(true)
	s = telemetryFixtureSyncer(t, j, handler)
	if err = s.cycle(ctx); err != nil {
		t.Fatal(err)
	}
	if out, err = j.Outbox(ctx); err != nil || len(out) != 0 || a.count != 1 || calls.Load() != 2 {
		t.Fatal("exact retry or effect count", err, len(out), a.count, calls.Load())
	}
}
