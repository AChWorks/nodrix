package agent

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/protocol"
)

func telemetryFixtureSyncer(t *testing.T, j *Journal, handler http.Handler) *Syncer {
	t.Helper()
	server := httptest.NewTLSServer(handler)
	t.Cleanup(server.Close)
	pool := x509.NewCertPool()
	pool.AddCert(server.Certificate())
	syncer, err := NewSyncer(j, SyncConfig{
		URL: server.URL, TLS: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12},
		RequestTimeout: 2 * time.Second, PollInterval: 10 * time.Millisecond,
		EffectTimeout: time.Second, Parallelism: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(syncer.client.CloseIdleConnections)
	return syncer
}

func TestTelemetryPublicationAcknowledgment(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "journal.db")
	j := open(t, path, &fakeEngine{state: map[string]bool{}})
	defer j.Close()
	sample := fixtureObservation()
	sample.Reason += " <fixture> & raw JSON"
	raw, _ := json.Marshal(sample)
	spool := openSpool(t, path, int64(len(raw)))
	defer func() { spool.Close() }()
	if _, _, err := spool.Append(ctx, sample); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	mode := "wrong"
	var seen []protocol.TelemetryPublication
	syncer := telemetryFixtureSyncer(t, j, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		var p protocol.TelemetryPublication
		if r.URL.Path != "/v1/telemetry" || json.NewDecoder(r.Body).Decode(&p) != nil || p.Validate() != nil {
			http.Error(w, "invalid fixture request", 400)
			return
		}
		seen = append(seen, p)
		switch mode {
		case "wrong":
			ack := p.TelemetryPosition
			ack.PayloadSHA256 = protocol.Digest([]byte("wrong"))
			json.NewEncoder(w).Encode(ack)
		case "unavailable":
			http.Error(w, "unavailable", 503)
		case "conflict":
			http.Error(w, "conflict", 409)
		default:
			json.NewEncoder(w).Encode(p.TelemetryPosition)
		}
	}))
	setMode := func(m string) { mu.Lock(); mode = m; mu.Unlock() }
	var prev protocol.TelemetryPosition
	for _, m := range []string{"wrong", "unavailable", "conflict"} {
		setMode(m)
		if got, err := syncer.publishTelemetry(ctx, spool, prev); err == nil || got != prev {
			t.Fatal("unverified ack advanced progress", m, got, err)
		}
		rec, ok, err := spool.Peek(ctx)
		if err != nil || !ok || string(rec.Payload) != string(raw) || rec.Sequence != 1 {
			t.Fatal("unverified ack removed original", m, rec, err)
		}
	}
	// Reopen the spool and retry the same exact identity.
	spool.Close()
	spool = openSpool(t, path, int64(len(raw)))
	setMode("ok")
	ack, err := syncer.publishTelemetry(ctx, spool, prev)
	if err != nil || ack.Sequence != 1 || ack.PayloadSHA256 != protocol.Digest(raw) {
		t.Fatal("valid exact ack failed", ack, err)
	}
	prev = ack
	if _, ok, err := spool.Peek(ctx); err != nil || ok {
		t.Fatal("ack did not remove head", err)
	}
	// A sample too large for the spool can leave no record but must
	// still publish its cumulative loss and allocated sequence.
	sample.Reason += string(make([]byte, 100))
	if _, lost, err := spool.Append(ctx, sample); err != nil || !lost {
		t.Fatal("oversize fixture", err)
	}
	ack, err = syncer.publishTelemetry(ctx, spool, prev)
	if err != nil || ack.Sequence != 0 || ack.LastSequence != 2 || ack.Dropped != 1 {
		t.Fatal("status-only loss", ack, err)
	}
	if next, err := syncer.publishTelemetry(ctx, spool, ack); err != nil || next != ack {
		t.Fatal("empty status retry", next, err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(seen) != 5 {
		t.Fatalf("expected four record attempts and one loss snapshot, got %d", len(seen))
	}
	for _, p := range seen[:4] {
		if !reflect.DeepEqual(p, seen[0]) || string(p.Observation) != string(raw) {
			t.Fatal("raw record or identity changed", p)
		}
	}
}

func TestTelemetryDeliveryDoesNotDelayManagement(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	path := filepath.Join(t.TempDir(), "journal.db")
	j := open(t, path, &fakeEngine{state: map[string]bool{}})
	defer j.Close()
	spool := openSpool(t, path, 1<<20)
	defer spool.Close()
	sample := fixtureObservation()
	if _, _, err := spool.Append(ctx, sample); err != nil {
		t.Fatal(err)
	}
	v := link("11111111111111111111111111111111", "10.0.0.1/30", "10.0.0.2/30")
	execute(t, j, cmd("first", "inspect", v, 0), "local", "verified")
	entered := make(chan struct{})
	unblock := make(chan struct{})
	receipt := make(chan string, 4)
	polls := make(chan struct{}, 4)
	var once sync.Once
	syncer := telemetryFixtureSyncer(t, j, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/session":
			json.NewEncoder(w).Encode(protocol.JoinResult{Version: protocol.Version, Node: "node-a", Epoch: "epoch-a"})
		case "/v1/local-evidence":
			var ev protocol.LocalEvidence
			if json.NewDecoder(r.Body).Decode(&ev) != nil {
				http.Error(w, "invalid", 400)
				return
			}
			receipt <- ev.Command.ID
			json.NewEncoder(w).Encode(map[string]bool{"accepted": true})
		case "/v1/poll":
			select {
			case polls <- struct{}{}:
			default:
			}
			json.NewEncoder(w).Encode(protocol.PollResult{Version: protocol.Version, Epoch: "epoch-a"})
		case "/v1/telemetry":
			var p protocol.TelemetryPublication
			if json.NewDecoder(r.Body).Decode(&p) != nil || p.Validate() != nil {
				http.Error(w, "invalid", 400)
				return
			}
			once.Do(func() { close(entered) })
			select {
			case <-unblock:
			case <-r.Context().Done():
				return
			}
			json.NewEncoder(w).Encode(p.TelemetryPosition)
		default:
			http.NotFound(w, r)
		}
	}))
	var wg sync.WaitGroup
	wg.Go(func() { syncer.Run(ctx) })
	wg.Go(func() { syncer.RunTelemetry(ctx, spool) })
	defer func() { cancel(); close(unblock); wg.Wait() }()
	wait := func(ch <-chan struct{}, name string) {
		t.Helper()
		select {
		case <-ch:
		case <-time.After(3 * time.Second):
			t.Fatal("did not observe " + name)
		}
	}
	wait(entered, "telemetry request")
	select {
	case id := <-receipt:
		if id != "first" {
			t.Fatal(id)
		}
	default:
		t.Fatal("telemetry started before initial receipt")
	}
	wait(polls, "management poll before telemetry")
	// A telemetry request is deliberately still waiting for its ACK.
	// The next management receipt must complete without waiting for it.
	execute(t, j, cmd("during", "inspect", v, 0), "local", "verified")
	select {
	case id := <-receipt:
		if id != "during" {
			t.Fatal(id)
		}
	case <-time.After(time.Second):
		t.Fatal("telemetry blocked management receipt")
	}
	if _, ok, err := spool.Peek(ctx); err != nil || !ok {
		t.Fatal("in-flight record disappeared before ACK", err)
	}
	cancel()
}

func TestTelemetryPublicationInvalidSpoolIdentity(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "journal.db")
	j := open(t, path, &fakeEngine{state: map[string]bool{}})
	defer j.Close()
	spool, err := OpenTelemetrySpool(ctx, path, "other", "epoch-a", 4096)
	if err != nil {
		t.Fatal(err)
	}
	defer spool.Close()
	syncer := telemetryFixtureSyncer(t, j, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("foreign spool reached network")
		http.Error(w, "unexpected", 500)
	}))
	if _, err = syncer.publishTelemetry(ctx, spool, protocol.TelemetryPosition{}); err == nil || errors.Is(err, httpStatus(500)) {
		t.Fatal("foreign spool not rejected locally", err)
	}
}

// A single successful management cycle can drain a backlog, not merely
// one observation. A failed or paused sender does not accumulate permits.
func TestTelemetryDrainsBacklogDuringIdle(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	path := filepath.Join(t.TempDir(), "journal.db")
	j := open(t, path, &fakeEngine{state: map[string]bool{}})
	defer j.Close()
	spool := openSpool(t, path, 1<<20)
	defer spool.Close()
	for i := 0; i < 5; i++ {
		if _, _, err := spool.Append(ctx, fixtureObservation()); err != nil {
			t.Fatal(err)
		}
	}
	polls := make(chan struct{}, 10)
	sent := make(chan int64, 10)
	syncer := telemetryFixtureSyncer(t, j, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/session":
			json.NewEncoder(w).Encode(protocol.JoinResult{Version: protocol.Version, Node: "node-a", Epoch: "epoch-a"})
		case "/v1/poll":
			polls <- struct{}{}
			json.NewEncoder(w).Encode(protocol.PollResult{Version: protocol.Version, Epoch: "epoch-a"})
		case "/v1/telemetry":
			var p protocol.TelemetryPublication
			if json.NewDecoder(r.Body).Decode(&p) != nil || p.Validate() != nil {
				http.Error(w, "invalid", 400)
				return
			}
			sent <- p.Sequence
			json.NewEncoder(w).Encode(p.TelemetryPosition)
		default:
			http.NotFound(w, r)
		}
	}))
	syncer.c.PollInterval = 3 * time.Second
	var wg sync.WaitGroup
	// Start the telemetry worker before offering the first successful
	// cycle. Exercise the unbuffered opportunity directly via a fixture
	// goroutine rather than depending on scheduler startup ordering.
	wg.Go(func() { syncer.RunTelemetry(ctx, spool) })
	defer func() { cancel(); wg.Wait() }()
	if err := syncer.cycle(ctx); err != nil {
		t.Fatal(err)
	}
	syncer.telemetryAllowed.Store(true)
	select {
	case syncer.telemetryReady <- struct{}{}:
	case <-time.After(time.Second):
		t.Fatal("worker unavailable")
	}
	for seq := int64(1); seq <= 5; seq++ {
		select {
		case got := <-sent:
			if got != seq {
				t.Fatal("non-FIFO delivery", got, seq)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("backlog did not drain", seq)
		}
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		_, ok, err := spool.Peek(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if !ok {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("last ACK not persisted")
		}
		time.Sleep(time.Millisecond)
	}
	if len(polls) != 1 || len(sent) != 0 {
		t.Fatal("unexpected polls or redundant empty publication", len(polls), len(sent))
	}
}
