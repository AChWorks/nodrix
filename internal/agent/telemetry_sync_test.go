package agent

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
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
	syncer.telemetryAllowed.Store(true)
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
	for _, m := range []string{"wrong", "unavailable"} {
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
	if len(seen) != 4 {
		t.Fatalf("expected three record attempts and one loss snapshot, got %d", len(seen))
	}
	for _, p := range seen[:3] {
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

// A real SQLite single-connection wait separates snapshot preparation
// from network admission. Drive the actual scheduled management cycle,
// including the active, failed and canceled windows, not a mock gate.
func TestTelemetryAdmissionAfterBlockedSnapshot(t *testing.T) {
	for _, mode := range []string{"active", "failed", "canceled"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			path := filepath.Join(t.TempDir(), "journal.db")
			j := open(t, path, &fakeEngine{state: map[string]bool{}})
			defer j.Close()
			sp := openSpool(t, path, 4096)
			defer sp.Close()
			if _, _, err := sp.Append(ctx, fixtureObservation()); err != nil {
				t.Fatal(err)
			}
			var polls, sent atomic.Int32
			active := make(chan struct{})
			release := make(chan struct{})
			var once sync.Once
			defer once.Do(func() { close(release) })
			syncer := telemetryFixtureSyncer(t, j, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/v1/session":
					json.NewEncoder(w).Encode(protocol.JoinResult{Version: protocol.Version, Node: "node-a", Epoch: "epoch-a"})
				case "/v1/poll":
					if polls.Add(1) == 2 {
						close(active)
						select {
						case <-release:
						case <-r.Context().Done():
							return
						}
						if mode == "failed" {
							http.Error(w, "fixture failed cycle", 503)
							return
						}
					}
					json.NewEncoder(w).Encode(protocol.PollResult{Version: protocol.Version, Epoch: "epoch-a"})
				case "/v1/telemetry":
					sent.Add(1)
					var p protocol.TelemetryPublication
					if json.NewDecoder(r.Body).Decode(&p) != nil || p.Validate() != nil {
						http.Error(w, "bad", 400)
						return
					}
					json.NewEncoder(w).Encode(p.TelemetryPosition)
				default:
					http.NotFound(w, r)
				}
			}))
			if err := syncer.scheduledCycle(ctx); err != nil || !syncer.telemetryAllowed.Load() {
				t.Fatal("initial successful window", err)
			}
			tx, err := sp.db.BeginTx(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback()
			before := sp.db.Stats().WaitCount
			pubCtx, pubCancel := context.WithCancel(ctx)
			defer pubCancel()
			done := make(chan error, 1)
			go func() { _, err := syncer.publishTelemetry(pubCtx, sp, protocol.TelemetryPosition{}); done <- err }()
			deadline := time.Now().Add(2 * time.Second)
			for sp.db.Stats().WaitCount == before {
				if time.Now().After(deadline) {
					t.Fatal("publication did not wait for real SQLite connection")
				}
				time.Sleep(time.Millisecond)
			}
			management := make(chan error, 1)
			go func() { management <- syncer.scheduledCycle(ctx) }()
			select {
			case <-active:
			case <-ctx.Done():
				t.Fatal("management did not enter next cycle")
			}
			if syncer.telemetryAllowed.Load() {
				t.Fatal("active management left window open")
			}
			if mode == "failed" {
				once.Do(func() { close(release) })
				if err := <-management; !errors.Is(err, httpStatus(503)) {
					t.Fatal("failed cycle not observed", err)
				}
				if syncer.telemetryAllowed.Load() {
					t.Fatal("failed management opened window")
				}
			}
			if mode == "canceled" {
				pubCancel()
			}
			if err := tx.Rollback(); err != nil {
				t.Fatal(err)
			}
			select {
			case err := <-done:
				if mode == "canceled" {
					if !errors.Is(err, context.Canceled) {
						t.Fatal("cancellation lost", err)
					}
				} else if !errors.Is(err, errTelemetryPaused) {
					t.Fatal("late snapshot was not paused", err)
				}
			case <-ctx.Done():
				t.Fatal("publication did not return")
			}
			if sent.Load() != 0 {
				t.Fatal("closed window admitted network request")
			}
			if mode != "failed" {
				once.Do(func() { close(release) })
				if err := <-management; err != nil {
					t.Fatal(err)
				}
			}
			if err := syncer.scheduledCycle(ctx); err != nil {
				t.Fatal("subsequent cycle", err)
			}
			ack, err := syncer.publishTelemetry(ctx, sp, protocol.TelemetryPosition{})
			if err != nil || ack.Sequence != 1 || sent.Load() != 1 {
				t.Fatal("delivery did not resume", ack, sent.Load(), err)
			}
		})
	}
}

// A conflict response can arrive after eviction. Retain the exact first
// attempt, not the replacement queue head, and preserve it on reopen.
func TestTelemetryConflictSurvivesEvictionAndRestart(t *testing.T) {
	for _, mode := range []string{"normal", "failed_latch", "canceled", "status_only"} {
		t.Run(mode, func(t *testing.T) {
			ctx := context.Background()
			path := filepath.Join(t.TempDir(), "journal.db")
			j := open(t, path, &fakeEngine{state: map[string]bool{}})
			defer j.Close()
			sample := fixtureObservation()
			raw, _ := json.Marshal(sample)
			sp := openSpool(t, path, int64(len(raw)))
			defer func() { sp.Close() }()
			if mode != "status_only" {
				if _, _, err := sp.Append(ctx, sample); err != nil {
					t.Fatal(err)
				}
			}
			original, err := sp.publication(ctx)
			if err != nil {
				t.Fatal(err)
			}
			pubCtx, cancel := context.WithCancel(ctx)
			defer cancel()
			var requests atomic.Int32
			var accept atomic.Bool
			syncer := telemetryFixtureSyncer(t, j, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var p protocol.TelemetryPublication
				if r.URL.Path != "/v1/telemetry" || json.NewDecoder(r.Body).Decode(&p) != nil || p.Validate() != nil {
					http.Error(w, "bad", 400)
					return
				}
				n := requests.Add(1)
				if accept.Load() {
					json.NewEncoder(w).Encode(p.TelemetryPosition)
					return
				}
				if !reflect.DeepEqual(p, original) {
					t.Error("conflict retry changed original evidence")
				}
				if n == 1 {
					// Force eviction while the immutable request is in flight.
					for i := 0; i < 3; i++ {
						if _, _, err := sp.Append(ctx, sample); err != nil {
							t.Error(err)
						}
					}
				}
				http.Error(w, "fixture conflict", 409)
			}))
			if mode == "failed_latch" {
				if _, err := sp.db.Exec("CREATE TRIGGER fixture_latch_failure BEFORE UPDATE OF conflicted_at ON telemetry_delivery BEGIN SELECT RAISE(ABORT,'fixture storage failure'); END"); err != nil {
					t.Fatal(err)
				}
			}
			if mode == "canceled" {
				// Cancel after a 409 response was actually delivered to the
				// client, not before HTTP admission.
				syncer.client.Transport = cancelConflictTransport{base: syncer.client.Transport, cancel: cancel}
			}
			_, err = syncer.publishTelemetry(pubCtx, sp, protocol.TelemetryPosition{})
			if !errors.Is(err, ErrTelemetryReconciliation) || !errors.Is(err, httpStatus(409)) {
				t.Fatal("conflict not classified", err)
			}
			p, conflicted, exists, err := readDelivery(ctx, sp.db)
			if err != nil || !exists || !reflect.DeepEqual(p, original) || conflicted != (mode != "failed_latch") {
				t.Fatal("incorrect persisted evidence", p, conflicted, exists, err)
			}
			if mode == "failed_latch" {
				// Even a failed durable latch cannot cause more network
				// work in the same process.
				if _, err = syncer.publishTelemetry(ctx, sp, protocol.TelemetryPosition{}); err == nil || requests.Load() != 1 {
					t.Fatal("failed latch admitted next request", err)
				}
				if _, err = sp.db.Exec("DROP TRIGGER fixture_latch_failure"); err != nil {
					t.Fatal(err)
				}
			}
			for i := 0; i < 12; i++ {
				if _, _, err = sp.Append(ctx, sample); err != nil {
					t.Fatal(err)
				}
			}
			stats, err := sp.Stats(ctx)
			if err != nil || stats.LastSequence <= original.LastSequence || stats.QueuedBytes > int64(len(raw)) {
				t.Fatal("collection not bounded", stats, err)
			}
			sp.Close()
			// Reopening after a smaller budget retains exactly one
			// immutable diagnostic snapshot even if the FIFO is empty.
			sp = openSpool(t, path, 1)
			p, conflicted, exists, err = readDelivery(ctx, sp.db)
			if err != nil || !exists || !reflect.DeepEqual(p, original) || conflicted != (mode != "failed_latch") {
				t.Fatal("restart lost conflict evidence", p, err)
			}
			if _, err = syncer.publishTelemetry(ctx, sp, protocol.TelemetryPosition{}); !errors.Is(err, ErrTelemetryReconciliation) {
				t.Fatal("restart cleared conflict", err)
			}
			expected := int32(1)
			if mode == "failed_latch" {
				expected = 2
			}
			if requests.Load() != expected {
				t.Fatal("unexpected new publication", requests.Load())
			}
			if err = sp.DeliveryConflict(ctx); !errors.Is(err, ErrTelemetryReconciliation) || !strings.Contains(err.Error(), original.Stream) {
				t.Fatal("conflict not observable", err)
			}
			// A now willing Controller cannot make the old stream recover
			// by normal advancement.
			accept.Store(true)
			if _, err = syncer.publishTelemetry(ctx, sp, protocol.TelemetryPosition{}); !errors.Is(err, ErrTelemetryReconciliation) || requests.Load() != expected {
				t.Fatal("conflict auto-cleared", err)
			}
			sp.Close()
			archive := path + ".archive"
			// The closed SQLite fixture has no live WAL/SHM sidecars.
			for _, suffix := range []string{"-wal", "-shm"} {
				if _, err = os.Stat(path + ".telemetry" + suffix); !os.IsNotExist(err) {
					t.Fatal("unexpected sidecar on closed spool", err)
				}
			}
			if err = os.Rename(path+".telemetry", archive+".telemetry"); err != nil {
				t.Fatal(err)
			}
			sp = openSpool(t, path, int64(len(raw)))
			if _, _, err = sp.Append(ctx, sample); err != nil {
				t.Fatal(err)
			}
			ack, err := syncer.publishTelemetry(ctx, sp, protocol.TelemetryPosition{})
			if err != nil || ack.Stream == original.Stream || ack.Sequence != 1 || requests.Load() != expected+1 {
				t.Fatal("new incarnation failed", ack, err)
			}
			archived := openSpool(t, archive, 1)
			defer archived.Close()
			p, conflicted, exists, err = readDelivery(ctx, archived.db)
			if err != nil || !exists || !conflicted || !reflect.DeepEqual(p, original) {
				t.Fatal("archive did not preserve conflict", p, err)
			}
		})
	}
}

type cancelConflictTransport struct {
	base   http.RoundTripper
	cancel context.CancelFunc
}

func (t cancelConflictTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	resp, err := t.base.RoundTrip(r)
	if err == nil && resp.StatusCode == 409 {
		t.cancel()
	}
	return resp, err
}
