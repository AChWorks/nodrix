package agent

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/artifact"
	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// A fixture-only transparent TCP path, not a product relay server. The
// test can independently interrupt actual TCP streams without touching
// host routes, listeners outside the test or the TLS payload.
type testManagementRelay struct {
	listener net.Listener
	mu       sync.Mutex
	enabled  bool
	conns    map[net.Conn]bool
	target   string
	accepted atomic.Int64
	wg       sync.WaitGroup
}

func newTestManagementRelay(t *testing.T, target string) *testManagementRelay {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	r := &testManagementRelay{listener: listener, enabled: true, conns: map[net.Conn]bool{}, target: target}
	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			r.accepted.Add(1)
			r.mu.Lock()
			if !r.enabled {
				r.mu.Unlock()
				conn.Close()
				continue
			}
			r.conns[conn] = true
			r.wg.Add(1)
			r.mu.Unlock()
			go r.forward(conn)
		}
	}()
	t.Cleanup(func() { r.listener.Close(); r.set(false); r.wg.Wait() })
	return r
}
func (r *testManagementRelay) address() string { return r.listener.Addr().String() }
func (r *testManagementRelay) set(enabled bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.enabled = enabled
	if !enabled {
		for c := range r.conns {
			c.Close()
		}
	}
}
func (r *testManagementRelay) forward(from net.Conn) {
	defer r.wg.Done()
	defer func() { from.Close(); r.mu.Lock(); delete(r.conns, from); r.mu.Unlock() }()
	to, err := net.DialTimeout("tcp", r.target, time.Second)
	if err != nil {
		return
	}
	r.mu.Lock()
	if !r.enabled {
		r.mu.Unlock()
		to.Close()
		return
	}
	r.conns[to] = true
	r.mu.Unlock()
	defer func() { to.Close(); r.mu.Lock(); delete(r.conns, to); r.mu.Unlock() }()
	done := make(chan struct{})
	go func() { defer close(done); io.Copy(to, from); to.Close() }()
	io.Copy(from, to)
	from.Close()
	<-done
}

func TestManagementAlternateRetainsTLSAuthority(t *testing.T) {
	ctx := context.Background()
	j, err := Open(ctx, filepath.Join(t.TempDir(), "journal"), "node-a", "epoch-a", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	var goodCalls, badCalls atomic.Int64
	handler := func(w http.ResponseWriter, r *http.Request) {
		goodCalls.Add(1)
		if r.URL.Path != "/v1/session" || r.Method != "GET" {
			t.Error("unexpected request", r.URL.Path)
		}
		json.NewEncoder(w).Encode(protocol.JoinResult{Version: protocol.Version, Node: "node-a", Epoch: "epoch-a"})
	}
	good := httptest.NewTLSServer(http.HandlerFunc(handler))
	defer good.Close()
	// Even a reachable TLS listener cannot substitute a different
	// canonical HTTPS identity. httptest may share its fixture leaf.
	bad := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { badCalls.Add(1); http.Error(w, "wrong endpoint", 403) }))
	defer bad.Close()
	pool := x509.NewCertPool()
	pool.AddCert(good.Certificate())
	// Every route uses the same explicitly trusted root pool.
	primary := newTestManagementRelay(t, good.Listener.Addr().String())
	primary.set(false)
	alternate := newTestManagementRelay(t, good.Listener.Addr().String())
	s, err := NewSyncer(j, SyncConfig{URL: "https://" + primary.address(), AlternateAddresses: []string{alternate.address()},
		TLS: &tls.Config{RootCAs: pool}, RequestTimeout: time.Second, PollInterval: time.Millisecond, EffectTimeout: time.Second, Parallelism: 1})
	if err != nil {
		t.Fatal(err)
	}
	defer s.closeManagementClients()
	if err = s.session(ctx); err != nil || s.activeRoute.Load() != 1 || goodCalls.Load() != 1 {
		t.Fatal(err, s.activeRoute.Load(), goodCalls.Load())
	}
	// Restore primary; an already working route remains selected, no
	// extra discovery call or automatic failback is performed.
	primary.set(true)
	before := primary.accepted.Load()
	if err = s.session(ctx); err != nil || s.activeRoute.Load() != 1 || primary.accepted.Load() != before {
		t.Fatal(err)
	}
	alternate.set(false)
	if err = s.session(ctx); err != nil || s.activeRoute.Load() != 0 {
		t.Fatal("return through primary", err, s.activeRoute.Load())
	}
	// A deliberately wrong TLS name cannot be made valid by selecting an
	// alternative TCP address. No HTTP request reaches either route.
	beforeGood := goodCalls.Load()
	wrong, err := NewSyncer(j, SyncConfig{URL: "https://" + primary.address(), AlternateAddresses: []string{alternate.address(), bad.Listener.Addr().String()},
		TLS: &tls.Config{RootCAs: pool, ServerName: "different-controller.invalid"}, RequestTimeout: time.Second, PollInterval: time.Millisecond, EffectTimeout: time.Second, Parallelism: 1})
	if err != nil {
		t.Fatal(err)
	}
	defer wrong.closeManagementClients()
	alternate.set(true)
	if err = wrong.session(ctx); err == nil || goodCalls.Load() != beforeGood || badCalls.Load() != 0 {
		t.Fatal("alternate weakened TLS name", err)
	}
}

func TestManagementAlternateDoesNotEvadeAuthenticatedDenial(t *testing.T) {
	ctx := context.Background()
	j, err := Open(ctx, filepath.Join(t.TempDir(), "journal"), "node-a", "epoch-a", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	var calls atomic.Int64
	var mode atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if mode.Load() == 0 {
			http.Error(w, "denied", 403)
			return
		}
		json.NewEncoder(w).Encode(protocol.JoinResult{Version: protocol.Version, Node: "foreign", Epoch: "epoch-a"})
	}))
	defer srv.Close()
	alternate := newTestManagementRelay(t, srv.Listener.Addr().String())
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	s, err := NewSyncer(j, SyncConfig{URL: srv.URL, AlternateAddresses: []string{alternate.address()}, TLS: &tls.Config{RootCAs: pool}, RequestTimeout: time.Second, PollInterval: time.Millisecond, EffectTimeout: time.Second, Parallelism: 1})
	if err != nil {
		t.Fatal(err)
	}
	defer s.closeManagementClients()
	if err = s.session(ctx); !errors.Is(err, httpStatus(403)) || alternate.accepted.Load() != 0 || calls.Load() != 1 {
		t.Fatal(err, calls.Load())
	}
	mode.Store(1)
	if err = s.session(ctx); err == nil || alternate.accepted.Load() != 0 || calls.Load() != 2 {
		t.Fatal("wrong identity retried", err)
	}
}

// Actual PG, SQLite, mutually authenticated HTTPS over two independently
// interruptible transparent TCP paths. Only the effect adapter is
// synthetic. Test a committed receipt whose response was lost, total
// partition, local takeover and conflicting stale remote operation.
func testAlternateManagementPaths(t *testing.T, ctx context.Context, store *controller.Store, pool *x509.CertPool, serverCert, clientCert tls.Certificate) {
	const node = "alternate-management"
	dir := t.TempDir()
	join := "nodrix-private-alternate-enrollment-fixture"
	joinFile := filepath.Join(dir, "join")
	if err := os.WriteFile(joinFile, []byte(join), 0600); err != nil {
		t.Fatal(err)
	}
	if err := store.Register(ctx, protocol.NodeRegistration{Node: node, CertificateSHA256: protocol.Digest(clientCert.Certificate[0]), JoinSHA256: protocol.Digest([]byte(join)), ExpiresAt: time.Now().Add(time.Hour).Format(time.RFC3339)}); err != nil {
		t.Fatal(err)
	}
	adapter := &fakeEngine{state: map[string]bool{}}
	j, err := Open(ctx, filepath.Join(dir, "journal"), node, "epoch-a", engine.Registry{"stl": adapter})
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	var dropReceipt, dropJoin atomic.Bool
	var committed, joined atomic.Int64
	var primary *testManagementRelay
	remote := store.Remote(5 * time.Second)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" && r.URL.Path == "/v1/join" && dropJoin.CompareAndSwap(true, false) {
			capture := httptest.NewRecorder()
			remote.ServeHTTP(capture, r)
			if capture.Code != 200 {
				t.Error("enrollment not committed before path loss", capture.Code)
			} else {
				joined.Add(1)
			}
			primary.set(false)
			return
		}
		if r.Method == "POST" && r.URL.Path == "/v1/receipt" && dropReceipt.CompareAndSwap(true, false) {
			capture := httptest.NewRecorder()
			remote.ServeHTTP(capture, r)
			if capture.Code != 200 {
				t.Error("receipt not committed before path loss", capture.Code)
			} else {
				committed.Add(1)
			}
			primary.set(false)
			return // close the actual network stream before the response
		}
		remote.ServeHTTP(w, r)
	}))
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{serverCert}, ClientCAs: pool, ClientAuth: tls.RequireAndVerifyClientCert}
	server.StartTLS()
	defer server.Close()
	primary = newTestManagementRelay(t, server.Listener.Addr().String())
	alternate := newTestManagementRelay(t, server.Listener.Addr().String())
	runtime := protocol.AgentRuntimeIdentity{Artifact: artifact.Identity{Bytes: 42, SHA256: protocol.Digest([]byte("fixture artifact"))}, OS: "linux", Arch: "amd64", PID: 5, BootID: "fixture-boot", StartTicks: "1"}
	s, err := NewSyncer(j, SyncConfig{URL: "https://" + primary.address(), AlternateAddresses: []string{alternate.address()}, JoinFile: joinFile, ObserveRuntime: func(context.Context) (protocol.AgentRuntimeIdentity, error) { return runtime, nil },
		TLS:            &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool, Certificates: []tls.Certificate{clientCert}},
		RequestTimeout: 2 * time.Second, PollInterval: time.Millisecond, EffectTimeout: 5 * time.Second, Parallelism: 2})
	if err != nil {
		t.Fatal(err)
	}
	defer s.closeManagementClients()
	cycle := func() {
		t.Helper()
		if err := s.cycle(ctx); err != nil {
			t.Fatal(err)
		}
	}
	v := link("eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee", "10.32.0.1/30", "10.32.0.2/30")
	command := func(id, action string, fence int64) protocol.Command {
		c := cmd(id, action, v, fence)
		c.Node = node
		return c
	}
	enqueue := func(c protocol.Command) {
		t.Helper()
		if err := store.Enqueue(ctx, c, c.Actor); err != nil {
			t.Fatal(err)
		}
	}
	job := func(id, state string) protocol.Receipt {
		t.Helper()
		got, err := store.Job(ctx, id)
		if err != nil || got.State != state || got.Receipt == nil {
			t.Fatal(id, got, err)
		}
		return *got.Receipt
	}
	dropJoin.Store(true)
	if err = s.cycle(ctx); err == nil || !managementPathFailure(err) || joined.Load() != 1 {
		t.Fatal("enrollment reply was not interrupted", err, joined.Load())
	}
	cycle()
	if s.activeRoute.Load() != 1 || joined.Load() != 1 {
		t.Fatal("enrollment not recovered through authenticated session")
	}
	checkRuntime := func(path int) {
		t.Helper()
		inv, err := store.Inventory(ctx, node)
		if err != nil || inv.LastRuntime == nil || inv.LastRuntime.Identity != runtime || inv.LastRuntime.ManagementPath != path || inv.LastSeen == nil || !inv.LastRuntime.ReceivedAt.Equal(*inv.LastSeen) {
			t.Fatal(inv, err)
		}
	}
	checkRuntime(1)
	primary.set(true)
	alternate.set(false)
	cycle()
	if s.activeRoute.Load() != 0 {
		t.Fatal("primary not selected after alternate loss")
	}
	checkRuntime(0)
	alternate.set(true)
	c := command("alternate-ensure", "ensure", 0)
	enqueue(c)
	dropReceipt.Store(true)
	if err = s.cycle(ctx); err == nil || !managementPathFailure(err) || committed.Load() != 1 {
		t.Fatal("no committed lost receipt", err, committed.Load())
	}
	first := job(c.ID, "verified")
	if adapter.count != 1 || s.activeRoute.Load() != 0 {
		t.Fatal("failed cycle replayed or switched route")
	}
	if out, err := j.Outbox(ctx); err != nil || len(out) != 1 {
		t.Fatal("lost receipt not retained", out, err)
	}
	cycle()
	if s.activeRoute.Load() != 1 || adapter.count != 1 || !job(c.ID, "verified").Equal(first) {
		t.Fatal("alternate changed exact committed effect")
	}
	if out, err := j.Outbox(ctx); err != nil || len(out) != 0 {
		t.Fatal("exact receipt not reconciled", out, err)
	}
	checkRuntime(1)
	stale := command("alternate-stale", "remove", 0)
	enqueue(stale)
	alternate.set(false)
	if err = s.cycle(ctx); err == nil || !managementPathFailure(err) {
		t.Fatal("partition falsely online", err)
	}
	execute(t, j, command("alternate-local-takeover", "takeover", 0), "local", "verified")
	execute(t, j, command("alternate-local-remove", "remove", 1), "local", "verified")
	execute(t, j, command("alternate-local-reensure", "ensure", 1), "local", "verified")
	primary.set(true)
	cycle()
	r := job(stale.ID, "rejected")
	if r.CurrentFence != 1 || !r.LocalAuthority || !adapter.state[v.Key()] || adapter.count != 2 || s.activeRoute.Load() != 0 {
		t.Fatal("stale remote mutation defeated offline authority", r, adapter.count)
	}
	inv, err := store.Inventory(ctx, node)
	if err != nil || !inv.Enrolled || inv.LastSeen == nil {
		t.Fatal(inv, err)
	}
	checkRuntime(0)
	// A legacy peer omits the field; never preserve it as current runtime.
	if _, err = store.Poll(ctx, node, protocol.PollRequest{Version: protocol.Version, Node: node, Epoch: "epoch-a", ConfiguredAdapters: []string{"stl"}}); err != nil {
		t.Fatal(err)
	}
	inv, err = store.Inventory(ctx, node)
	if err != nil || inv.LastRuntime != nil {
		t.Fatal("legacy poll refreshed newer runtime evidence", inv, err)
	}
	cycle()
	checkRuntime(0)
	// The relay does not change enrollment/revocation policy.
	if err = store.Revoke(ctx, node); err != nil {
		t.Fatal(err)
	}
	alternate.set(true)
	before := alternate.accepted.Load()
	if err = s.cycle(ctx); err == nil || alternate.accepted.Load() != before {
		t.Fatal("revocation circumvented by route switching", err)
	}
	t.Log("MANAGEMENT_ALTERNATE_PASS actual mTLS paths, committed lost ACK replay, full partition/local authority, stale command rejected and revocation unchanged")
}

// An explicitly selected relay is the first (and only, if no alternates
// are configured) runtime route. The canonical TLS authority is not
// itself a reachability prerequisite.
func TestManagementExplicitPrimaryRelay(t *testing.T) {
	ctx := context.Background()
	j, err := Open(ctx, filepath.Join(t.TempDir(), "journal"), "node-a", "epoch-a", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	var calls atomic.Int64
	var authority atomic.Value
	good := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		authority.Store(r.Host)
		json.NewEncoder(w).Encode(protocol.JoinResult{Version: protocol.Version, Node: "node-a", Epoch: "epoch-a"})
	}))
	defer good.Close()
	pool := x509.NewCertPool()
	pool.AddCert(good.Certificate())
	blocked := newTestManagementRelay(t, good.Listener.Addr().String())
	blocked.set(false)
	first := newTestManagementRelay(t, good.Listener.Addr().String())
	second := newTestManagementRelay(t, good.Listener.Addr().String())
	s, err := NewSyncer(j, SyncConfig{URL: "https://" + blocked.address(), PrimaryAddress: first.address(),
		AlternateAddresses: []string{second.address()}, TLS: &tls.Config{RootCAs: pool},
		RequestTimeout: time.Second, PollInterval: time.Millisecond, EffectTimeout: time.Second, Parallelism: 1})
	if err != nil {
		t.Fatal(err)
	}
	defer s.closeManagementClients()
	if err = s.session(ctx); err != nil || s.activeRoute.Load() != 0 || first.accepted.Load() == 0 || blocked.accepted.Load() != 0 {
		t.Fatal("selected primary route not used exclusively", err)
	}
	if authority.Load() != blocked.address() {
		t.Fatal("canonical HTTP authority was changed")
	}
	first.set(false)
	if err = s.session(ctx); err != nil || s.activeRoute.Load() != 1 || second.accepted.Load() == 0 || blocked.accepted.Load() != 0 {
		t.Fatal("selected alternate route not used", err)
	}
	before := calls.Load()
	second.set(false)
	if err = s.session(ctx); err == nil || calls.Load() != before || blocked.accepted.Load() != 0 {
		t.Fatal("unselected direct route used after partition", err)
	}
	first.set(true)
	if err = s.session(ctx); err != nil || s.activeRoute.Load() != 0 {
		t.Fatal("selected route recovery failed", err)
	}
}
