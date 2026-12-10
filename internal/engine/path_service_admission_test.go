package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/protocol"
)

// The small loopback fixtures exercise only the owned, temporary service
// listener. They neither exhaust host resources nor change system limits.
func serviceAdmissionFixture(t *testing.T, id string, first, second uint32) (protocol.PathRun, *serviceListeners) {
	t.Helper()
	socket, err := net.Listen("tcp4", "127.0.0.2:0")
	if err != nil {
		t.Fatal(err)
	}
	entry := socket.Addr().String()
	port := uint16(socket.Addr().(*net.TCPAddr).Port)
	socket.Close()
	a := protocol.PathEndpoint{Node: "a", Address: "127.0.0.1"}
	b := protocol.PathEndpoint{Node: "b", Address: "127.0.0.2"}
	d := []protocol.PathDirection{
		{Direction: "a_to_b", Sender: a, Receiver: b, Port: port, Protocol: "tcp", DurationSeconds: 1, Streams: first, Service: &protocol.PathService{Entry: entry, ConnectorRole: "sender"}},
	}
	if second != 0 {
		d = append(d, protocol.PathDirection{Direction: "b_to_a", Sender: b, Receiver: a, Port: port, Protocol: "tcp", DurationSeconds: 1, Streams: second, Service: &protocol.PathService{Entry: entry, ConnectorRole: "receiver"}})
	}
	return protocol.PathRun{ID: id, PlanID: "service-admission-fixture", Revision: 1, WindowSeconds: 10, Directions: d}, (PathRunner{}).WithServiceListeners().services
}
func serviceAdmissionTask(run protocol.PathRun, i int) protocol.PathTask {
	role := "receiver"
	if i == 1 {
		role = "sender"
	}
	return protocol.PathTask{RunID: run.ID, RunSHA256: run.Fingerprint(), PlanID: run.PlanID, Revision: run.Revision, WindowSeconds: run.WindowSeconds, Direction: run.Directions[i], Role: role}
}
func serviceAdmissionPrepare(t *testing.T, r *serviceListeners, ctx context.Context, task protocol.PathTask) (*serviceListener, *serviceScope) {
	t.Helper()
	l, scope, release, err := r.prepare(ctx, task, protocol.Digest([]byte(task.OperationID())))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(release)
	return l, scope
}
func serviceAdmissionConnect(t *testing.T, l *serviceListener) net.Conn {
	t.Helper()
	conn, err := net.DialTimeout("tcp4", l.key.Endpoint.String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn
}
func serviceAdmissionAwait(t *testing.T, label string, ready func() bool) {
	t.Helper()
	end := time.Now().Add(3 * time.Second)
	for !ready() {
		if time.Now().After(end) {
			t.Fatal(label)
		}
		time.Sleep(time.Millisecond)
	}
}
func serviceAdmissionPending(l *serviceListener, local, global int) bool {
	r := l.registry
	r.mu.Lock()
	defer r.mu.Unlock()
	return l.pending.Len() == local && r.pending.Len() == global
}
func serviceAdmissionClaimed(scope *serviceScope, r *serviceListeners, count int) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(scope.claimed) == count
}
func serviceAdmissionClosed(t *testing.T, conn net.Conn) {
	t.Helper()
	conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	var b [1]byte
	if n, err := conn.Read(b[:]); n != 0 || err == nil || errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected owned socket closure, n=%d err=%v", n, err)
	} else if e, ok := err.(net.Error); ok && e.Timeout() {
		t.Fatal("socket was not closed", err)
	}
}
func serviceAdmissionReceive(t *testing.T, scope *serviceScope) serviceIncoming {
	t.Helper()
	select {
	case in := <-scope.incoming:
		t.Cleanup(func() { in.conn.Close() })
		return in
	case <-time.After(3 * time.Second):
		t.Fatal("valid identity was not handed off")
		return serviceIncoming{}
	}
}
func serviceAdmissionHeader(t *testing.T, c net.Conn, scope *serviceScope, index uint32) {
	t.Helper()
	if err := json.NewEncoder(c).Encode(scope.task.ServiceHeader(scope.token, index)); err != nil {
		t.Fatal(err)
	}
}

func TestServiceAdmissionPressureAndScopeCancellation(t *testing.T) {
	run, r := serviceAdmissionFixture(t, "admission-pressure", 2, 1)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	firstCtx, cancelFirst := context.WithCancel(ctx)
	defer cancelFirst()
	l, first := serviceAdmissionPrepare(t, r, firstCtx, serviceAdmissionTask(run, 0))
	sibling, second := serviceAdmissionPrepare(t, r, ctx, serviceAdmissionTask(run, 1))
	if l != sibling {
		t.Fatal("expected shared backend")
	}
	// All three outstanding identities can support one transient socket
	// each. No complete header has claimed a workload stream yet.
	old := serviceAdmissionConnect(t, l)
	serviceAdmissionAwait(t, "old incomplete socket missing", func() bool { return serviceAdmissionPending(l, 1, 1) })
	next := serviceAdmissionConnect(t, l)
	serviceAdmissionAwait(t, "second incomplete socket missing", func() bool { return serviceAdmissionPending(l, 2, 2) })
	last := serviceAdmissionConnect(t, l)
	serviceAdmissionAwait(t, "third incomplete socket missing", func() bool { return serviceAdmissionPending(l, 3, 3) })
	// Cancel one direction: two no-longer-justified transient resources
	// must be joined, without retiring the sibling's remaining capacity.
	cancelFirst()
	serviceAdmissionAwait(t, "scope cancellation did not shrink pending population", func() bool { return serviceAdmissionPending(l, 1, 1) })
	serviceAdmissionClosed(t, old)
	serviceAdmissionClosed(t, next)
	if !serviceAdmissionClaimed(first, r, 0) {
		t.Fatal("incomplete connection claimed an identity")
	}
	// The surviving incomplete socket must not block a new legitimate
	// candidate. Actual capacity contention reclaims it; no shorter
	// unconditional timeout is needed.
	valid := serviceAdmissionConnect(t, l)
	serviceAdmissionHeader(t, valid, second, 0)
	in := serviceAdmissionReceive(t, second)
	if in.header != second.task.ServiceHeader(second.token, 0) {
		t.Fatal("sibling identity mismatch")
	}
	serviceAdmissionClosed(t, last)
	if !serviceAdmissionPending(l, 0, 0) {
		t.Fatal("unclassified workers retained after final claim")
	}
	r.mu.Lock()
	stats := l.stats
	r.mu.Unlock()
	if stats.retired != 2 || stats.pressure != 1 || stats.refused != 0 {
		t.Fatalf("unexpected admission accounting %+v", stats)
	}
	// No listener-side reclamation may close a claimed connection.
	if _, err := valid.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	var b [1]byte
	in.conn.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := io.ReadFull(in.reader, b[:]); err != nil || b[0] != 'x' {
		t.Fatal("claimed sibling connection unavailable", err, b)
	}
	cancel()
	select {
	case <-l.done:
	case <-time.After(3 * time.Second):
		t.Fatal("listener cleanup after final scope")
	}
	if !serviceAdmissionPending(l, 0, 0) {
		t.Fatal("pending admission leak")
	}
}

func TestServiceAdmissionDuplicateClaimAndBufferedPayload(t *testing.T) {
	run, r := serviceAdmissionFixture(t, "admission-duplicate", 2, 0)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	l, scope := serviceAdmissionPrepare(t, r, ctx, serviceAdmissionTask(run, 0))
	first := serviceAdmissionConnect(t, l)
	header, err := json.Marshal(scope.task.ServiceHeader(scope.token, 0))
	if err != nil {
		t.Fatal(err)
	}
	raw := append(append(header, '\n'), []byte("already buffered")...)
	if _, err = first.Write(raw); err != nil {
		t.Fatal(err)
	}
	// Claim ownership before anyone consumes the unbuffered handoff.
	serviceAdmissionAwait(t, "first claim not established", func() bool {
		return serviceAdmissionClaimed(scope, r, 1) && serviceAdmissionPending(l, 0, 0)
	})
	duplicate := serviceAdmissionConnect(t, l)
	serviceAdmissionHeader(t, duplicate, scope, 0)
	serviceAdmissionClosed(t, duplicate)
	if !serviceAdmissionClaimed(scope, r, 1) {
		t.Fatal("duplicate consumed another stream")
	}
	in := serviceAdmissionReceive(t, scope)
	in.conn.SetReadDeadline(time.Now().Add(time.Second))
	payload := make([]byte, len("already buffered"))
	if _, err := io.ReadFull(in.reader, payload); err != nil || !bytes.Equal(payload, []byte("already buffered")) {
		t.Fatal("buffered payload lost at admission", err, payload)
	}
	// Cancellation while the second exact claim awaits handoff must
	// close its socket and join that worker without accepting it twice.
	second := serviceAdmissionConnect(t, l)
	serviceAdmissionHeader(t, second, scope, 1)
	serviceAdmissionAwait(t, "second claim not established", func() bool { return serviceAdmissionClaimed(scope, r, 2) })
	cancel()
	serviceAdmissionClosed(t, second)
	select {
	case <-l.done:
	case <-time.After(3 * time.Second):
		t.Fatal("claimed worker not joined")
	}
}

func TestServiceAdmissionFragmentedHeaderAndExpiration(t *testing.T) {
	run, r := serviceAdmissionFixture(t, "admission-expiration", 2, 0)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	l, scope := serviceAdmissionPrepare(t, r, ctx, serviceAdmissionTask(run, 0))
	partial := serviceAdmissionConnect(t, l)
	raw, err := json.Marshal(scope.task.ServiceHeader(scope.token, 0))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := partial.Write(raw[:len(raw)/2]); err != nil {
		t.Fatal(err)
	}
	serviceAdmissionAwait(t, "fragmented header missing", func() bool { return serviceAdmissionPending(l, 1, 1) })
	// This is longer than the resource census interval, which must not
	// behave as a fixed deadline when no admission pressure exists.
	time.Sleep(2 * serviceHeadroomSampleInterval)
	if _, err := partial.Write(append(raw[len(raw)/2:], '\n')); err != nil {
		t.Fatal("fragmented header rejected without pressure", err)
	}
	in := serviceAdmissionReceive(t, scope)
	if in.header.Index != 0 {
		t.Fatal("incorrect fragmented identity")
	}
	_ = in.conn.Close()
	stalled := serviceAdmissionConnect(t, l)
	serviceAdmissionAwait(t, "expiring header missing", func() bool { return serviceAdmissionPending(l, 1, 1) })
	select {
	case <-l.done:
	case <-time.After(3 * time.Second):
		t.Fatal("expiration failed to join pending workers")
	}
	serviceAdmissionClosed(t, stalled)
	if !serviceAdmissionPending(l, 0, 0) {
		t.Fatal("expired pending worker retained")
	}
}

func TestServiceAdmissionSharedDescriptorPressure(t *testing.T) {
	run, r := serviceAdmissionFixture(t, "admission-global-a", 2, 0)
	other, _ := serviceAdmissionFixture(t, "admission-global-b", 2, 0)
	var free atomic.Uint64
	free.Store(2)
	r.headroom.observe = func() (uint64, bool) { return free.Load(), true }
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	a, _ := serviceAdmissionPrepare(t, r, ctx, serviceAdmissionTask(run, 0))
	b, scope := serviceAdmissionPrepare(t, r, ctx, serviceAdmissionTask(other, 0))
	old := serviceAdmissionConnect(t, a)
	serviceAdmissionAwait(t, "first listener pending", func() bool { return serviceAdmissionPending(a, 1, 1) })
	// Inject a real-headroom observation, not actual host exhaustion.
	// A second listener must share the Agent's transient resource budget.
	free.Store(1)
	valid := serviceAdmissionConnect(t, b)
	serviceAdmissionHeader(t, valid, scope, 0)
	in := serviceAdmissionReceive(t, scope)
	serviceAdmissionClosed(t, old)
	if in.header.Index != 0 || !serviceAdmissionPending(a, 0, 0) {
		t.Fatal("global pressure did not reclaim only unclassified resources")
	}
	r.mu.Lock()
	evictions := a.stats.pressure
	r.mu.Unlock()
	if evictions != 1 {
		t.Fatal("expected cross-listener pressure accounting", evictions)
	}
	// Descriptor pressure does not cancel the other authorized scope.
	if a.ctx.Err() != nil {
		t.Fatal("unrelated listener canceled")
	}
}

type serviceAcceptFixture struct {
	net.Listener
	failed atomic.Bool
}

func (f *serviceAcceptFixture) Accept() (net.Conn, error) {
	if !f.failed.Swap(true) {
		return nil, &net.OpError{Op: "accept", Net: "tcp4", Err: syscall.EMFILE}
	}
	return f.Listener.Accept()
}

func TestServiceAdmissionTransientAcceptRecovery(t *testing.T) {
	run, r := serviceAdmissionFixture(t, "admission-accept-retry", 1, 1)
	socket, err := net.Listen("tcp4", run.Directions[0].Service.Entry)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	lctx, stop := context.WithCancel(ctx)
	l := &serviceListener{registry: r, socket: &serviceAcceptFixture{Listener: socket}, ctx: lctx, cancel: stop, key: serviceListenerKey{Run: run.ID, Endpoint: netip.MustParseAddrPort(socket.Addr().String())}, scopes: map[string]*serviceScope{}, changed: make(chan struct{}), done: make(chan struct{})}
	for i := range run.Directions {
		task := serviceAdmissionTask(run, i)
		l.scopes[task.Direction.Direction] = &serviceScope{ctx: ctx, task: task, token: protocol.Digest([]byte(task.OperationID())), incoming: make(chan serviceIncoming), claimed: map[uint32]struct{}{}}
	}
	go l.serve()
	t.Cleanup(func() { stop(); socket.Close(); <-l.done })
	for _, role := range []string{"a_to_b", "b_to_a"} {
		// Read immutable scope setup (no registration changes here).
		scope := l.scopes[role]
		c := serviceAdmissionConnect(t, l)
		serviceAdmissionHeader(t, c, scope, 0)
		in := serviceAdmissionReceive(t, scope)
		_ = in.conn.Close()
	}
	r.mu.Lock()
	retries := l.stats.retries
	r.mu.Unlock()
	if retries != 1 || l.ctx.Err() != nil {
		t.Fatal("temporary Accept error terminated shared listener", retries, l.ctx.Err())
	}
}

func TestServiceAdmissionSelectedParallelism(t *testing.T) {
	const streams = 8
	run, r := serviceAdmissionFixture(t, "admission-parallel", streams, 0)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	l, scope := serviceAdmissionPrepare(t, r, ctx, serviceAdmissionTask(run, 0))
	for i := uint32(0); i < streams; i++ {
		conn := serviceAdmissionConnect(t, l)
		serviceAdmissionHeader(t, conn, scope, i)
	}
	// No reader of the handoff yet: the full selected workload may be
	// claimed without consuming any unclassified admission capacity.
	serviceAdmissionAwait(t, "selected parallel identities not claimed", func() bool {
		return serviceAdmissionClaimed(scope, r, streams) && serviceAdmissionPending(l, 0, 0)
	})
	seen := map[uint32]bool{}
	for range streams {
		in := serviceAdmissionReceive(t, scope)
		if seen[in.header.Index] {
			t.Fatal("duplicate identity handed off")
		}
		seen[in.header.Index] = true
		_ = in.conn.Close()
	}
	r.mu.Lock()
	stats := l.stats
	r.mu.Unlock()
	if len(seen) != streams || stats != (serviceAdmissionStats{}) {
		t.Fatal("normal selected parallelism restricted", seen, stats)
	}
}

// Verify the native Linux accept error classification independently of the
// deprecated net.Error.Temporary contract. These are fabricated error
// values; the fixture does not consume host descriptors or change limits.
func TestServiceAcceptErrorClassification(t *testing.T) {
	for _, tc := range []struct {
		err   error
		retry bool
	}{
		{syscall.ECONNRESET, true}, {syscall.ECONNABORTED, true},
		{syscall.EINTR, true}, {syscall.EAGAIN, true}, {syscall.ETIMEDOUT, true},
		{syscall.EMFILE, true}, {syscall.ENFILE, true}, {syscall.ENOBUFS, true}, {syscall.ENOMEM, true},
		{net.ErrClosed, false}, {syscall.EINVAL, false}, {syscall.EBADF, false},
		{errors.New("unknown listener failure"), false},
	} {
		err := &net.OpError{Op: "accept", Net: "tcp4", Err: tc.err}
		if got := serviceTemporaryAccept(err); got != tc.retry {
			t.Errorf("accept %v: retry=%v want %v", tc.err, got, tc.retry)
		}
	}
}
