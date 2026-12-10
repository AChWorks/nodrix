package engine

import (
	"bufio"
	"container/list"
	"context"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"syscall"
	"time"

	"github.com/AChWorks/nodrix/internal/protocol"
	"golang.org/x/sys/unix"
)

// One listener can host the independent directions of the same exact run
// (e.g. a single Backhaul backend). Never borrow a listener from another
// run or replace a foreign bind. The registry is owned by one Agent.
type serviceListenerKey struct {
	Run, Fingerprint, Interface string
	Endpoint                    netip.AddrPort
}
type serviceIncoming struct {
	conn   net.Conn
	reader *bufio.Reader
	header protocol.PathServiceHeader
}
type serviceScope struct {
	ctx      context.Context
	task     protocol.PathTask
	token    string
	incoming chan serviceIncoming
	claimed  map[uint32]struct{} // exact stream identities, under registry.mu
}
type serviceListener struct {
	registry *serviceListeners
	key      serviceListenerKey
	socket   net.Listener
	ctx      context.Context
	cancel   context.CancelFunc
	scopes   map[string]*serviceScope
	pending  list.List
	changed  chan struct{}
	done     chan struct{}
	stats    serviceAdmissionStats
}
type serviceListeners struct {
	// A single short-lived lock owns scope registration, claim and both
	// listener-local and Agent-wide pending admission. No network read,
	// Accept, handoff or worker wait runs under this lock.
	mu       sync.Mutex
	active   map[serviceListenerKey]*serviceListener
	pending  list.List
	headroom serviceHeadroom
}

// WithServiceListeners shares listener ownership and transient admission
// accounting for this Agent's workload roles. The zero value still
// supports an independent one-off run.
func (r PathRunner) WithServiceListeners() PathRunner {
	if r.services == nil {
		r.services = &serviceListeners{active: map[serviceListenerKey]*serviceListener{}}
	}
	return r
}

func pathSocketControl(device string) func(string, string, syscall.RawConn) error {
	if device == "" {
		return nil
	}
	return func(_, _ string, raw syscall.RawConn) error {
		var effect error
		if err := raw.Control(func(fd uintptr) {
			effect = unix.SetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE, device)
		}); err != nil {
			return err
		}
		return effect
	}
}
func pathTCPNetwork(a netip.Addr) string {
	if a.Is4() {
		return "tcp4"
	}
	return "tcp6"
}

func (r *serviceListeners) prepare(ctx context.Context, t protocol.PathTask, token string) (*serviceListener, *serviceScope, func(), error) {
	end := t.Endpoint()
	ip, err := protocol.ParseProbeAddress(end.Address)
	if err != nil {
		return nil, nil, nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, nil, err
	}
	key := serviceListenerKey{Run: t.RunID, Fingerprint: t.RunSHA256, Interface: end.Interface, Endpoint: netip.AddrPortFrom(ip, t.Direction.Port)}
	scope := &serviceScope{ctx: ctx, task: t, token: token, incoming: make(chan serviceIncoming), claimed: map[uint32]struct{}{}}
	r.mu.Lock()
	l := r.active[key]
	if l == nil {
		cfg := net.ListenConfig{Control: pathSocketControl(end.Interface)}
		socket, err := cfg.Listen(ctx, pathTCPNetwork(ip), key.Endpoint.String())
		if err != nil {
			r.mu.Unlock()
			return nil, nil, nil, err
		}
		lctx, cancel := context.WithCancel(context.Background())
		l = &serviceListener{registry: r, key: key, socket: socket, ctx: lctx, cancel: cancel, scopes: map[string]*serviceScope{}, changed: make(chan struct{}), done: make(chan struct{})}
		r.active[key] = l
		go l.serve()
	}
	if l.ctx.Err() != nil || l.scopes[t.Direction.Direction] != nil {
		r.mu.Unlock()
		return nil, nil, nil, errors.New("service listener scope unavailable")
	}
	l.scopes[t.Direction.Direction] = scope
	l.reconcileLocked()
	r.mu.Unlock()
	// Reconcile on cancellation/expiration, not merely after all payload
	// workers have returned. The same once also joins explicit release.
	var once sync.Once
	release := func() {
		once.Do(func() {
			r.mu.Lock()
			delete(l.scopes, t.Direction.Direction)
			last := len(l.scopes) == 0
			if last {
				delete(r.active, key)
				l.cancel()
				_ = l.socket.Close()
			}
			retired := l.reconcileLocked()
			r.mu.Unlock()
			if last {
				<-l.done
			} else {
				for _, done := range retired {
					<-done
				}
			}
		})
	}
	stop := context.AfterFunc(ctx, release)
	return l, scope, func() { stop(); release() }, nil
}

// Only live, not-yet-claimed stream identities provide pending admission
// capacity. The latest eligible window is an outer bound on an
// unclassified header, not a new payload or connection-lifetime policy.
func (l *serviceListener) outstandingLocked() (uint64, time.Time) {
	var remaining uint64
	var deadline time.Time
	if l.ctx.Err() != nil {
		return 0, deadline
	}
	for _, scope := range l.scopes {
		d, ok := scope.ctx.Deadline()
		if !ok || scope.ctx.Err() != nil {
			continue
		}
		n := uint64(scope.task.Direction.Streams) - uint64(len(scope.claimed))
		if n != 0 {
			remaining += n
			if d.After(deadline) {
				deadline = d
			}
		}
	}
	return remaining, deadline
}

func (l *serviceListener) signalLocked() {
	close(l.changed)
	l.changed = make(chan struct{})
}

func (l *serviceListener) serve() {
	defer close(l.done)
	var workers sync.WaitGroup
	defer func() {
		r := l.registry
		r.mu.Lock()
		l.cancel()
		_ = l.socket.Close()
		l.reconcileLocked()
		r.mu.Unlock()
		workers.Wait()
		r.mu.Lock()
		stats := l.stats
		r.mu.Unlock()
		if stats != (serviceAdmissionStats{}) {
			slog.Info("translated service admission summary", "run", l.key.Run, "backend", l.key.Endpoint.String(),
				"pressure_evictions", stats.pressure, "scope_retirements", stats.retired,
				"rejected_headers", stats.rejected, "capacity_refusals", stats.refused, "temporary_accept_errors", stats.retries)
		}
	}()
	var delay time.Duration
	for {
		r := l.registry
		r.mu.Lock()
		remaining, _ := l.outstandingLocked()
		changed := l.changed
		r.mu.Unlock()
		if remaining == 0 {
			select {
			case <-l.ctx.Done():
				return
			case <-changed:
				continue
			}
		}
		conn, err := l.socket.Accept()
		if err != nil {
			if l.ctx.Err() != nil {
				return
			}
			if !serviceTemporaryAccept(err) {
				slog.Warn("translated service listener failed", "run", l.key.Run, "backend", l.key.Endpoint.String(), "error", err.Error())
				return
			}
			r.mu.Lock()
			l.stats.retries++
			if serviceResourcePressure(err) {
				r.headroom.sample()
				if victim := oldestServiceHandshake(&r.pending); victim != nil {
					victim.retireLocked(true)
				}
			}
			r.mu.Unlock()
			if delay == 0 {
				slog.Warn("translated service accept temporarily unavailable; retrying", "run", l.key.Run, "backend", l.key.Endpoint.String(), "error", err.Error())
				delay = 5 * time.Millisecond
			} else {
				delay = min(2*delay, time.Second)
			}
			timer := time.NewTimer(delay)
			select {
			case <-l.ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
				continue
			}
		}
		delay = 0
		// At most one accepted candidate per acceptor can wait for a
		// pending slot to be reclaimed. Never start a worker before
		// the slot is owned, or replace an admitted payload stream.
		h := l.admit(conn)
		if h == nil {
			continue
		}
		workers.Add(1)
		go func() {
			defer workers.Done()
			h.readAndHandoff()
		}()
	}
}

func (h *serviceHandshake) readAndHandoff() {
	l, r := h.listener, h.listener.registry
	owned := true
	defer func() {
		r.mu.Lock()
		if h.local != nil {
			h.finishLocked(true)
		} else if owned {
			// Already claimed, but its direction canceled before handoff.
			_ = h.conn.Close()
			r.headroom.closed()
		}
		r.mu.Unlock()
	}()
	reader := bufio.NewReaderSize(h, serviceRecordBytes)
	var header protocol.PathServiceHeader
	if readServiceRecord(reader, &header) != nil {
		r.mu.Lock()
		if !h.closing {
			l.stats.rejected++
		}
		r.mu.Unlock()
		return
	}
	r.mu.Lock()
	scope := l.scopes[header.Direction]
	if h.closing || l.ctx.Err() != nil || scope == nil || scope.ctx.Err() != nil ||
		header.Index >= scope.task.Direction.Streams || header != scope.task.ServiceHeader(scope.token, header.Index) {
		if !h.closing {
			l.stats.rejected++
		}
		r.mu.Unlock()
		return
	}
	if _, exists := scope.claimed[header.Index]; exists {
		l.stats.rejected++
		r.mu.Unlock()
		return
	}
	// Claim atomically before relinquishing the transient slot. A duplicate
	// cannot queue another worker for this identity. The header reader is
	// preserved for buffered payload, but stops admission bookkeeping.
	scope.claimed[header.Index] = struct{}{}
	h.finishLocked(false)
	// Both pending and outstanding decreased by one. Reconcile only
	// when this direction no longer contributes an eligible deadline;
	// avoid scanning all pending streams on each successful claim.
	if uint64(len(scope.claimed)) == uint64(scope.task.Direction.Streams) {
		l.reconcileLocked()
	}
	r.mu.Unlock()
	select {
	case scope.incoming <- serviceIncoming{conn: h.conn, reader: reader, header: header}:
		owned = false
	case <-scope.ctx.Done():
	case <-l.ctx.Done():
	}
}

func serviceResourcePressure(err error) bool {
	return errors.Is(err, syscall.EMFILE) || errors.Is(err, syscall.ENFILE) ||
		errors.Is(err, syscall.ENOBUFS) || errors.Is(err, syscall.ENOMEM)
}
func serviceTemporaryAccept(err error) bool {
	if errors.Is(err, net.ErrClosed) {
		return false
	}
	// A native TCP accept can be interrupted or lose a pending connection.
	// Preserve those explicit cases and native resource-pressure handling
	// without relying on the deprecated, ambiguous Temporary method.
	if serviceResourcePressure(err) || errors.Is(err, syscall.ECONNABORTED) || errors.Is(err, syscall.ECONNRESET) ||
		errors.Is(err, syscall.EINTR) || errors.Is(err, syscall.EAGAIN) {
		return true
	}
	var e net.Error
	return errors.As(err, &e) && e.Timeout()
}
