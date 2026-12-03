package engine

import (
	"bufio"
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"syscall"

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
}
type serviceListener struct {
	socket net.Listener
	ctx    context.Context
	cancel context.CancelFunc
	mu     sync.Mutex
	scopes map[string]*serviceScope
	done   chan struct{}
}
type serviceListeners struct {
	mu     sync.Mutex
	active map[serviceListenerKey]*serviceListener
}

// WithServiceListeners shares only listener ownership for this Agent's
// workload roles. The zero value still supports an independent one-off run.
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
	key := serviceListenerKey{Run: t.RunID, Fingerprint: t.RunSHA256, Interface: end.Interface, Endpoint: netip.AddrPortFrom(ip, t.Direction.Port)}
	scope := &serviceScope{ctx: ctx, task: t, token: token, incoming: make(chan serviceIncoming)}
	r.mu.Lock()
	defer r.mu.Unlock()
	l := r.active[key]
	if l == nil {
		cfg := net.ListenConfig{Control: pathSocketControl(end.Interface)}
		socket, err := cfg.Listen(ctx, pathTCPNetwork(ip), key.Endpoint.String())
		if err != nil {
			return nil, nil, nil, err
		}
		lctx, cancel := context.WithCancel(context.Background())
		l = &serviceListener{socket: socket, ctx: lctx, cancel: cancel, scopes: map[string]*serviceScope{}, done: make(chan struct{})}
		r.active[key] = l
		go l.serve()
	}
	l.mu.Lock()
	if l.ctx.Err() != nil || l.scopes[t.Direction.Direction] != nil {
		l.mu.Unlock()
		return nil, nil, nil, errors.New("service listener scope unavailable")
	}
	l.scopes[t.Direction.Direction] = scope
	l.mu.Unlock()
	release := func() {
		r.mu.Lock()
		l.mu.Lock()
		delete(l.scopes, t.Direction.Direction)
		last := len(l.scopes) == 0
		l.mu.Unlock()
		if last {
			delete(r.active, key)
			l.cancel()
			_ = l.socket.Close()
		}
		r.mu.Unlock()
		if last {
			<-l.done
		}
	}
	return l, scope, release, nil
}

func (l *serviceListener) serve() {
	defer close(l.done)
	var workers sync.WaitGroup
	defer workers.Wait()
	defer l.cancel()
	for {
		conn, err := l.socket.Accept()
		if err != nil {
			return
		}
		workers.Add(1)
		go func() {
			defer workers.Done()
			owned := true
			defer func() {
				if owned {
					_ = conn.Close()
				}
			}()
			stop := context.AfterFunc(l.ctx, func() { _ = conn.Close() })
			defer stop()
			// The handshake envelope is bounded by the fixed protocol
			// record size. Its deadline is the selected run window;
			// it does not impose a payload or user traffic limit.
			l.mu.Lock()
			var latest context.Context
			for _, scope := range l.scopes {
				d, ok := scope.ctx.Deadline()
				if !ok {
					continue
				}
				if latest == nil {
					latest = scope.ctx
					continue
				}
				old, _ := latest.Deadline()
				if d.After(old) {
					latest = scope.ctx
				}
			}
			l.mu.Unlock()
			if latest == nil {
				return
			}
			deadline, _ := latest.Deadline()
			_ = conn.SetDeadline(deadline)
			reader := bufio.NewReaderSize(conn, serviceRecordBytes)
			var header protocol.PathServiceHeader
			if readServiceRecord(reader, &header) != nil {
				return
			}
			l.mu.Lock()
			scope := l.scopes[header.Direction]
			l.mu.Unlock()
			if scope == nil || header.Index >= scope.task.Direction.Streams || header != scope.task.ServiceHeader(scope.token, header.Index) {
				return
			}
			// Transfer ownership only after exact registered identity.
			select {
			case scope.incoming <- serviceIncoming{conn: conn, reader: reader, header: header}:
				owned = false
			case <-scope.ctx.Done():
			case <-l.ctx.Done():
			}
		}()
	}
}
