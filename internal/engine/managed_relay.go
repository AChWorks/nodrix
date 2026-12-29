package engine

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/AChWorks/nodrix/internal/protocol"
)

// RelayRuntime owns only sockets opened by this Agent process. Never
// infer ownership from a listening address, probe or an unrelated PID.
// The Journal serializes each resource and persists intent/claims.
type RelayRuntime struct {
	target  string
	timeout time.Duration
	mu      sync.Mutex
	closed  bool
	active  map[string]*relayBinding
	// Resolved TCP destinations are checked before connect, including DNS
	// aliases of any of our own listeners. No socket-registry lock during IO.
	sockets sync.Map
}

type relayBinding struct {
	fingerprint string
	listeners   []net.Listener
	cancel      context.CancelFunc
	wg          sync.WaitGroup
	failed      atomic.Bool
}

func NewRelayRuntime(target string, timeout time.Duration) *RelayRuntime {
	return &RelayRuntime{target: target, timeout: timeout, active: make(map[string]*relayBinding)}
}

func (a *RelayRuntime) Claims(v protocol.Resource) []string {
	var claims []string
	for _, ep := range v.Relay.Endpoints() {
		key := bindClaim("tcp", ep.Listen)
		if len(claims) == 0 || claims[0] != key {
			claims = append(claims, key)
		}
	}
	return claims
}

func (a *RelayRuntime) Inspect(_ context.Context, v protocol.Resource) (Observation, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	b := a.active[v.Instance]
	if b == nil {
		return Observation{Exact: true, Detail: "no Agent-owned relay listeners"}, nil
	}
	if b.fingerprint != v.Relay.Fingerprint() {
		return Observation{}, ErrForeign
	}
	if b.failed.Load() {
		return Observation{Present: true, Owned: true, Detail: "relay listener failed"}, nil
	}
	return Observation{Present: true, Exact: true, Owned: true, Detail: "Agent-owned relay sockets listening; Controller connectivity untested"}, nil
}

func (a *RelayRuntime) Ready() map[string]string {
	a.mu.Lock()
	defer a.mu.Unlock()
	m := make(map[string]string, len(a.active))
	for id, b := range a.active {
		if !b.failed.Load() {
			m[id] = b.fingerprint
		}
	}
	return m
}

func (a *RelayRuntime) Ensure(ctx context.Context, v protocol.Resource) error {
	if v.Validate() != nil || v.Relay == nil || protocol.RelayLocator(v.Relay.Management.Target) != a.target {
		return NoEffect(errors.New("relay does not match local Controller authority"))
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.closed {
		return NoEffect(errors.New("relay runtime closed"))
	}
	if b := a.active[v.Instance]; b != nil {
		if b.fingerprint != v.Relay.Fingerprint() {
			return NoEffect(ErrForeign)
		}
		if !b.failed.Load() {
			return nil
		}
		a.stop(v.Instance, b)
	}
	switch v.Relay.Method {
	case protocol.RelayTCP:
		return a.startTCP(ctx, v)
	default:
		return NoEffect(errors.New("unsupported relay method"))
	}
}

// Acquire all requested binds before accepting any traffic. Roll back
// only these private, unpublished sockets on a conflict.
func (a *RelayRuntime) startTCP(ctx context.Context, v protocol.Resource) error {
	run, cancel := context.WithCancel(context.Background())
	b := &relayBinding{cancel: cancel, fingerprint: v.Relay.Fingerprint()}
	targets := make(map[string]string)
	var cfg net.ListenConfig
	for _, ep := range v.Relay.Endpoints() {
		address := protocol.RelayLocator(ep.Listen)
		if _, ok := targets[address]; ok {
			continue
		}
		ln, err := cfg.Listen(ctx, "tcp", address)
		if err != nil {
			a.stop(v.Instance, b)
			return NoEffect(err)
		}
		b.listeners = append(b.listeners, ln)
		targets[address] = protocol.RelayLocator(ep.Target)
		a.sockets.Store(address, true)
	}
	a.active[v.Instance] = b
	for _, ln := range b.listeners {
		target := targets[ln.Addr().String()]
		b.wg.Go(func() { a.serveTCP(run, b, ln, target) })
	}
	return nil
}

func (a *RelayRuntime) Remove(_ context.Context, v protocol.Resource) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if b := a.active[v.Instance]; b != nil {
		if b.fingerprint != v.Relay.Fingerprint() {
			return NoEffect(ErrForeign)
		}
		a.stop(v.Instance, b)
	}
	return nil
}

func (a *RelayRuntime) Close() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.closed = true
	for id, b := range a.active {
		a.stop(id, b)
	}
}

func (a *RelayRuntime) stop(id string, b *relayBinding) {
	b.cancel()
	for _, ln := range b.listeners {
		ln.Close()
		a.sockets.Delete(ln.Addr().String())
	}
	b.wg.Wait()
	delete(a.active, id)
}

func (a *RelayRuntime) serveTCP(ctx context.Context, b *relayBinding, ln net.Listener, target string) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() == nil {
				b.failed.Store(true)
				b.cancel()
				for _, l := range b.listeners {
					l.Close()
				}
			}
			return
		}
		b.wg.Go(func() { a.forwardTCP(ctx, conn.(*net.TCPConn), target) })
	}
}

// Preserve opaque TLS bytes and TCP half-closes. Listener removal also
// interrupts pending dials and both copy directions of accepted streams.
func (a *RelayRuntime) forwardTCP(ctx context.Context, src *net.TCPConn, target string) {
	defer src.Close()
	dial := net.Dialer{Timeout: a.timeout, ControlContext: func(_ context.Context, _, addr string, _ syscall.RawConn) error {
		if _, loop := a.sockets.Load(protocol.RelayLocator(addr)); loop {
			return errors.New("relay forwarding loop")
		}
		return nil
	}}
	c, err := dial.DialContext(ctx, "tcp", target)
	if err != nil {
		return
	}
	dst := c.(*net.TCPConn)
	defer dst.Close()
	stop := context.AfterFunc(ctx, func() { src.Close(); dst.Close() })
	defer stop()
	transfer := func(to, from *net.TCPConn) {
		if _, err := to.ReadFrom(from); err != nil {
			to.Close()
			from.Close()
			return
		}
		to.CloseWrite()
	}
	var wg sync.WaitGroup
	wg.Go(func() { transfer(dst, src) })
	transfer(src, dst)
	wg.Wait()
}
