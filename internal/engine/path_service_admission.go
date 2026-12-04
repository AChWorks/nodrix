package engine

import (
	"container/list"
	"io"
	"log/slog"
	"net"
	"os"
	"runtime"
	"strconv"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"
)

// This is a sampling interval for amortizing the descriptor census, not
// a connection timeout or an operator workload restriction.
const serviceHeadroomSampleInterval = 100 * time.Millisecond

type serviceHeadroom struct {
	observe      func() (uint64, bool) // injectable observation for isolated tests
	sampled      time.Time
	pressureRead time.Time
	free         uint64
	known        bool
}

// Linux's actual soft descriptor limit and current descriptors below it.
// A directory descriptor used by the census is conservatively included.
// No persistent FD reservation or changes to system limits.
func serviceFreeDescriptors() (uint64, bool) {
	var limit unix.Rlimit
	if unix.Getrlimit(unix.RLIMIT_NOFILE, &limit) != nil {
		return 0, false
	}
	f, err := os.Open("/proc/self/fd")
	if err != nil {
		if serviceResourcePressure(err) {
			return 0, true
		}
		return 0, false
	}
	defer f.Close()
	var used uint64
	for {
		names, err := f.Readdirnames(128)
		for _, name := range names {
			if fd, e := strconv.ParseUint(name, 10, 64); e == nil && fd < limit.Cur {
				used++
			}
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return 0, false
		}
	}
	return limit.Cur - min(used, limit.Cur), true
}
func (h *serviceHeadroom) sample() {
	observe := h.observe
	if observe == nil {
		observe = serviceFreeDescriptors
	}
	free, known := observe()
	if !known && (h.sampled.IsZero() || h.known) {
		slog.Warn("translated service descriptor headroom unavailable; using execution-worker-sized transient admission")
	}
	h.free, h.known, h.sampled = free, known, time.Now()
}
func (h *serviceHeadroom) accepted() {
	if h.sampled.IsZero() || time.Since(h.sampled) >= serviceHeadroomSampleInterval {
		// The new socket is already open and included in the observation.
		h.sample()
	} else if h.known && h.free > 0 {
		h.free--
	}
}
func (h *serviceHeadroom) closed() {
	// Only credit an owned socket closed under the same registry lock;
	// admitted payload release and other process changes are re-observed.
	if h.known && h.free < ^uint64(0) {
		h.free++
	}
}
func (h *serviceHeadroom) room(pending int) bool {
	room := func() bool {
		if h.known {
			// Reserve at least as much observed uncommitted descriptor
			// headroom as the transient population after this admission.
			// This is not a ceiling on already-claimed workload streams.
			return uint64(pending) < h.free
		}
		// If observation is unavailable, a CPU-scaled transient working
		// set is safer than assuming an unlimited host resource budget.
		return pending < runtime.GOMAXPROCS(0)
	}
	if room() {
		return true
	}
	// Refresh on calculated pressure before rejecting legitimate work.
	// Amortize repeated reads while pressure persists; no per-connection
	// /proc scan loop under sustained contention.
	if time.Since(h.pressureRead) >= serviceHeadroomSampleInterval {
		h.sample()
		if room() {
			return true
		}
		h.pressureRead = time.Now()
	}
	return false
}

type serviceAdmissionStats struct {
	pressure, retired, rejected, refused, retries uint64
}

type serviceHandshake struct {
	listener *serviceListener
	conn     net.Conn
	done     chan struct{}
	// Activity ordering is used only when a new candidate competes for
	// capacity. Neither age nor progress imposes a shorter fixed window.
	local, global *list.Element
	closing       bool
	admitted      atomic.Bool
}

// Keep the same buffered reader across the exact claim. After admission,
// the payload read path no longer acquires the registry lock.
func (h *serviceHandshake) Read(p []byte) (int, error) {
	n, err := h.conn.Read(p)
	if n > 0 && !h.admitted.Load() {
		r := h.listener.registry
		r.mu.Lock()
		if h.local != nil && !h.closing {
			h.listener.pending.MoveToBack(h.local)
			r.pending.MoveToBack(h.global)
		}
		r.mu.Unlock()
	}
	return n, err
}

// Prefer joining a retiring worker before closing another. Otherwise
// reclaim the least recently progressing unclassified handshake.
func oldestServiceHandshake(pending *list.List) *serviceHandshake {
	if first := pending.Front(); first != nil {
		return first.Value.(*serviceHandshake)
	}
	return nil
}
func (h *serviceHandshake) retireLocked(pressure bool) {
	if h.closing {
		return
	}
	h.closing = true
	// Put retiring slots first so competing acceptors join the same
	// cleanup before reclaiming another connection.
	h.listener.pending.MoveToFront(h.local)
	h.listener.registry.pending.MoveToFront(h.global)
	_ = h.conn.Close()
	h.listener.registry.headroom.closed()
	if pressure {
		h.listener.stats.pressure++
	} else {
		h.listener.stats.retired++
	}
}
func (h *serviceHandshake) finishLocked(closeConn bool) {
	l, r := h.listener, h.listener.registry
	if closeConn {
		if !h.closing {
			_ = h.conn.Close()
			r.headroom.closed()
		}
	} else {
		h.admitted.Store(true)
	}
	l.pending.Remove(h.local)
	r.pending.Remove(h.global)
	h.local, h.global = nil, nil
	close(h.done)
}

// Shrink the pending population and recompute its outer deadline when
// eligible identities change. A not-yet-classified header cannot be
// attributed to a canceled direction; keep only the surviving capacity.
func (l *serviceListener) reconcileLocked() (retired []<-chan struct{}) {
	remaining, deadline := l.outstandingLocked()
	var live uint64
	for e := l.pending.Front(); e != nil; e = e.Next() {
		h := e.Value.(*serviceHandshake)
		if h.closing {
			retired = append(retired, h.done)
			continue
		}
		live++
		if remaining != 0 {
			_ = h.conn.SetDeadline(deadline)
		}
	}
	// Least recently progressing live slots first; retain the retiring
	// slots in accounting until their workers have actually returned.
	for e := l.pending.Front(); e != nil && live > remaining; {
		h := e.Value.(*serviceHandshake)
		e = e.Next()
		if !h.closing {
			h.retireLocked(false)
			retired = append(retired, h.done)
			live--
		}
	}
	l.signalLocked()
	return retired
}

func (l *serviceListener) admit(conn net.Conn) *serviceHandshake {
	r := l.registry
	r.mu.Lock()
	defer r.mu.Unlock()
	r.headroom.accepted()
	for {
		remaining, deadline := l.outstandingLocked()
		if remaining == 0 {
			_ = conn.Close()
			r.headroom.closed()
			return nil
		}
		var victim *serviceHandshake
		if uint64(l.pending.Len()) >= remaining {
			victim = oldestServiceHandshake(&l.pending)
		} else if !r.headroom.room(r.pending.Len()) {
			victim = oldestServiceHandshake(&r.pending)
			if victim == nil {
				// No transient resource to reclaim. Keep management
				// headroom rather than starting an unbounded reader.
				l.stats.refused++
				_ = conn.Close()
				r.headroom.closed()
				return nil
			}
		} else {
			h := &serviceHandshake{listener: l, conn: conn, done: make(chan struct{})}
			_ = conn.SetDeadline(deadline)
			h.local = l.pending.PushBack(h)
			h.global = r.pending.PushBack(h)
			return h
		}
		victim.retireLocked(true)
		// A closing socket remains accounted until its worker exits.
		// This backpressure prevents a fast stream of new connections
		// from accumulating retired-but-not-yet-reaped goroutines.
		r.mu.Unlock()
		select {
		case <-victim.done:
		case <-l.ctx.Done():
		}
		r.mu.Lock()
	}
}
