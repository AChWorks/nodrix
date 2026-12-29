package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
)

func TestCollectionClockRecovery(t *testing.T) {
	var code atomic.Int32
	code.Store(200)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(int(code.Load())) }))
	defer server.Close()
	j, _, bh, _ := typedTelemetryJournal(t, "node-a")
	sp := openSpool(t, filepath.Join(t.TempDir(), "sp"), 1<<20)
	defer sp.Close()
	spec := probeSpec("http", server.Listener.Addr())
	spec.ExpectedStatus = 200
	no := false
	c, err := NewTelemetryCollector(j, sp, time.Hour, 2*time.Second, TelemetrySources{STLLinks: &no, BackhaulRuntime: true, NodeResources: &NodeResourceSelection{}, Intervals: SourceIntervals{"node_resources": 125 * time.Millisecond, "backhaul": 100 * time.Millisecond}, Reachability: &ReachabilitySelection{Probes: []ProbeSchedule{{Spec: spec, Interval: "70ms"}}}})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	done := make(chan struct{})
	go func() { defer close(done); c.Run(ctx) }()
	defer func() { cancel(); <-done }()
	var node, native, phase int
	for ctx.Err() == nil {
		rec, ok, err := sp.Peek(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if !ok {
			time.Sleep(5 * time.Millisecond)
			continue
		}
		var v evidence.ProbeEvidence
		if err := json.Unmarshal(rec.Payload, &v); err != nil {
			t.Fatal(err)
		}
		switch v.Resource {
		case protocol.TelemetryNodeResource:
			node++
		case bh.Key():
			native++
		case spec.Resource():
			switch {
			case phase == 0 && v.Outcome == "success":
				phase++
				code.Store(503)
			case phase == 1 && v.Outcome == "unexpected_response" && v.HTTPStatus == 503:
				phase++
				code.Store(200)
			case phase == 2 && v.Outcome == "success":
				phase++
			}
		}
		if err := sp.Ack(ctx, rec.Stream, rec.Sequence); err != nil {
			t.Fatal(err)
		}
		if phase == 3 && node >= 2 && native >= 2 {
			t.Logf("HTTP 200 -> 503 -> 200, node=%d native=%d", node, native)
			return
		}
	}
	t.Fatalf("phase=%d node=%d native=%d", phase, node, native)
}

func TestCollectionClockFleet(t *testing.T) {
	// Keep the oldest request outstanding while the other slots drain.
	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/slow" {
			select {
			case <-release:
			case <-r.Context().Done():
				return
			}
		}
		w.WriteHeader(200)
	}))
	defer server.Close()
	defer close(release)
	j, _, _, _ := typedTelemetryJournal(t, "node-a")
	sp := openSpool(t, filepath.Join(t.TempDir(), "sp"), 4<<20)
	defer sp.Close()
	r := &ReachabilitySelection{Parallelism: 4}
	for i := 0; i < 100; i++ {
		p := probeSpec("http", server.Listener.Addr())
		p.ID = fmt.Sprintf("test-%03d", i)
		if i == 0 {
			p.Path = "/slow"
		}
		r.Probes = append(r.Probes, ProbeSchedule{Spec: p, Interval: "1h"})
	}
	no := false
	c, err := NewTelemetryCollector(j, sp, time.Hour, 20*time.Second, TelemetrySources{STLLinks: &no, NodeResources: &NodeResourceSelection{}, Reachability: r})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	done := make(chan struct{})
	go func() { defer close(done); c.Run(ctx) }()
	defer func() { cancel(); <-done }()
	seen := make(map[string]bool)
	start := time.Now()
	for ctx.Err() == nil {
		rec, ok, err := sp.Peek(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if !ok {
			time.Sleep(5 * time.Millisecond)
			continue
		}
		var v evidence.ProbeEvidence
		if err := json.Unmarshal(rec.Payload, &v); err != nil {
			t.Fatal(err)
		}
		if seen[v.Resource] || v.Resource == "probe:test-000" {
			t.Fatal("duplicate or unexpected", v.Resource)
		}
		if v.Resource != protocol.TelemetryNodeResource {
			requireProbeOutcome(t, v, "success")
		}
		seen[v.Resource] = true
		if err := sp.Ack(ctx, rec.Stream, rec.Sequence); err != nil {
			t.Fatal(err)
		}
		if len(seen) == 100 && seen[protocol.TelemetryNodeResource] {
			t.Logf("1 blocked check, 99 HTTP successes + node in %s", time.Since(start))
			return
		}
	}
	t.Fatal(len(seen))
}

func TestCollectionClockOverdueFamilies(t *testing.T) {
	j, link, bh, _ := typedTelemetryJournal(t, "node-a")
	other := bh
	other.Instance = "zulu"
	b := *other.Backhaul
	b.Entry = "192.0.2.10:19003"
	b.Tunnel = "192.0.2.10:19004"
	other.Backhaul = &b
	execute(t, j, cmd("second-backhaul", "ensure", other, 0), "remote", "verified")
	c := &TelemetryCollector{j: j, delay: time.Hour, sources: TelemetrySources{Intervals: SourceIntervals{"backhaul": time.Hour, "stl": time.Hour}}, timing: newCollectionClock(TelemetrySources{BackhaulRuntime: true}, true)}
	ctx := context.Background()
	for i, want := range []string{bh.Key(), link.Key(), other.Key()} {
		got, err := c.nextScheduled(ctx)
		if err != nil || got != want {
			t.Fatal(i, got, err)
		}
		cur := c.timing.managed["backhaul"]
		if i == 0 {
			if cur.prior != 2 || cur.next.Sub(cur.started) != 30*time.Minute {
				t.Fatal("first-pass pacing", cur)
			}
			cur.next = time.Now().Add(-time.Minute)
		}
	}
	if got, err := c.nextScheduled(ctx); err != nil || got != "" || c.nextWait() < time.Minute {
		t.Fatal("idle after sweep", got, err, c.nextWait())
	}
}

func TestCollectionClockDefaultBudget(t *testing.T) {
	j, link, bh, _ := typedTelemetryJournal(t, "node-a")
	c := &TelemetryCollector{j: j, delay: time.Hour, timing: newCollectionClock(TelemetrySources{BackhaulRuntime: true}, true)}
	ctx := context.Background()
	for _, want := range []string{bh.Key(), link.Key(), bh.Key(), link.Key()} {
		if got, err := c.nextScheduled(ctx); err != nil || got != want {
			t.Fatal("round robin", got, err)
		}
		c.finishManaged()
		if got, err := c.nextScheduled(ctx); err != nil || got != "" || c.nextWait() < time.Minute {
			t.Fatal("default burst", got, err, c.nextWait())
		}
		c.timing.defaultNext = time.Time{}
	}
}

func TestCollectionClockFirstPoll(t *testing.T) {
	for _, initial := range []protocol.SourceAnchor{"", "authenticated"} {
		s := &Syncer{j: &Journal{}, firstPoll: make(chan struct{}), c: SyncConfig{PollInterval: time.Hour}}
		ready := make(chan struct{})
		go func() { s.AwaitInitialPoll(context.Background(), time.Hour); close(ready) }()
		s.publishPollAnchor(initial)
		select {
		case <-ready:
		case <-time.After(500 * time.Millisecond):
			t.Fatal("did not wake after poll")
		}
		c := &TelemetryCollector{j: s.j}
		first := c.sourceAnchor()
		s.publishPollAnchor("next")
		if first != initial || c.sourceAnchor() != "next" {
			t.Fatal("incorrect poll association")
		}
	}
	s := &Syncer{j: &Journal{}, firstPoll: make(chan struct{}), c: SyncConfig{PollInterval: time.Hour}}
	for _, cancelled := range []bool{true, false} {
		ctx, cancel := context.WithCancel(context.Background())
		delay := 10 * time.Millisecond
		if cancelled {
			cancel()
			delay = time.Hour
		}
		start := time.Now()
		s.AwaitInitialPoll(ctx, delay)
		cancel()
		if d := time.Since(start); d > 500*time.Millisecond || (!cancelled && d < delay) || s.j.sourceAnchor.Load() != nil {
			t.Fatal("offline startup", d)
		}
	}
}
