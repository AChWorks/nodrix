package agent

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"reflect"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/protocol"
)

func pathFixturePort(t *testing.T, host string) uint16 {
	t.Helper()
	l, err := net.Listen("tcp4", net.JoinHostPort(host, "0"))
	if err != nil {
		t.Fatal(err)
	}
	p := uint16(l.Addr().(*net.TCPAddr).Port)
	if err = l.Close(); err != nil {
		t.Fatal(err)
	}
	return p
}
func testCoordinatedPathMTLS(t *testing.T, ctx context.Context, s *controller.Store, a, b *fixtureNode) {
	t.Helper()
	defer a.sync.stopMeasurements()
	defer b.sync.stopMeasurements()
	a.sync.c.Parallelism, b.sync.c.Parallelism = 1, 1
	a.sync.c.EffectTimeout, b.sync.c.EffectTimeout = 100*time.Millisecond, 100*time.Millisecond
	cycle := func(n *fixtureNode) {
		t.Helper()
		if err := n.sync.cycle(ctx); err != nil {
			t.Fatalf("%s cycle: %v", n.id, err)
		}
	}
	epA := protocol.PathEndpoint{Node: a.id, Address: "127.0.0.2", Interface: "lo"}
	epB := protocol.PathEndpoint{Node: b.id, Address: "127.0.0.1", Interface: "lo"}
	rate := uint64(1000000)
	block := uint32(1000)
	dirA := protocol.PathDirection{Direction: "a_to_b", Sender: epA, Receiver: epB, Port: pathFixturePort(t, epB.Address), Protocol: "udp", DurationSeconds: 2, Streams: 1, Bitrate: &rate, PayloadBytes: &block}
	dirB := protocol.PathDirection{Direction: "b_to_a", Sender: epB, Receiver: epA, Port: pathFixturePort(t, epA.Address), Protocol: "tcp", DurationSeconds: 2, Streams: 1, Bitrate: &rate}
	run := protocol.PathRun{ID: "coordinated-native-run", PlanID: "direct-non-stl", Revision: 1, WindowSeconds: 20, Directions: []protocol.PathDirection{dirA, dirB}}
	read := func(id string) controller.PathRunView {
		t.Helper()
		v, err := s.PathRun(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	if err := s.EnqueuePathRun(ctx, run, "fixture-owner"); err != nil {
		t.Fatal(err)
	}
	if err := s.EnqueuePathRun(ctx, run, "fixture-owner"); err != nil {
		t.Fatal("exact replay", err)
	}
	other := run
	other.WindowSeconds++
	if err := s.EnqueuePathRun(ctx, other, "fixture-owner"); err == nil {
		t.Fatal("run identity reused")
	}
	if err := s.Enqueue(ctx, read(run.ID).Children[0].Command, "fixture-owner"); err == nil {
		t.Fatal("standalone child admitted")
	}
	// A peer without the new capability receives no path workload.
	legacy, err := s.Poll(ctx, a.id, protocol.PollRequest{Version: protocol.Version, Node: a.id, Epoch: "epoch-a", ConfiguredAdapters: []string{"address"}, LinkDiagnosis: true})
	if err != nil || len(legacy.Commands) != 0 {
		t.Fatal("legacy path dispatch", legacy, err)
	}
	// Before a receiver is prepared neither sender is dispatchable.
	cycle(a)
	cycle(b)
	for _, c := range read(run.ID).Children {
		if c.Command.Path.Role == "sender" && c.State != "queued" {
			t.Fatal("sender dispatched before receiver readiness", c)
		}
	}
	countActive := func(n *fixtureNode) int {
		n.sync.measureMu.Lock()
		defer n.sync.measureMu.Unlock()
		nactive := 0
		for _, m := range n.sync.measurements {
			if m.runID == run.ID {
				nactive++
			}
		}
		return nactive
	}
	deadline := time.Now().Add(8 * time.Second)
	for countActive(a) < 2 || countActive(b) < 2 {
		if time.Now().After(deadline) {
			t.Fatalf("reciprocal roles did not start concurrently: %+v", read(run.ID))
		}
		cycle(a)
		cycle(b)
		time.Sleep(10 * time.Millisecond)
	}
	// Independent ordinary management must still finish while both
	// native roles use the same configured single measurement slot.
	c := a.command("path-independent-inspect", "inspect", 0)
	if err = s.Enqueue(ctx, c, c.Actor); err != nil {
		t.Fatal(err)
	}
	cycle(a)
	j, err := s.Job(ctx, c.ID)
	if err != nil || j.State != "verified" {
		t.Fatal("management delayed by workload", j, err)
	}
	a.sync.measureWG.Wait()
	b.sync.measureWG.Wait()
	// Both native reports are durable; simulate a real lost receipt ACK.
	before, err := a.j.Outbox(ctx)
	if err != nil || len(before) != 2 {
		t.Fatal("expected two retained native outcomes", before, err)
	}
	a.fault.loseReceipt = true
	if err = a.sync.cycle(ctx); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatal("expected lost receipt acknowledgement", err)
	}
	after, err := a.j.Outbox(ctx)
	if err != nil || len(after) != 2 || !reflect.DeepEqual(before, after) {
		t.Fatal("lost ACK changed exact outbox", err)
	}
	cycle(a)
	cycle(b)
	v := read(run.ID)
	if v.State != "complete" || len(v.Directions) != 2 {
		t.Fatalf("native coordinated run not qualified: %+v", v.Directions)
	}
	for _, d := range v.Directions {
		if d.State != "observed" || d.Receiver == nil || d.Receiver.Bytes == 0 || d.Receiver.GoodputBPS <= 0 {
			t.Fatal("missing receiver-local evidence", d)
		}
		t.Logf("COORDINATED_PATH_NATIVE %s bytes=%d goodput=%f digest=%s", d.Direction, d.Receiver.Bytes, d.Receiver.GoodputBPS, d.Receiver.ReportSHA256)
	}
	for _, c := range v.Children {
		if c.Receipt == nil || c.Receipt.PathResult == nil || c.Receipt.PathResult.Cleanup != "reaped" {
			t.Fatal("native child not reaped")
		}
		if _, err := s.Authority(ctx, c.Command.Node, c.Command.Scope()); err == nil {
			t.Fatal("invented authority row for workload")
		}
	}
	cycle(a)
	cycle(b)
	if again := read(run.ID); !reflect.DeepEqual(again.Directions, v.Directions) {
		t.Fatal("repeat changed exact receiver evidence")
	}
	// Cancel a run before admission. No child process may start.
	pre := run
	pre.ID = "path-cancel-before"
	pre.Directions = []protocol.PathDirection{dirA}
	if err = s.EnqueuePathRun(ctx, pre, "fixture-owner"); err != nil {
		t.Fatal(err)
	}
	if _, err = s.CancelPathRun(ctx, pre.ID); err != nil {
		t.Fatal(err)
	}
	cycle(a)
	cycle(b)
	a.sync.measureWG.Wait()
	b.sync.measureWG.Wait()
	cycle(a)
	cycle(b)
	for _, c := range read(pre.ID).Children {
		if c.State != "rejected" || c.Receipt == nil || c.Receipt.PathResult != nil {
			t.Fatal("pre-admission cancellation launched process", c.State)
		}
	}
	// Cancel an actual prepared receiver before starting its sender.
	during := pre
	during.ID = "path-cancel-active"
	during.Directions = []protocol.PathDirection{dirA}
	during.Directions[0].Port = pathFixturePort(t, epB.Address)
	if err = s.EnqueuePathRun(ctx, during, "fixture-owner"); err != nil {
		t.Fatal(err)
	}
	cycle(b)
	deadline = time.Now().Add(5 * time.Second)
	for len(b.sync.pathReadiness()) == 0 {
		if time.Now().After(deadline) {
			t.Fatal("receiver not prepared")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if _, err = s.CancelPathRun(ctx, during.ID); err != nil {
		t.Fatal(err)
	}
	cycle(b)
	cycle(a)
	b.sync.measureWG.Wait()
	a.sync.measureWG.Wait()
	cycle(b)
	cycle(a)
	for _, c := range read(during.ID).Children {
		if c.Command.Path.Role == "receiver" && (c.Receipt == nil || c.Receipt.PathResult == nil || c.Receipt.PathResult.Outcome != "canceled" || c.Receipt.PathResult.Cleanup != "reaped") {
			t.Fatal("active receiver cancellation not verified", c.State)
		}
		if c.Command.Path.Role == "sender" && c.State != "rejected" {
			t.Fatal("canceled sender started", c.State)
		}
	}
	l, err := net.Listen("tcp4", net.JoinHostPort(epB.Address, fmt.Sprint(during.Directions[0].Port)))
	if err != nil {
		t.Fatal("receiver listener remained", err)
	}
	l.Close()
	t.Log("COORDINATED_PATH_MTLS_NATIVE_PASS reciprocal UDP/TCP, one concurrency slot, exact readiness, actual independent reports, lost ACK, cancellation and management continuity")
}
