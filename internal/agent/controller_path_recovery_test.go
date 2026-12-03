package agent

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"reflect"
	"strconv"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// Actual selected Controller executables on a disposable PG fixture;
// the only traffic is native iperf3 on private loopback. Reopening Agent
// journals is not a substitute for a distinct-host installed restart.
func testCoordinatedPathRecoveryMTLS(t *testing.T, ctx context.Context, s *controller.Store, a, b *fixtureNode, serverCert tls.Certificate, caDER []byte) {
	t.Helper()
	defer a.sync.stopMeasurements()
	defer b.sync.stopMeasurements()
	dsn := os.Getenv("NODRIX_TEST_PG_DSN")
	start := func(legacy bool, options ...fixtureControllerOptions) func() {
		t.Helper()
		key := "NODRIX_TEST_PATH_CONTROLLER"
		if legacy {
			key = "NODRIX_TEST_PATH_LEGACY_CONTROLLER"
		}
		url, stop := startFixtureController(t, ctx, dsn, os.Getenv(key), os.Getenv(key+"_SHA256"), serverCert, caDER, options...)
		for _, n := range []*fixtureNode{a, b} {
			n.sync.client.CloseIdleConnections()
			n.sync.c.URL = url
		}
		return stop
	}
	cycle := func(n *fixtureNode) {
		t.Helper()
		if err := n.sync.cycle(ctx); err != nil {
			t.Fatalf("%s cycle: %v", n.id, err)
		}
	}
	read := func(id string) controller.PathRunView {
		t.Helper()
		v, err := s.PathRun(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	outbox := func(n *fixtureNode) []Evidence {
		t.Helper()
		v, err := n.j.Outbox(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	run := func(id string) protocol.PathRun {
		rate := uint64(1000000)
		block := uint32(1000)
		d := protocol.PathDirection{
			Direction: "a_to_b",
			Sender:    protocol.PathEndpoint{Node: a.id, Address: "127.0.0.2", Interface: "lo"},
			Receiver:  protocol.PathEndpoint{Node: b.id, Address: "127.0.0.1", Interface: "lo"},
			Port:      pathFixturePort(t, "127.0.0.1"), Protocol: "udp",
			DurationSeconds: 3, Streams: 1, Bitrate: &rate, PayloadBytes: &block,
		}
		return protocol.PathRun{ID: id, PlanID: "path-recovery", Revision: 1, WindowSeconds: 45, Directions: []protocol.PathDirection{d}}
	}
	enqueue := func(r protocol.PathRun) {
		t.Helper()
		if err := s.EnqueuePathRun(ctx, r, "fixture-owner"); err != nil {
			t.Fatal(err)
		}
	}
	prepare := func() {
		t.Helper()
		cycle(b)
		deadline := time.Now().Add(5 * time.Second)
		for len(b.sync.pathReadiness()) == 0 {
			if time.Now().After(deadline) {
				t.Fatal("receiver readiness unavailable")
			}
			time.Sleep(10 * time.Millisecond)
		}
		cycle(b)
		cycle(a)
	}
	stop := start(false)
	cycle(a)
	cycle(b)
	if !a.sync.peerPathWorkload || !b.sync.peerPathWorkload {
		t.Fatal("current executable did not advertise path workload")
	}
	first := run("path-recovery-partition")
	enqueue(first)
	prepare()
	// Real Controller process stops after native admission; no traffic
	// depends on a live management connection. No synthetic result.
	stop()
	for _, n := range []*fixtureNode{a, b} {
		n.fault.offline = true
		if err := n.sync.cycle(ctx); err == nil {
			t.Fatal("management partition not observed")
		}
	}
	a.sync.measureWG.Wait()
	b.sync.measureWG.Wait()
	before := map[string]Evidence{}
	for _, n := range []*fixtureNode{a, b} {
		pending := outbox(n)
		if len(pending) != 1 || pending[0].Receipt.PathResult == nil || pending[0].Receipt.PathResult.Outcome != "completed" {
			t.Fatalf("native workload did not finish independently: %s %+v", n.id, pending)
		}
		before[n.id] = pending[0]
		n.reopen(t, ctx)
		n.fault.offline = false
	}
	// Queue another attempt before actual downgrade. Legacy Controller
	// may dispatch an unfamiliar job, but the new Agent must defer it
	// and retain the exact completed receipt while ordinary jobs progress.
	second := run("path-recovery-downgrade")
	enqueue(second)
	inspect := a.command("path-recovery-independent-inspect", "inspect", 0)
	if err := s.Enqueue(ctx, inspect, inspect.Actor); err != nil {
		t.Fatal(err)
	}
	stop = start(true)
	cycle(a)
	cycle(b)
	for _, n := range []*fixtureNode{a, b} {
		if n.sync.peerPathWorkload || !n.sync.measurementReceiptDeferred {
			t.Fatal("legacy Controller capability not recognized")
		}
		pending := outbox(n)
		saved := before[n.id]
		if len(pending) != 1 || !bytes.Equal(saved.raw, pending[0].raw) || !saved.Receipt.Equal(pending[0].Receipt) {
			t.Fatal("legacy peer changed exact retained result")
		}
		var admitted int
		role := "sender"
		if n == b {
			role = "receiver"
		}
		if err := n.j.db.QueryRowContext(ctx, "SELECT count(*) FROM operations WHERE id=?", operationKey("remote", protocol.PathOperationID(second.ID, "a_to_b", role))).Scan(&admitted); err != nil || admitted != 0 {
			t.Fatal("legacy peer caused workload admission", admitted, err)
		}
	}
	if j, err := s.Job(ctx, inspect.ID); err != nil || j.State != "verified" {
		t.Fatal("legacy management blocked by path operations", j, err)
	}
	stop()
	stop = start(false)
	defer stop()
	a.fault.loseReceipt = true
	if err := a.sync.cycle(ctx); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatal("expected loss after committed compatible receipt", err)
	}
	if pending := outbox(a); len(pending) != 1 || !bytes.Equal(before[a.id].raw, pending[0].raw) {
		t.Fatal("lost ACK changed exact retained evidence")
	}
	cycle(a)
	prepare()
	if v := read(first.ID); v.State != "complete" || v.Directions[0].Receiver == nil {
		t.Fatal("controller restart failed to correlate retained results", v.Directions)
	}
	for _, child := range read(first.ID).Children {
		if child.Receipt == nil || !before[child.Command.Node].Receipt.Equal(*child.Receipt) {
			t.Fatal("retained result changed")
		}
	}
	a.sync.measureWG.Wait()
	b.sync.measureWG.Wait()
	cycle(a)
	cycle(b)
	v := read(second.ID)
	if v.State != "complete" || v.Directions[0].Receiver == nil {
		t.Fatal("compatible return failed to qualify deferred run", v.Directions)
	}
	if err := s.EnqueuePathRun(ctx, second, "fixture-owner"); err != nil {
		t.Fatal("exact run replay", err)
	}
	cycle(a)
	cycle(b)
	if len(outbox(a)) != 0 || len(outbox(b)) != 0 || !reflect.DeepEqual(read(second.ID).Directions, v.Directions) {
		t.Fatal("replay changed qualified history")
	}
	// Exercise the actual selected Controller request envelope using the
	// independently captured native report, not a fabricated HTTP error.
	large := run("path-recovery-envelope")
	large.Directions[0].Port = pathFixturePort(t, "127.0.0.1")
	enqueue(large)
	prepare()
	a.sync.measureWG.Wait()
	b.sync.measureWG.Wait()
	buffered := map[string]Evidence{}
	for _, n := range []*fixtureNode{a, b} {
		p := outbox(n)
		if len(p) != 1 || p[0].Receipt.PathResult == nil || p[0].Receipt.PathResult.Outcome != "completed" {
			t.Fatal("native report not retained", len(p))
		}
		buffered[n.id] = p[0]
	}
	// One byte below the smaller serialized report makes the real
	// Controller reject both receipts while leaving ordinary poll and
	// inspect requests well within this fixture's configured envelope.
	limit := min(len(buffered[a.id].raw), len(buffered[b.id].raw)) - 1
	if limit < 1024 {
		t.Fatal("native fixture report unexpectedly small", limit)
	}
	stop()
	stop = start(false, fixtureControllerOptions{RequestBytes: limit})
	independent := a.command("path-recovery-envelope-inspect", "inspect", 0)
	if err := s.Enqueue(ctx, independent, independent.Actor); err != nil {
		t.Fatal(err)
	}
	cycle(a)
	cycle(b)
	cycle(a)
	for _, n := range []*fixtureNode{a, b} {
		p := outbox(n)
		if len(p) != 1 || !bytes.Equal(p[0].raw, buffered[n.id].raw) {
			t.Fatal("oversized exact receipt discarded or changed")
		}
	}
	if job, err := s.Job(ctx, independent.ID); err != nil || job.State != "verified" {
		t.Fatal("envelope failure blocked ordinary management", job, err)
	}
	if v := read(large.ID); v.State == "complete" {
		t.Fatal("oversized receipt fabricated completion")
	}
	stop()
	stop = start(false)
	defer stop()
	cycle(a)
	cycle(b)
	if v := read(large.ID); v.State != "complete" || v.Directions[0].Receiver == nil {
		t.Fatal("compatible envelope did not recover exact reports", v.Directions)
	}
	t.Logf("COORDINATED_PATH_ENVELOPE_PASS configured=%d exact_sender=%d exact_receiver=%d retained, management independent, compatible replay", limit, len(buffered[a.id].raw), len(buffered[b.id].raw))

	// Exercise real receiver failures without substituting a fabricated
	// throughput result or letting a foreign listener become our receiver.
	settle := func(r protocol.PathRun, receiverOutcome string) {
		t.Helper()
		b.sync.measureWG.Wait()
		cycle(b)
		cycle(a)
		a.sync.measureWG.Wait()
		cycle(a)
		cycle(b)
		view := read(r.ID)
		if view.State != "partial" || view.Directions[0].Receiver != nil || view.CanCancel {
			t.Fatalf("failed preparation falsely qualified: %+v", view)
		}
		for _, child := range view.Children {
			if child.Receipt == nil {
				t.Fatal("missing failure receipt")
			}
			if child.Command.Path.Role == "sender" && (child.State != "rejected" || child.Receipt.PathResult != nil) {
				t.Fatal("sender admitted after terminal receiver", child.State)
			}
			if child.Command.Path.Role == "receiver" && (child.Receipt.PathResult == nil || child.Receipt.PathResult.Outcome != receiverOutcome || child.Receipt.PathResult.Cleanup != "reaped") {
				t.Fatalf("native receiver failure not retained: %+v", child.Receipt)
			}
		}
	}
	// Port ownership remains native: failure to bind is not permission
	// to stop the already bound unrelated socket.
	foreign, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer foreign.Close()
	conflict := run("path-recovery-port-conflict")
	conflict.Directions[0].Port = uint16(foreign.Addr().(*net.TCPAddr).Port)
	enqueue(conflict)
	cycle(b)
	settle(conflict, "unavailable")
	probe, err := net.DialTimeout("tcp4", foreign.Addr().String(), time.Second)
	if err != nil {
		t.Fatal("unrelated listener disappeared", err)
	}
	probe.Close()
	foreign.Close()
	// A prepared one-off receiver may be consumed by a different source.
	// Its real native report must not qualify as the selected sender.
	unexpected := run("path-recovery-unexpected-source")
	enqueue(unexpected)
	cycle(b)
	readyDeadline := time.Now().Add(5 * time.Second)
	for len(b.sync.pathReadiness()) == 0 {
		if time.Now().After(readyDeadline) {
			t.Fatal("receiver not prepared")
		}
		time.Sleep(10 * time.Millisecond)
	}
	foreignCtx, stopForeign := context.WithTimeout(ctx, 5*time.Second)
	cmd := exec.CommandContext(foreignCtx, "iperf3", "-J", "-c", "127.0.0.1", "-B", "127.0.0.3", "-p", strconv.Itoa(int(unexpected.Directions[0].Port)), "-u", "-t", "3", "-b", "1000000", "-l", "1000")
	raw, err := cmd.Output()
	stopForeign()
	if err != nil || len(raw) == 0 {
		t.Fatal("foreign native client did not complete", err)
	}
	settle(unexpected, "unqualified")
	expired := run("path-recovery-expired")
	expired.WindowSeconds = 2
	expired.Directions[0].DurationSeconds = 1
	enqueue(expired)
	cycle(b)
	settle(expired, "timeout")
	t.Log("COORDINATED_PATH_FAILURE_PASS occupied listener preserved, unexpected source unqualified, expired receiver reaped, no sender admitted, no fabricated throughput")
	t.Log("COORDINATED_PATH_RECOVERY_PASS actual Controller stop/restart and downgrade/return, native traffic completed during management partition, reopened Agent journals, exact lost-ACK replay, independent management and deferred workload")
}
