package engine_test

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"net"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
)

func serviceFixture(t *testing.T) (protocol.PathRun, net.Listener) {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.2:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	port := uint16(l.Addr().(*net.TCPAddr).Port)
	a := protocol.PathEndpoint{Node: "origin", Address: "127.0.0.1"}
	b := protocol.PathEndpoint{Node: "backend", Address: "127.0.0.2"}
	rate, block := uint64(2000000), uint32(131072)
	run := protocol.PathRun{ID: "service-boundary", PlanID: "fixture", Revision: 1, WindowSeconds: 8, Directions: []protocol.PathDirection{
		{Direction: "a_to_b", Sender: a, Receiver: b, Port: port, Protocol: "tcp", DurationSeconds: 1, Streams: 1, Bitrate: &rate, PayloadBytes: &block, Service: &protocol.PathService{Entry: l.Addr().String(), ConnectorRole: "sender"}},
		{Direction: "b_to_a", Sender: b, Receiver: a, Port: port, Protocol: "tcp", DurationSeconds: 1, Streams: 1, Bitrate: &rate, PayloadBytes: &block, Service: &protocol.PathService{Entry: l.Addr().String(), ConnectorRole: "receiver"}},
	}}
	return run, l
}
func serviceTask(run protocol.PathRun, index int, role string) protocol.PathTask {
	return protocol.PathTask{RunID: run.ID, RunSHA256: run.Fingerprint(), PlanID: run.PlanID, Revision: run.Revision, WindowSeconds: run.WindowSeconds, Direction: run.Directions[index], Role: role}
}
func serviceCommand(t protocol.PathTask) protocol.Command {
	return protocol.Command{Version: protocol.Version, ID: t.OperationID(), Node: t.Endpoint().Node, Epoch: "fixture", Actor: "owner", Action: t.Action(), Path: &t}
}

type serviceRole struct {
	token string
	done  <-chan protocol.PathAttempt
}

func prepareService(t *testing.T, ctx context.Context, r engine.PathRunner, task protocol.PathTask) serviceRole {
	t.Helper()
	ready := make(chan string, 1)
	done := make(chan protocol.PathAttempt, 1)
	go func() {
		done <- r.Run(ctx, task, "", func(token string) {
			if token != "" {
				ready <- token
			}
		})
	}()
	select {
	case token := <-ready:
		return serviceRole{token, done}
	case a := <-done:
		t.Fatalf("listener not ready: %+v", a)
	case <-ctx.Done():
		t.Fatal("listener deadline")
	}
	return serviceRole{}
}
func awaitService(t *testing.T, ctx context.Context, r serviceRole) protocol.PathAttempt {
	t.Helper()
	select {
	case a := <-r.done:
		return a
	case <-ctx.Done():
		t.Fatal("service role did not close")
	}
	return protocol.PathAttempt{}
}
func TestServiceSharedListenerIsolation(t *testing.T) {
	run, foreign := serviceFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	runner := (engine.PathRunner{}).WithServiceListeners()
	first, second := serviceTask(run, 0, "receiver"), serviceTask(run, 1, "sender")
	if result := runner.Run(ctx, first, "", nil); result.Outcome != "unavailable" || result.Cleanup != "not_started" {
		t.Fatalf("foreign listener adopted: %+v", result)
	}
	if err := foreign.Close(); err != nil {
		t.Fatal(err)
	}
	firstCtx, stopFirst := context.WithCancel(ctx)
	defer stopFirst()
	f := prepareService(t, firstCtx, runner, first)
	s := prepareService(t, ctx, runner, second)
	other := run
	other.ID = "different-owned-run"
	if result := runner.Run(ctx, serviceTask(other, 0, "receiver"), "", nil); result.Cleanup != "not_started" || result.Reason != "service_backend_listener_unavailable" {
		t.Fatalf("different run adopted listener: %+v", result)
	}
	// A stale/foreign token cannot consume a current registered stream.
	conn, err := net.Dial("tcp4", run.Directions[0].Service.Entry)
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.SetDeadline(time.Now().Add(time.Second))
	if err = json.NewEncoder(conn).Encode(second.ServiceHeader(protocol.Digest([]byte("stale")), 0)); err != nil {
		t.Fatal(err)
	}
	var one [1]byte
	if n, err := conn.Read(one[:]); n != 0 || err == nil {
		t.Fatal("foreign token was admitted", n, err)
	}
	_ = conn.Close()
	stopFirst()
	got := awaitService(t, ctx, f)
	if got.Outcome != "canceled" || got.Cleanup != "closed" {
		t.Fatal("first scope not cleaned", got)
	}
	// Its sibling still owns the common backend and can complete actual
	// reverse payload larger than the internal working buffer.
	connector := serviceTask(run, 1, "receiver")
	ca := runner.Run(ctx, connector, s.token, nil)
	sa := awaitService(t, ctx, s)
	m, err := evidence.CorrelatePathReports(serviceCommand(second), serviceCommand(connector), sa, ca)
	if err != nil || m.Bytes != 250000 || m.ServiceProfile == nil || m.ServiceProfile.BlockBytes != 131072 {
		t.Fatalf("remaining sibling unqualified: %v / %s %s bytes=%d", err, sa.Reason, ca.Reason, m.Bytes)
	}
	l, err := net.Listen("tcp4", run.Directions[0].Service.Entry)
	if err != nil {
		t.Fatal("shared listener retained", err)
	}
	_ = l.Close()
}
func TestServicePartialFrameRetained(t *testing.T) {
	run, foreign := serviceFixture(t)
	_ = foreign.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	task := serviceTask(run, 0, "receiver")
	r := prepareService(t, ctx, engine.PathRunner{}, task)
	conn, err := net.Dial("tcp4", task.Direction.Service.Entry)
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.SetDeadline(time.Now().Add(time.Second))
	header := task.ServiceHeader(r.token, 0)
	if err = json.NewEncoder(conn).Encode(header); err != nil {
		t.Fatal(err)
	}
	var ack protocol.PathServiceHeader
	if err = json.NewDecoder(bufio.NewReader(conn)).Decode(&ack); err != nil || ack != header {
		t.Fatal("exact header ack", err)
	}
	var size [4]byte
	binary.BigEndian.PutUint32(size[:], 4096)
	payload := []byte("incomplete fixture payload")
	if _, err = conn.Write(size[:]); err != nil {
		t.Fatal(err)
	}
	if _, err = conn.Write(payload); err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()
	got := awaitService(t, ctx, r)
	if got.Outcome != "unqualified" || got.Cleanup != "closed" || got.Reason != "service_payload_receive_failed" {
		t.Fatalf("partial attempt not retained: %+v", got)
	}
	if err = got.Validate(task); err != nil {
		t.Fatal(err)
	}
	var report protocol.PathServiceReport
	if err = json.Unmarshal(got.Report, &report); err != nil || len(report.Streams) != 1 {
		t.Fatal("partial report", err)
	}
	s := report.Streams[0]
	if s.PartialLocalBytes == nil || *s.PartialLocalBytes != uint64(len(payload)) || s.PartialLocalSHA256 != protocol.Digest(payload) || s.Failure != got.Reason {
		t.Fatal("exact partial local payload missing", s)
	}
	if _, err = evidence.DecodePathReport(task, "fixture", got); err == nil {
		t.Fatal("partial bytes qualified as complete")
	}
}

func TestServiceAdmissionCancelActivePayload(t *testing.T) {
	run, foreign := serviceFixture(t)
	_ = foreign.Close()
	run.Directions = run.Directions[:1]
	run.Directions[0].Streams = 2
	ctx, stop := context.WithTimeout(context.Background(), 8*time.Second)
	defer stop()
	op, cancel := context.WithCancel(ctx)
	defer cancel()
	task := serviceTask(run, 0, "receiver")
	role := prepareService(t, op, engine.PathRunner{}, task)
	active, err := net.Dial("tcp4", task.Direction.Service.Entry)
	if err != nil {
		t.Fatal(err)
	}
	defer active.Close()
	_ = active.SetDeadline(time.Now().Add(3 * time.Second))
	header := task.ServiceHeader(role.token, 0)
	if err := json.NewEncoder(active).Encode(header); err != nil {
		t.Fatal(err)
	}
	var ack protocol.PathServiceHeader
	if err := json.NewDecoder(bufio.NewReader(active)).Decode(&ack); err != nil || ack != header {
		t.Fatal("active exact stream not admitted", err)
	}
	// One stream is actively awaiting its payload, the other has not
	// supplied a complete header. Neither may retain a socket after cancel.
	pending, err := net.Dial("tcp4", task.Direction.Service.Entry)
	if err != nil {
		t.Fatal(err)
	}
	defer pending.Close()
	if _, err = pending.Write([]byte("{")); err != nil {
		t.Fatal(err)
	}
	cancel()
	got := awaitService(t, ctx, role)
	if got.Outcome != "canceled" || got.Cleanup != "closed" {
		t.Fatal("canceled active service not cleaned", got)
	}
	var report protocol.PathServiceReport
	if err := json.Unmarshal(got.Report, &report); err != nil || len(report.Streams) != 1 || report.Streams[0].Failure != "service_payload_receive_failed" || report.Streams[0].PartialLocalBytes == nil {
		t.Fatal("admitted incomplete stream not retained", err, report)
	}
	if err := got.Validate(task); err != nil {
		t.Fatal("invalid canceled receipt", err)
	}
	if _, err := evidence.DecodePathReport(task, "fixture", got); err == nil {
		t.Fatal("canceled payload qualified")
	}
	for _, conn := range []net.Conn{active, pending} {
		_ = conn.SetReadDeadline(time.Now().Add(time.Second))
		var one [1]byte
		if n, err := conn.Read(one[:]); n != 0 || err == nil {
			t.Fatal("canceled service socket retained", n, err)
		} else if e, ok := err.(net.Error); ok && e.Timeout() {
			t.Fatal("canceled service socket did not close", err)
		}
	}
	l, err := net.Listen("tcp4", task.Direction.Service.Entry)
	if err != nil {
		t.Fatal("listener retained after cancellation", err)
	}
	_ = l.Close()
}
