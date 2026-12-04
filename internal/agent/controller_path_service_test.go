package agent

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// Actual isolated Backhaul TCP service. Reuse an explicitly selected
// verified executable; no installed services, network policy or secrets
// outside this fixture are touched.
func pathBackhaulFixture(t *testing.T, ctx context.Context) (entry string, backend uint16) {
	t.Helper()
	bin := os.Getenv("NODRIX_TEST_PATH_BACKHAUL")
	hash := os.Getenv("NODRIX_TEST_PATH_BACKHAUL_SHA256")
	if !filepath.IsAbs(bin) || !protocol.ValidDigest(hash) {
		t.Fatal("select exact existing Backhaul executable and digest")
	}
	raw, err := os.ReadFile(bin)
	if err != nil || protocol.Digest(raw) != hash {
		t.Fatal("Backhaul executable identity mismatch", err)
	}
	root := t.TempDir()
	ports := map[uint16]bool{}
	port := func(host string) uint16 {
		t.Helper()
		for {
			p := pathFixturePort(t, host)
			if !ports[p] {
				ports[p] = true
				return p
			}
		}
	}
	control, entryPort, backend := port("127.0.0.3"), port("127.0.0.3"), port("127.0.0.2")
	tunnel := fmt.Sprintf("127.0.0.3:%d", control)
	entry = fmt.Sprintf("127.0.0.3:%d", entryPort)
	var secret [32]byte
	if _, err = rand.Read(secret[:]); err != nil {
		t.Fatal(err)
	}
	token := hex.EncodeToString(secret[:])
	op, cancel := context.WithCancel(ctx)
	var done []chan struct{}
	t.Cleanup(func() {
		cancel()
		for _, ch := range done {
			<-ch
		}
		for _, p := range []uint16{control, entryPort, backend} {
			if raw, err := exec.Command("ss", "-H", "-lnt", "sport", "=", fmt.Sprintf(":%d", p)).Output(); err != nil || len(raw) > 0 {
				t.Errorf("fixture listener cleanup port=%d err=%v", p, err)
			}
		}
	})
	start := func(role, extra string) {
		t.Helper()
		cfg := filepath.Join(root, role+".toml")
		text := fmt.Sprintf("[%s]\ntransport = \"tcp\"\ntoken = %q\nskip_optz = true\nlog_level = \"error\"\npprof = false\nsniffer = false\nweb_port = 0\n%s", role, token, extra)
		if err := os.WriteFile(cfg, []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
		started := make(chan error, 1)
		stopped := make(chan struct{})
		done = append(done, stopped)
		go func() {
			defer close(stopped)
			runtime.LockOSThread()
			defer runtime.UnlockOSThread()
			cmd := exec.CommandContext(op, bin, "-c", cfg)
			cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
			err := cmd.Start()
			started <- err
			if err == nil {
				_ = cmd.Wait()
			}
		}()
		if err := <-started; err != nil {
			t.Fatal("Backhaul start", role, err)
		}
	}
	start("server", fmt.Sprintf("bind_addr = %q\nports = [%q]\n", tunnel, fmt.Sprintf("%s=127.0.0.2:%d", entry, backend)))
	start("client", fmt.Sprintf("remote_addr = %q\n", tunnel))
	deadline := time.Now().Add(10 * time.Second)
	for {
		for _, ch := range done {
			select {
			case <-ch:
				t.Fatal("Backhaul fixture exited before readiness")
			default:
			}
		}
		l, le := exec.CommandContext(ctx, "ss", "-H", "-lnt").Output()
		s, se := exec.CommandContext(ctx, "ss", "-H", "-nt", "state", "established").Output()
		if le == nil && se == nil && strings.Contains(string(l), tunnel) && strings.Contains(string(l), entry) && strings.Contains(string(s), tunnel) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("Backhaul native readiness unavailable")
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Logf("BACKHAUL_FIXTURE_READY binary=%s entry=%s backend=127.0.0.2:%d", hash, entry, backend)
	return
}

func testCoordinatedServiceMTLS(t *testing.T, ctx context.Context, s *controller.Store, a, b *fixtureNode, serverCert tls.Certificate, caDER []byte) {
	t.Helper()
	defer a.sync.stopMeasurements()
	defer b.sync.stopMeasurements()
	entry, port := pathBackhaulFixture(t, ctx)
	a.sync.c.Parallelism, b.sync.c.Parallelism = 1, 1
	rate, block := uint64(1000000), uint32(1000)
	origin := protocol.PathEndpoint{Node: a.id, Address: "127.0.0.4", Interface: "lo"}
	backend := protocol.PathEndpoint{Node: b.id, Address: "127.0.0.2", Interface: "lo"}
	directions := []protocol.PathDirection{
		{Direction: "a_to_b", Sender: origin, Receiver: backend, Port: port, Protocol: "tcp", DurationSeconds: 2, Streams: 2, Bitrate: &rate, PayloadBytes: &block, Service: &protocol.PathService{Entry: entry, ConnectorRole: "sender"}},
		{Direction: "b_to_a", Sender: backend, Receiver: origin, Port: port, Protocol: "tcp", DurationSeconds: 2, Streams: 1, Bitrate: &rate, PayloadBytes: &block, Service: &protocol.PathService{Entry: entry, ConnectorRole: "receiver"}},
	}
	run := protocol.PathRun{ID: "coordinated-translated-service", PlanID: "actual-backhaul-no-stl", Revision: 1, WindowSeconds: 30, Directions: directions}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	cycle := func(n *fixtureNode) { t.Helper(); must(n.sync.cycle(ctx)) }
	read := func(id string) controller.PathRunView { t.Helper(); v, err := s.PathRun(ctx, id); must(err); return v }
	wait := func(label string, fn func() bool) {
		t.Helper()
		deadline := time.Now().Add(12 * time.Second)
		for !fn() {
			if ctx.Err() != nil || time.Now().After(deadline) {
				t.Fatal(label)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	must(s.EnqueuePathRun(ctx, run, "fixture-owner"))
	// A peer supporting only direct path work must not receive a service
	// child. Connector admission remains behind exact listener readiness.
	old, err := s.Poll(ctx, b.id, protocol.PollRequest{Version: protocol.Version, Node: b.id, Epoch: "epoch-a", ConfiguredAdapters: []string{"address"}, PathWorkload: true})
	must(err)
	if len(old.Commands) != 0 {
		t.Fatal("unnegotiated service dispatch")
	}
	cycle(a)
	for _, child := range read(run.ID).Children {
		if child.State != "queued" {
			t.Fatal("connector before listener", child.State)
		}
	}
	cycle(b)
	wait("both backend roles prepared", func() bool { return len(b.sync.pathReadiness()) == 2 })
	listeners, err := exec.CommandContext(ctx, "ss", "-H", "-lnt", "sport", "=", fmt.Sprintf(":%d", port)).Output()
	must(err)
	if len(strings.Split(strings.TrimSpace(string(listeners)), "\n")) != 1 || !strings.Contains(strings.ReplaceAll(string(listeners), "%lo", ""), fmt.Sprintf("127.0.0.2:%d", port)) {
		t.Fatal("one shared backend listener required", string(listeners))
	}
	// Three incomplete local fixture headers occupy exactly the selected
	// three unclaimed backend stream identities. No resource exhaustion
	// or host-limit change: verify management on the affected Agent, then
	// actual Backhaul connectors displace only the unclassified sockets.
	var pending []net.Conn
	openPending := func() net.Conn {
		t.Helper()
		conn, err := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.2:%d", port), time.Second)
		must(err)
		t.Cleanup(func() { conn.Close() })
		_, err = conn.Write([]byte("{"))
		must(err)
		return conn
	}
	closedPending := func(conn net.Conn) {
		t.Helper()
		must(conn.SetReadDeadline(time.Now().Add(3 * time.Second)))
		var one [1]byte
		n, err := conn.Read(one[:])
		if n != 0 || err == nil {
			t.Fatal("incomplete connection retained or admitted", n, err)
		}
		if e, ok := err.(net.Error); ok && e.Timeout() {
			t.Fatal("incomplete connection was not reclaimed", err)
		}
		conn.Close()
	}
	for range 3 {
		pending = append(pending, openPending())
	}
	wait("three actual incomplete backend connections", func() bool {
		raw, err := exec.CommandContext(ctx, "ss", "-H", "-nt", "state", "established", "sport", "=", fmt.Sprintf(":%d", port)).Output()
		return err == nil && len(strings.Split(strings.TrimSpace(string(raw)), "\n")) == 3
	})
	backendInspect := b.command("service-pending-backend-inspect", "inspect", 0)
	must(s.Enqueue(ctx, backendInspect, backendInspect.Actor))
	cycle(b)
	backendJob, err := s.Job(ctx, backendInspect.ID)
	must(err)
	if backendJob.State != "verified" || len(b.sync.pathReadiness()) != 2 {
		t.Fatal("backend management or directional readiness blocked by pending headers", backendJob.State)
	}
	t.Log("COORDINATED_SERVICE_PENDING_MANAGEMENT_PASS same backend Agent, both directional readiness records retained")
	wait("both connectors admitted", func() bool {
		cycle(b)
		cycle(a)
		a.sync.measureMu.Lock()
		defer a.sync.measureMu.Unlock()
		return len(a.sync.measurements) == 2
	})
	for _, conn := range pending {
		closedPending(conn)
	}
	t.Log("COORDINATED_SERVICE_PRESSURE_RECLAIM_PASS three bounded incomplete fixture sockets closed; actual Backhaul connectors admitted")
	c := a.command("service-independent-inspect", "inspect", 0)
	must(s.Enqueue(ctx, c, c.Actor))
	cycle(a)
	j, err := s.Job(ctx, c.ID)
	must(err)
	if j.State != "verified" {
		t.Fatal("independent management blocked", j.State)
	}
	a.sync.measureWG.Wait()
	b.sync.measureWG.Wait()
	before, err := a.j.Outbox(ctx)
	must(err)
	if len(before) != 2 {
		t.Fatal("missing exact outbox", len(before))
	}
	if bin := os.Getenv("NODRIX_TEST_PATH_DIRECT_CONTROLLER"); bin != "" {
		// A real direct-only Controller decodes unknown service fields away.
		// The new wire action must still prevent accidental direct traffic.
		current := a.sync.c.URL
		url, stop := startFixtureController(t, ctx, os.Getenv("NODRIX_TEST_PG_DSN"), bin, os.Getenv("NODRIX_TEST_PATH_DIRECT_CONTROLLER_SHA256"), serverCert, caDER)
		defer stop()
		bPending, err := b.j.Outbox(ctx)
		must(err)
		if len(bPending) != 2 {
			t.Fatal("missing backend receipts", len(bPending))
		}
		deferred := run
		deferred.ID = "translated-service-deferred-on-direct-controller"
		must(s.EnqueuePathRun(ctx, deferred, "fixture-owner"))
		ordinary := a.command("service-downgrade-independent-inspect", "inspect", 0)
		must(s.Enqueue(ctx, ordinary, ordinary.Actor))
		for _, n := range []*fixtureNode{a, b} {
			n.sync.client.CloseIdleConnections()
			n.sync.c.URL = url
			cycle(n)
			if !n.sync.peerPathWorkload || n.sync.peerPathService {
				t.Fatal("incorrect direct-only capabilities")
			}
			n.sync.measureMu.Lock()
			active := len(n.sync.measurements)
			n.sync.measureMu.Unlock()
			if active != 0 {
				t.Fatal("legacy Controller launched service traffic", active)
			}
		}
		after, err := a.j.Outbox(ctx)
		must(err)
		if !reflect.DeepEqual(before, after) {
			t.Fatal("legacy Controller changed retained origin evidence")
		}
		after, err = b.j.Outbox(ctx)
		must(err)
		if !reflect.DeepEqual(bPending, after) {
			t.Fatal("legacy Controller changed retained backend evidence")
		}
		j, err := s.Job(ctx, ordinary.ID)
		must(err)
		if j.State != "verified" {
			t.Fatal("ordinary management did not complete", j.State)
		}
		if raw, err := exec.Command("ss", "-H", "-lnt", "sport", "=", fmt.Sprintf(":%d", port)).Output(); err != nil || len(raw) > 0 {
			t.Fatal("legacy Controller started backend listener", string(raw), err)
		}
		stop()
		for _, n := range []*fixtureNode{a, b} {
			n.sync.client.CloseIdleConnections()
			n.sync.c.URL = current
		}
		// Cancel the unadmitted intent on the compatible writer without
		// disturbing the completed exact reports awaiting lost-ACK replay.
		_, err = s.CancelPathRun(ctx, deferred.ID)
		must(err)
		t.Log("COORDINATED_SERVICE_DIRECT_ONLY_DEFERRAL_PASS retained exact reports and no downgraded traffic; independent management")
	}
	a.fault.loseReceipt = true
	if err = a.sync.cycle(ctx); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatal("expected lost ACK", err)
	}
	after, err := a.j.Outbox(ctx)
	must(err)
	if !reflect.DeepEqual(before, after) {
		t.Fatal("lost ACK changed service outbox")
	}
	cycle(a)
	cycle(b)
	v := read(run.ID)
	if v.State != "complete" {
		t.Fatalf("service run failed: %+v children=%+v", v.Directions, v.Children)
	}
	for _, d := range v.Directions {
		if d.Receiver == nil || d.State != "observed" || d.Receiver.Service == nil || d.Receiver.GoodputBPS <= 0 || d.Reason != "correlated_service_receiver" {
			t.Fatal("service receiver not qualified", d)
		}
		t.Logf("COORDINATED_SERVICE_RESULT direction=%s bytes=%d goodput=%f sha=%s", d.Direction, d.Receiver.Bytes, d.Receiver.GoodputBPS, d.Receiver.ReportSHA256)
	}
	for _, d := range directions {
		var send, recv controller.PathRunChild
		for _, ch := range v.Children {
			if ch.Command.Path.Direction.Direction == d.Direction {
				if ch.Command.Path.Role == "sender" {
					send = ch
				} else {
					recv = ch
				}
			}
		}
		sa, ra := *send.Receipt.PathResult, *recv.Receipt.PathResult
		if sa.Cleanup != "closed" || ra.Cleanup != "closed" {
			t.Fatal("service cleanup")
		}
		var sr, rr protocol.PathServiceReport
		must(json.Unmarshal(sa.Report, &sr))
		must(json.Unmarshal(ra.Report, &rr))
		if len(sr.Streams) != int(d.Streams) || len(rr.Streams) != int(d.Streams) {
			t.Fatal("missing actual streams")
		}
		for i := range sr.Streams {
			x, y := sr.Streams[i], rr.Streams[i]
			if x.Receiver != y.Receiver || x.Local == y.Remote || x.Remote == y.Local {
				t.Fatal("actual translated endpoint and digest evidence required", x, y)
			}
			t.Logf("SERVICE_STREAM direction=%s stream=%d sender=%s->%s receiver=%s<-%s bytes=%d digest=%s", d.Direction, i, x.Local, x.Remote, y.Local, y.Remote, y.Receiver.Bytes, y.Receiver.SHA256)
		}
		// Same run and socket observations are not enough if independent
		// receiver payload proof differs, even with a new report digest.
		sr.Streams[0].Receiver.SHA256 = protocol.Digest([]byte("different payload"))
		sa.Report, _ = json.Marshal(sr)
		sa.ReportSHA256 = protocol.Digest(sa.Report)
		if _, err = evidence.CorrelatePathReports(send.Command, recv.Command, sa, ra); err == nil {
			t.Fatal("mismatched payload qualified")
		}
	}
	if raw, err := exec.Command("ss", "-H", "-lnt", "sport", "=", fmt.Sprintf(":%d", port)).Output(); err != nil || len(raw) > 0 {
		t.Fatal("shared listener retained after completion", string(raw), err)
	}
	// Cancel one prepared listener whose payload role is sender; neither
	// reverse connector nor service traffic may be admitted afterwards.
	stopped := run
	stopped.ID = "coordinated-service-cancel"
	stopped.Directions = []protocol.PathDirection{directions[1]}
	must(s.EnqueuePathRun(ctx, stopped, "fixture-owner"))
	cycle(b)
	wait("reverse listener prepared", func() bool { return len(b.sync.pathReadiness()) == 1 })
	cancelPending := openPending()
	_, err = s.CancelPathRun(ctx, stopped.ID)
	must(err)
	cycle(b)
	cycle(a)
	a.sync.measureWG.Wait()
	b.sync.measureWG.Wait()
	closedPending(cancelPending)
	cycle(a)
	cycle(b)
	for _, ch := range read(stopped.ID).Children {
		if ch.Command.Path.IsConnector() {
			if ch.State != "rejected" || ch.Receipt.PathResult != nil {
				t.Fatal("canceled reverse connector launched")
			}
		} else if ch.Receipt == nil || ch.Receipt.PathResult == nil || ch.Receipt.PathResult.Cleanup != "closed" || ch.Receipt.PathResult.Outcome != "canceled" {
			t.Fatal("prepared listener not canceled", ch.Receipt)
		}
	}
	if raw, err := exec.Command("ss", "-H", "-lnt", "sport", "=", fmt.Sprintf(":%d", port)).Output(); err != nil || len(raw) > 0 {
		t.Fatal("canceled listener retained", string(raw), err)
	}
	// Recurring admission uses the same pair and nominal reservation, not a
	// service-specific queue or duplicate traffic counter.
	template := run
	template.ID = ""
	budget := uint64(750000)
	schedule := controller.PathSchedule{ID: "translated-service-schedule", Interval: time.Hour, Run: template, MaxOfferedBytesPerRun: &budget, TotalOfferedBytes: &budget}
	status, err := s.TickPathSchedule(ctx, schedule)
	must(err)
	if status.AdmittedRunID == "" || status.ReservedOfferedBytes != "750000" {
		t.Fatal("translated schedule reservation", status)
	}
	scheduledID := status.AdmittedRunID
	wait("scheduled service completion", func() bool {
		cycle(b)
		cycle(a)
		return read(scheduledID).State == "complete"
	})
	schedule.Paused = true
	status, err = s.ReadPathScheduleStatus(ctx, schedule)
	must(err)
	if status.State != "paused" || status.LastRunID != scheduledID || status.ReservedOfferedBytes != "750000" {
		t.Fatal("translated schedule retained status", status)
	}
	status, err = s.TickPathSchedule(ctx, schedule)
	must(err)
	if status.AdmittedRunID != "" || status.State != "paused" {
		t.Fatal("paused service admitted", status)
	}
	t.Logf("COORDINATED_SERVICE_SCHEDULE_PASS run=%s reserved=750000", scheduledID)
	t.Log("COORDINATED_PATH_SERVICE_PASS real Backhaul TCP entry/backend translation, same listener reciprocal roles, multiple streams, independent payload correlation, negotiated dispatch, management, lost ACK and cancellation")
}
