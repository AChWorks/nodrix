package agent

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/protocol"
)

func testExplicitMeasurementMTLS(t *testing.T, ctx context.Context, s *controller.Store, b *fixtureNode) {
	t.Helper()
	b.j.ConfigureProbeControl(nil, true, false)
	defer b.reopen(t, ctx)
	defer b.sync.stopMeasurements()
	udp, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	v := probeResource("explicit-fixture", uint16(udp.LocalAddr().(*net.UDPAddr).Port))
	v.Probe.Spec.Kind = "udp_echo"
	v.Probe.Paused = true
	cmdFor := func(id, action string, revision string) protocol.Command {
		c := probeCommand(id, action, v, 0, revision)
		c.Node = b.id
		return c
	}
	enqueue := func(c protocol.Command) {
		t.Helper()
		if err := s.Enqueue(ctx, c, "fixture-owner"); err != nil {
			t.Fatal(err)
		}
	}
	cycle := func() {
		t.Helper()
		if err := b.sync.scheduledCycle(ctx); err != nil {
			t.Fatal(err)
		}
	}
	job := func(id, state string) controller.Job {
		t.Helper()
		j, err := s.Job(ctx, id)
		if err != nil || j.State != state {
			t.Fatal("job", id, state, j, err)
		}
		return j
	}
	setup := cmdFor("explicit-mtls-setup", "ensure", "")
	enqueue(setup)
	cycle()
	revision := job(setup.ID, "verified").Receipt.ProbeRevision
	run := cmdFor("explicit-mtls-run", "measure", revision)
	enqueue(run)
	cycle()
	udp.SetReadDeadline(time.Now().Add(3 * time.Second))
	packet := make([]byte, 64)
	if _, _, err = udp.ReadFrom(packet); err != nil {
		t.Fatal("native explicit run", err)
	}
	job(run.ID, "dispatched")
	// A different native management job must complete while the UDP
	// probe is blocked waiting for its real response.
	native := b.command("explicit-independent-inspect", "inspect", 0)
	enqueue(native)
	cycle()
	job(native.ID, "verified")
	canceled, err := s.CancelMeasurement(ctx, run.ID)
	if err != nil || !canceled.CancelRequested || canceled.State != "dispatched" || canceled.Receipt != nil {
		t.Fatal("cancel intent", canceled, err)
	}
	cycle()
	b.sync.measureWG.Wait()
	b.fault.loseReceipt = true
	if err = b.sync.scheduledCycle(ctx); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatal("expected lost actual result receipt", err)
	}
	completed := job(run.ID, "verified")
	if completed.Receipt == nil || completed.Receipt.ProbeResult == nil || completed.Receipt.ProbeResult.Outcome != "canceled" || completed.Receipt.ProbeRevision != revision {
		t.Fatal("native canceled result", completed)
	}
	cycle()
	again := job(run.ID, "verified")
	if !again.Receipt.Equal(*completed.Receipt) {
		t.Fatal("exact receipt replay differed", again)
	}
	// Before dispatch, cancellation must never create network traffic.
	before := cmdFor("explicit-mtls-before", "measure", revision)
	enqueue(before)
	if _, err = s.CancelMeasurement(ctx, before.ID); err != nil {
		t.Fatal(err)
	}
	cycle()
	b.sync.measureWG.Wait()
	cycle()
	terminal := job(before.ID, "rejected")
	if terminal.Receipt == nil || terminal.Receipt.ProbeResult != nil || !terminal.CancelRequested {
		t.Fatal("pre-dispatch cancellation", terminal)
	}
	udp.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	if _, _, err = udp.ReadFrom(packet); err == nil {
		t.Fatal("pre-dispatch cancel still sent traffic")
	}
	// Retirement or paused schedule did not erase result or mutate intent.
	current, err := s.Authority(ctx, b.id, v.Key())
	if err != nil {
		t.Fatal(err)
	}
	desired := current["central_desired"].(map[string]any)
	if desired["probe_revision"] != revision || desired["operation_id"] != setup.ID {
		t.Fatal("measurement mutated desired state", current)
	}
	t.Log("EXPLICIT_MEASUREMENT_MTLS_PASS actual asynchronous UDP acquisition, independent management, cancellation, lost ACK replay, pre-dispatch cancellation, unchanged desired state")
}
