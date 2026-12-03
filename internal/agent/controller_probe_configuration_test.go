package agent

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"path/filepath"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// Real existing command transport, durable journal, typed spool and
// Controller admission. Targets and credentials are fixture-local.
func testManagedProbeConfigurationMTLS(t *testing.T, ctx context.Context, s *controller.Store, b *fixtureNode) {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	v := probeResource("central-managed-fixture", uint16(l.Addr().(*net.TCPAddr).Port))
	command := func(id, action string, res protocol.Resource, fence int64, revision string) protocol.Command {
		c := probeCommand(id, action, res, fence, revision)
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
			t.Fatalf("job %s: %+v %v wanted %s", id, j, err, state)
		}
		return j
	}
	defer func() { b.reopen(t, ctx) }()
	create := command("central-probe-create", "ensure", v, 0, "")
	enqueue(create)
	cycle() // No control capability before local startup configuration.
	job(create.ID, "queued")
	b.j.ConfigureProbeControl(nil, true, true)
	b.fault.loseReceipt = true
	if err = b.sync.scheduledCycle(ctx); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatal("lost real receipt acknowledgement not observed", err)
	}
	first := job(create.ID, "verified")
	if first.Receipt == nil || first.Receipt.ProbeRevision != first.Command.Fingerprint() {
		t.Fatal("committed config receipt", first)
	}
	requireConfiguration(t, b.j, v.Instance, "managed", first.Receipt.ProbeRevision, true)
	out, err := b.j.Outbox(ctx)
	if err != nil || len(out) != 1 || out[0].Receipt != *first.Receipt {
		t.Fatal("retained exact receipt", out, err)
	}
	b.reopen(t, ctx)
	b.j.ConfigureProbeControl(nil, true, true)
	cycle()
	if got := job(create.ID, "verified"); *got.Receipt != *first.Receipt {
		t.Fatal("lost ACK changed committed config", got)
	}
	out, err = b.j.Outbox(ctx)
	if err != nil || len(out) != 0 {
		t.Fatal("receipt retry not completed", out, err)
	}

	sp, err := OpenTelemetrySpool(ctx, filepath.Join(t.TempDir(), "managed-probe-spool"), b.id, "epoch-a", 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	defer sp.Close()
	no := false
	collector, err := NewTelemetryCollector(b.j, sp, time.Millisecond, time.Second, TelemetrySources{STLLinks: &no})
	if err != nil {
		t.Fatal(err)
	}
	pos, _, _, err := collector.step(ctx, "")
	if err != nil || pos != v.Key() {
		t.Fatal("actual scheduled config not selected", pos, err)
	}
	for len(collector.probes.active) > 0 {
		time.Sleep(time.Millisecond)
		if _, _, _, err = collector.step(ctx, pos); err != nil {
			t.Fatal(err)
		}
		if ctx.Err() != nil {
			t.Fatal(ctx.Err())
		}
	}
	pub, err := sp.publication(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var sample evidence.ProbeEvidence
	if json.Unmarshal(pub.Observation, &sample) != nil || sample.ConfigurationRevision != first.Receipt.ProbeRevision || sample.Outcome != "success" {
		t.Fatal("scheduled native evidence", sample)
	}
	ack, err := b.sync.publishTelemetry(ctx, sp, protocol.TelemetryPosition{})
	if err != nil {
		t.Fatal(err)
	}
	report, err := s.ReadProbe(ctx, b.id, v.Instance, controller.DefaultDiscoveryPolicy())
	if err != nil || !report.Qualified || report.Observation == nil || report.Observation.ConfigurationRevision != first.Receipt.ProbeRevision || report.Reference.PayloadSHA256 != ack.PayloadSHA256 {
		t.Fatal("actual managed probe publication", report, err)
	}

	readHealth := func() controller.ConfiguredProbeHealth {
		t.Helper()
		cycle()
		if err := b.sync.publishProbeCatalog(ctx, b.sync.catalogTicket); err != nil {
			t.Fatal(err)
		}
		v, err := s.ReadConfiguredProbeHealth(ctx, b.id, v.Instance, controller.DefaultDiscoveryPolicy())
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	health := readHealth()
	if health.ConfigurationState != "scheduled" || health.State != "response_observed" || health.RetainedProbe == nil || health.RetainedProbe.Reference.PayloadSHA256 != ack.PayloadSHA256 || health.Management.State != "recent" {
		t.Fatal("exact configured native health", health)
	}

	// A local takeover while partitioned invalidates the delayed remote
	// command. An explicit local return publishes the exact changed revision.
	b.fault.offline = true
	stale := command("central-probe-delayed", "ensure", v, 0, first.Receipt.ProbeRevision)
	enqueue(stale)
	if err = b.sync.scheduledCycle(ctx); err == nil {
		t.Fatal("partition did not interrupt management")
	}
	take := probeReceipt(t, b.j, command("probe-fixture-takeover", "takeover", v, 0, ""), "local", "verified")
	paused := v
	paused.Probe = &protocol.ProbeDefinition{Spec: v.Probe.Spec.Clone(), Interval: "1h", Paused: true}
	edit := probeReceipt(t, b.j, command("probe-fixture-local-pause", "ensure", paused, take.CurrentFence, first.Receipt.ProbeRevision), "local", "verified")
	requireConfiguration(t, b.j, v.Instance, "managed", edit.ProbeRevision, false)
	b.fault.offline = false
	cycle()
	job(stale.ID, "rejected")
	returned := probeReceipt(t, b.j, command("probe-fixture-release", "release", paused, 1, ""), "local", "verified")
	cycle()
	authority, err := s.Authority(ctx, b.id, v.Key())
	if err != nil || authority["fence"] != int64(2) || authority["local_authority"] != false {
		t.Fatal("returned authority", authority, err)
	}
	returnedState, ok := authority["returned_state"].(map[string]any)
	if !ok || returnedState["probe_revision"] != edit.ProbeRevision {
		t.Fatal("returned exact revision is not discoverable", returnedState)
	}
	page, err := s.ListResources(ctx, controller.BrowseQuery{Node: b.id, Engine: "probe"})
	if err != nil || len(page.Items) != 1 || page.Items[0].ReturnedState == nil || page.Items[0].ReturnedState.ProbeRevision != edit.ProbeRevision {
		t.Fatal("management catalog lost returned revision", page, err)
	}
	if health := readHealth(); health.ConfigurationState != "paused" || health.State != "unknown" || health.RetainedProbe != nil {
		t.Fatal("paused definition promoted retained success", health)
	}
	// Resuming the same native spec creates a different exact revision;
	// its earlier successful measurement is historical only.
	resume := command("central-probe-resume", "ensure", v, returned.CurrentFence, edit.ProbeRevision)
	enqueue(resume)
	cycle()
	resumed := job(resume.ID, "verified")
	if health := readHealth(); health.ConfigurationState != "scheduled" || health.State != "unknown" || health.Reason != "measurement_configuration_mismatch" {
		t.Fatal("stale measurement promoted after resume", health)
	}
	remove := command("central-probe-retire", "remove", v, returned.CurrentFence, resumed.Receipt.ProbeRevision)
	enqueue(remove)
	cycle()
	retired := job(remove.ID, "verified")
	if retired.Receipt == nil || retired.Receipt.Observed != "absent" {
		t.Fatal(retired)
	}
	requireConfiguration(t, b.j, v.Instance, "retired", retired.Receipt.ProbeRevision, false)
	after, err := s.ReadProbe(ctx, b.id, v.Instance, controller.DefaultDiscoveryPolicy())
	if err != nil || after.Reference == nil || after.Reference.PayloadSHA256 != ack.PayloadSHA256 || after.Selection.RetainedCount != 1 {
		t.Fatal("retirement erased or changed retained history", after, err)
	}
	if health := readHealth(); health.ConfigurationState != "not_configured" || health.State != "unknown" || health.RetainedProbe != nil {
		t.Fatal("retired probe promoted history", health)
	}
	t.Log("CONFIGURED_PROBE_HEALTH_MTLS_PASS current exact native success, pause, same-spec changed revision, retirement and retained history")
	t.Log("MANAGED_PROBE_MTLS_PASS capability negotiation, exact lost receipt replay after reopen, native typed publication, offline local authority, delayed remote rejection, retirement preserves history")
}
