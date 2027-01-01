package agent

import (
	"bytes"
	"context"
	"encoding/base64"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
)

func testGREFouNegotiation(t *testing.T, ctx context.Context, s *controller.Store, n *fixtureNode) {
	t.Helper()
	a := &fakeEngine{state: map[string]bool{}}
	n.registry["stl"] = a
	n.reopen(t, ctx)
	legacy, _ := recoveryResources()
	fou := legacy
	config := *legacy.Link
	config.Backend, config.UDPPort = protocol.STLModeGREFou, 55347
	fou.Link = &config
	enqueue := func(id, action string, v protocol.Resource) protocol.Command {
		t.Helper()
		c := cmd(id, action, v, 0)
		c.Node = n.id
		if err := s.Enqueue(ctx, c, c.Actor); err != nil {
			t.Fatal(err)
		}
		job, err := s.Job(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		return job.Command
	}
	first := enqueue("fou-head", "ensure", fou)
	second := enqueue("fou-successor", "inspect", fou)
	sibling := enqueue("fou-independent", "ensure", n.spec)
	report := protocol.PollRequest{Version: protocol.Version, Node: n.id, Epoch: "epoch-a", ConfiguredAdapters: []string{"stl", "address"}}
	p, err := s.Poll(ctx, n.id, report)
	if err != nil || len(p.Commands) != 1 || p.Commands[0].ID != sibling.ID {
		t.Fatal("old Agent did not defer extended mode", p, err)
	}
	for _, c := range []protocol.Command{first, second} {
		j, e := s.Job(ctx, c.ID)
		if e != nil || j.State != "queued" || j.Command.Fingerprint() != c.Fingerprint() {
			t.Fatal("deferred job altered", j, e)
		}
	}
	for i, c := range []protocol.Command{first, second, sibling} {
		if err = n.sync.cycle(ctx); err != nil {
			t.Fatal(err)
		}
		job, e := s.Job(ctx, c.ID)
		if e != nil || job.State != "verified" || job.Receipt == nil || !job.Receipt.Match(c) || a.count != 1 || n.adapter.count != 1 {
			t.Fatal(i, job, e, a.count, n.adapter.count)
		}
	}
	assertSQLiteVersion(t, n.j.db, journalCurrent)
	// An earlier unsupported extended command cannot disappear from a
	// resource queue when another feature filter excludes it.
	measure := enqueue("fou-measure-block", "measure", fou)
	successor := enqueue("fou-inspect-block", "inspect", legacy)
	sibling = enqueue("fou-sibling-inspect", "inspect", n.spec)
	p, err = s.Poll(ctx, n.id, report)
	if err != nil || len(p.Commands) != 1 || p.Commands[0].ID != sibling.ID {
		t.Fatal("unsupported earlier command overtaken", p, err)
	}
	for _, c := range []protocol.Command{measure, successor} {
		job, e := s.Job(ctx, c.ID)
		if e != nil || job.State != "queued" {
			t.Fatal("queue identity changed", job, e)
		}
	}
}

func testFRPNegotiation(t *testing.T, ctx context.Context, s *controller.Store, n *fixtureNode) {
	t.Helper()
	a := &frpFixtureAdapter{routeFixtureEngine{state: map[string]bool{}}}
	n.registry["frp"] = a
	n.reopen(t, ctx)
	v := frpServerResource("frp-managed", "127.0.0.1:7000", "127.0.0.2", protocol.FRPPortRange{Start: 8000, End: 65535})
	v.FRP.Server.Options = protocol.FRPServerOptions{QUICBindPort: 7000, KCPBindPort: 7001, TCPMux: new(false)}
	enqueue := func(id, action string, r protocol.Resource) protocol.Command {
		t.Helper()
		c := cmd(id, action, r, 0)
		c.Node = n.id
		if err := s.Enqueue(ctx, c, c.Actor); err != nil {
			t.Fatal(err)
		}
		job, err := s.Job(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		return job.Command
	}
	first := enqueue("frp-head", "ensure", v)
	second := enqueue("frp-next", "inspect", v)
	sibling := enqueue("frp-independent", "ensure", n.spec)
	report := protocol.PollRequest{Version: protocol.Version, Node: n.id, Epoch: "epoch-a", ConfiguredAdapters: []string{"frp", "address"}, ResourceFeatures: []string{protocol.ResourceFeatureGREFou}}
	p, err := s.Poll(ctx, n.id, report)
	if err != nil || len(p.Commands) != 1 || p.Commands[0].ID != sibling.ID {
		t.Fatal("old agent FRP queue boundary", p, err)
	}
	// A peer that knows the base FRP codec still cannot run this
	// command or bypass it with a later inspection of the same resource.
	old := report
	old.ResourceFeatures = []string{protocol.ResourceFeatureFRP, protocol.ResourceFeatureFRPRegistration}
	p, err = s.Poll(ctx, n.id, old)
	if first.Version != protocol.CommandFRPOptionsVersion || err != nil || len(p.Commands) != 1 || p.Commands[0].ID != sibling.ID {
		t.Fatal("FRP options queue boundary", p, err)
	}
	for _, c := range []protocol.Command{first, second} {
		job, e := s.Job(ctx, c.ID)
		if e != nil || job.State != "queued" || job.Command.Fingerprint() != c.Fingerprint() {
			t.Fatal("FRP queue changed", job, e)
		}
	}
	for _, c := range []protocol.Command{first, second, sibling} {
		if err = n.sync.cycle(ctx); err != nil {
			t.Fatal(err)
		}
		job, e := s.Job(ctx, c.ID)
		if e != nil || job.State != "verified" || job.Receipt == nil || !job.Receipt.Match(c) || a.count != 1 || n.adapter.count != 1 {
			t.Fatal("FRP negotiated receipt", job, e)
		}
	}
	assertSQLiteVersion(t, n.j.db, journalCurrent)
	sample, err := n.j.ObserveManagedFRP(ctx, v)
	if err != nil || sample.Reading == nil || sample.Fence == nil || sample.SpecSHA256 == "" {
		t.Fatal("FRP local evidence", sample, err)
	}
	sample.SourceAnchor = *n.j.sourceAnchor.Load()
	sample.RuntimeOrder = protocol.RuntimeOrder{Series: "frp-fixture", Sequence: 1}
	sp, err := OpenTelemetrySpool(ctx, filepath.Join(t.TempDir(), "frp-spool"), n.id, "epoch-a", 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	defer sp.Close()
	if _, lost, e := sp.Append(ctx, sample); e != nil || lost {
		t.Fatal(lost, e)
	}
	initial, err := sp.publication(ctx)
	if err != nil || initial.ResourceFeature != protocol.ResourceFeatureFRP {
		t.Fatal(initial, err)
	}
	n.sync.telemetryAllowed.Store(true)
	n.sync.telemetryCapabilities.Store(&telemetryPeerCapabilities{kinds: protocol.TelemetryKinds()})
	if ack, e := n.sync.publishTelemetry(ctx, sp, protocol.TelemetryPosition{}); e == nil || ack.Sequence != 0 {
		t.Fatal("legacy publication accepted", ack, e)
	}
	pending, conflict, exists, e := readDelivery(ctx, sp.db)
	if e != nil || conflict || !exists || !reflect.DeepEqual(initial, pending) {
		t.Fatal("exact FRP snapshot lost", e)
	}
	if err = n.sync.cycle(ctx); err != nil {
		t.Fatal(err)
	}
	n.sync.telemetryAllowed.Store(true)
	ack, err := n.sync.publishTelemetry(ctx, sp, protocol.TelemetryPosition{})
	if err != nil || ack != initial.TelemetryPosition {
		t.Fatal("FRP telemetry ACK", ack, err)
	}
	got, err := s.ReadSourceObservation(ctx, controller.SourceObservationQuery{Node: n.id, Epoch: "epoch-a", Resource: v.Key(), Stream: ack.Stream, Sequence: ack.Sequence, PayloadSHA256: ack.PayloadSHA256}, time.Minute, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	observed, ok := got.Observation.(evidence.ManagedFRPEvidence)
	if !ok || !reflect.DeepEqual(observed, sample) {
		t.Fatal("FRP exact readback", observed, sample)
	}
	selection, err := s.ReadRuntimeSelection(ctx, evidence.RuntimeExpectation{Node: n.id, Epoch: "epoch-a", Resource: v.Key(), Fence: *sample.Fence, SpecSHA256: sample.SpecSHA256, FRPRole: "server"}, time.Minute, time.Minute)
	if err != nil || selection.SelectedRecentLocalState != "local_ready" {
		t.Fatal("FRP runtime selection", selection, err)
	}
	// Probe compatibility is distinct from the managed FRP command codec.
	// Test both singular and composed dependency forms. Both queued commands
	// are ordinary probe operations, so incompatible heads must not be
	// overtaken and a different resource must remain dispatchable.
	n.j.ConfigureProbeControl(nil, true, false)
	report.ProbeControl = true
	for _, form := range []string{"singular", "additional"} {
		plain := probeResource("frp-probe-"+form, 7000)
		extended := plain
		def := plain.Probe.Clone()
		dependency := protocol.ProbeDependency{Node: n.id, Epoch: n.j.epoch, Resource: v.Key(), Fence: *sample.Fence, SpecSHA256: sample.SpecSHA256}
		if form == "singular" {
			def.Spec.Dependency = &dependency
		} else {
			def.Spec.Dependencies = []protocol.ProbeDependency{dependency}
		}
		extended.Probe = &def
		head := enqueue("frp-probe-head-"+form, "ensure", extended)
		next := enqueue("frp-probe-next-"+form, "inspect", plain)
		other := enqueue("frp-probe-sibling-"+form, "inspect", n.spec)
		result, err := s.Poll(ctx, n.id, report)
		if err != nil || len(result.Commands) != 1 || result.Commands[0].ID != other.ID {
			t.Fatal("FRP probe queue ordering or independent progress", form, result, err)
		}
		for _, c := range []protocol.Command{head, next} {
			job, e := s.Job(ctx, c.ID)
			if e != nil || job.State != "queued" || job.Command.Fingerprint() != c.Fingerprint() {
				t.Fatal("deferred probe changed", form, job, e)
			}
		}
		for _, c := range []protocol.Command{head, next, other} {
			if err = n.sync.cycle(ctx); err != nil {
				t.Fatal(err)
			}
			job, e := s.Job(ctx, c.ID)
			want := "verified"
			if c.ID == next.ID {
				// The earlier extended definition now owns this identity.
				// The old, different definition must not be silently accepted.
				want = "rejected"
			}
			if e != nil || job.State != want || job.Receipt == nil || !job.Receipt.Match(c) ||
				want == "rejected" && job.Receipt.Detail != "persisted configuration differs from selected definition" {
				t.Fatal("compatible FRP probe receipt", form, job, e)
			}
		}
	}
	// Exact FRP-dependent catalog publication via current authenticated
	// endpoint; don't strip a dependency or infer a service mapping.
	catalogTicket, err := s.Poll(ctx, n.id, protocol.PollRequest{Version: protocol.Version, Node: n.id, Epoch: n.j.epoch, WriterGeneration: n.j.writerGeneration, ConfiguredAdapters: []string{"frp", "address"}, ProbeCatalog: true, ProbeControl: true, ResourceFeatures: protocol.ResourceFeatures()})
	if err != nil || catalogTicket.ProbeCatalogSequence <= 0 {
		t.Fatal("FRP catalog ticket", err)
	}
	if err = n.sync.publishProbeCatalog(ctx, probeCatalogTicket{sequence: catalogTicket.ProbeCatalogSequence, supportsFRP: true}); err != nil {
		t.Fatal(err)
	}
	for _, form := range []string{"singular", "additional"} {
		row, err := s.ReadProbeDefinition(ctx, n.id, "frp-probe-"+form)
		if err != nil || row.Actual == nil || row.Actual.Effective == nil || !row.Actual.Effective.Spec.UsesFRPDependencies() {
			t.Fatal("FRP catalog lost exact dependency", form, err)
		}
	}
	t.Log("FRP_DEPENDENT_PROBE_NEGOTIATION_PASS both dependency forms, exact current catalog, independent queue progress")

	// A v14 command can also carry registration. When both registration
	// and repair are missing, filtering out repair first would expose an
	// ordinary inspection of the same resource to an incompatible peer.
	registered := frpServerResource("mixed-codecs", "127.0.0.1:7100", "127.0.0.3")
	registered.FRP.Server.Registration = &protocol.FRPRegistrationConfig{Bind: "127.0.0.1:7500", Credential: "observer"}
	registered.FRP.Server.Options.TCPMux = new(false)
	created := enqueue("mixed-codecs-setup", "ensure", registered)
	if err = n.sync.cycle(ctx); err != nil {
		t.Fatal(err)
	}
	repair := cmd("mixed-codecs-repair", "repair", registered, 0)
	repair.Node, repair.RepairRevision = n.id, protocol.Digest([]byte("selected revision"))
	if err = s.Enqueue(ctx, repair, repair.Actor); err != nil {
		t.Fatal(err)
	}
	read := enqueue("mixed-codecs-read", "inspect", frpServerResource(registered.Instance, "127.0.0.1:7100", "127.0.0.3"))
	other := enqueue("mixed-codecs-independent", "inspect", n.spec)
	report.ResourceFeatures = []string{protocol.ResourceFeatureFRP, protocol.ResourceFeatureFRPOptions}
	p, err = s.Poll(ctx, n.id, report)
	if err != nil || created.Version != protocol.CommandFRPOptionsVersion || len(p.Commands) != 1 || p.Commands[0].ID != other.ID {
		t.Fatal("registration gap lost behind optional repair", p.Commands, err)
	}
	for _, id := range []string{repair.ID, read.ID} {
		if j, e := s.Job(ctx, id); e != nil || j.State != "queued" {
			t.Fatal("unsupported queue changed", id, j.State, e)
		}
	}
	report.NativeRepair, report.ResourceFeatures = true, protocol.ResourceFeatures()
	p, err = s.Poll(ctx, n.id, report)
	if err != nil || len(p.Commands) != 2 || p.Commands[0].ID != repair.ID || p.Commands[1].ID != other.ID {
		t.Fatal("recovered peer did not receive the exact head and sibling in order", p.Commands, err)
	}
}

func (a *frpFixtureAdapter) ObserveFRPRuntime(_ context.Context, v protocol.Resource) (engine.FRPRuntimeReading, error) {
	pid := 123
	return engine.FRPRuntimeReading{Role: "server", UnitActiveState: "active", UnitFileState: "enabled", ConfigurationState: "verified", MainPID: &pid, ProcessState: "verified", Sockets: &engine.FRPSocketReading{Complete: true, Control: engine.ListenerEvidence{State: "verified", OwnedMatch: true}}}, nil
}

func testSTLWireGuardNegotiation(t *testing.T, ctx context.Context, s *controller.Store, n *fixtureNode) {
	t.Helper()
	a := &fakeEngine{state: map[string]bool{}}
	n.registry["stl"] = a
	n.reopen(t, ctx)
	legacy, _ := recoveryResources()
	v := legacy
	link := *legacy.Link
	link.Backend = protocol.STLModeWireGuard
	link.Key = nil
	link.UDPPort = 0
	link.WireGuard = &protocol.WireGuardLink{
		LocalPublicKey: base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32)),
		PeerPublicKey:  base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{2}, 32)),
		ListenPort:     51911, PeerPort: 51912, PeerRoutedPrefixes: []string{"10.231.100.2/32"},
	}
	v.Link = &link
	enqueue := func(id, action string, r protocol.Resource) protocol.Command {
		t.Helper()
		c := cmd(id, action, r, 0)
		c.Node = n.id
		if err := s.Enqueue(ctx, c, c.Actor); err != nil {
			t.Fatal(err)
		}
		job, err := s.Job(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		return job.Command
	}
	first := enqueue("wg-head", "ensure", v)
	second := enqueue("wg-next", "inspect", v)
	sibling := enqueue("wg-sibling", "ensure", n.spec)
	// A peer that understands all previous R1 resource codecs but not
	// native WG must not receive the extended command or overtake it.
	report := protocol.PollRequest{Version: protocol.Version, Node: n.id, Epoch: "epoch-a", ConfiguredAdapters: []string{"stl", "address"},
		TypedRouteAttachment: true, ResourceFeatures: []string{protocol.ResourceFeatureGREFou, protocol.ResourceFeatureFRP}}
	p, err := s.Poll(ctx, n.id, report)
	if err != nil || len(p.Commands) != 1 || p.Commands[0].ID != sibling.ID {
		t.Fatal("WG feature deferral", p, err)
	}
	for _, c := range []protocol.Command{first, second} {
		job, e := s.Job(ctx, c.ID)
		if e != nil || job.State != "queued" || job.Command.Fingerprint() != c.Fingerprint() {
			t.Fatal("deferred WG command changed", job, e)
		}
	}
	for _, c := range []protocol.Command{first, second, sibling} {
		if err = n.sync.cycle(ctx); err != nil {
			t.Fatal(err)
		}
		job, e := s.Job(ctx, c.ID)
		if e != nil || job.State != "verified" || job.Receipt == nil || !job.Receipt.Match(c) {
			t.Fatal("compatible peer did not preserve exact WG receipt", job, e)
		}
	}
	assertSQLiteVersion(t, n.j.db, journalCurrent)
	measure := enqueue("wg-measure-block", "measure", v)
	successor := enqueue("wg-inspect-block", "inspect", legacy)
	sibling = enqueue("wg-independent-inspect", "inspect", n.spec)
	p, err = s.Poll(ctx, n.id, report)
	if err != nil || len(p.Commands) != 1 || p.Commands[0].ID != sibling.ID {
		t.Fatal("unsupported earlier WG measurement overtaken", p, err)
	}
	for _, c := range []protocol.Command{measure, successor} {
		job, e := s.Job(ctx, c.ID)
		if e != nil || job.State != "queued" {
			t.Fatal("WG resource queue changed", job, e)
		}
	}
}

func testBackhaulTransportNegotiation(t *testing.T, ctx context.Context, s *controller.Store, n *fixtureNode) {
	t.Helper()
	schemaBefore := fixtureControllerSchema(t, ctx)
	a := &backhaulAddressFixtureEngine{routeFixtureEngine{state: map[string]bool{}}}
	n.registry["backhaul"] = a
	n.reopen(t, ctx)
	v := protocol.Resource{Engine: "backhaul", Instance: "transport-mode", Backhaul: &protocol.Backhaul{
		Role: protocol.BackhaulServer, Transport: protocol.BackhaulTCP, Tunnel: "127.0.0.1:19000", Credential: "fixture",
		Native: &protocol.BackhaulNativeConfig{Mappings: []protocol.BackhaulMapping{
			{Bind: "127.0.0.1:19001", EndPort: 19003, Backend: "localhost:19010"},
			{Bind: "127.0.0.2:19004"},
		}},
	}}
	enqueue := func(id, action string, v protocol.Resource) protocol.Command {
		t.Helper()
		c := cmd(id, action, v, 0)
		c.Node = n.id
		if err := s.Enqueue(ctx, c, c.Actor); err != nil {
			t.Fatal(err)
		}
		job, err := s.Job(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		return job.Command
	}
	first := enqueue("backhaul-mode-head", "ensure", v)
	second := enqueue("backhaul-mode-next", "inspect", v)
	if first.Version != protocol.CommandNativeBackhaulVersion || second.Version != first.Version {
		t.Fatal("native TCP was projected to historical wire shape")
	}
	sibling := enqueue("backhaul-mode-independent", "ensure", n.spec)
	report := protocol.PollRequest{Version: protocol.Version, Node: n.id, Epoch: "epoch-a", ConfiguredAdapters: []string{"backhaul", "address"}}
	p, err := s.Poll(ctx, n.id, report)
	if err != nil || len(p.Commands) != 1 || p.Commands[0].ID != sibling.ID {
		t.Fatal("old Agent did not defer extended Backhaul mode or blocked sibling", p, err)
	}
	for _, c := range []protocol.Command{first, second} {
		job, err := s.Job(ctx, c.ID)
		if err != nil || job.State != "queued" || job.Command.Fingerprint() != c.Fingerprint() {
			t.Fatal("extended job changed", job, err)
		}
	}
	for _, c := range []protocol.Command{first, second, sibling} {
		if err = n.sync.cycle(ctx); err != nil {
			t.Fatal(err)
		}
		job, err := s.Job(ctx, c.ID)
		if err != nil || job.State != "verified" || job.Receipt == nil || !job.Receipt.Match(c) || a.count != 1 || n.adapter.count != 1 {
			t.Fatal("Backhaul negotiated receipt", job, err, a.count, n.adapter.count)
		}
	}
	assertSQLiteVersion(t, n.j.db, journalCurrent)
	n.reopen(t, ctx)
	if err = n.sync.cycle(ctx); err != nil || a.count != 1 {
		t.Fatal("reopen replayed or lost native intent", err, a.count)
	}
	dsn := os.Getenv("NODRIX_TEST_PG_DSN")
	assertFixtureControllerSchema(t, ctx, schemaBefore)
	reopened, err := controller.Open(ctx, dsn, "epoch-a")
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	job, err := reopened.Job(ctx, first.ID)
	if err != nil || job.Command.Fingerprint() != first.Fingerprint() || job.Receipt == nil || !job.Receipt.Match(first) {
		t.Fatal("Controller reopen changed native intent or receipt", job, err)
	}
	t.Log("BACKHAUL_TRANSPORT_NEGOTIATION_PASS native TCP v4, old Agent deferral, independent sibling, exact extended receipts, durable journal and monotonic Controller schema reopen")
}
