package agent

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/evidence"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/protocol"
)

func testGREFouNegotiation(t *testing.T, ctx context.Context, s *controller.Store, n *fixtureNode, serverCert tls.Certificate, caDER []byte) {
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
	if binary := os.Getenv("NODRIX_TEST_TYPED_ROUTE_LEGACY_CONTROLLER"); binary != "" {
		url, stop := startFixtureController(t, ctx, os.Getenv("NODRIX_TEST_PG_DSN"), binary, os.Getenv("NODRIX_TEST_TYPED_ROUTE_LEGACY_CONTROLLER_SHA256"), serverCert, caDER)
		currentURL := n.sync.c.URL
		n.sync.c.URL = url
		if err = n.sync.cycle(ctx); err != nil {
			stop()
			t.Fatal(err)
		}
		if a.count != 0 || n.adapter.count != 1 {
			stop()
			t.Fatal("legacy Controller executed FOU or blocked sibling", a.count, n.adapter.count)
		}
		job, e := s.Job(ctx, first.ID)
		if e != nil || job.Receipt != nil || job.Command.Fingerprint() != first.Fingerprint() {
			stop()
			t.Fatal("old Controller changed exact job", job, e)
		}
		n.sync.c.URL = currentURL
		stop()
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
	assertSQLiteVersion(t, n.j.db, journalTyped)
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

func testFRPNegotiation(t *testing.T, ctx context.Context, s *controller.Store, n *fixtureNode, serverCert tls.Certificate, caDER []byte) {
	t.Helper()
	a := &frpFixtureAdapter{routeFixtureEngine{state: map[string]bool{}}}
	n.registry["frp"] = a
	n.reopen(t, ctx)
	v := frpServerResource("frp-managed", "127.0.0.1:7000", "127.0.0.2", protocol.FRPPortRange{Start: 8000, End: 65535})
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
	for _, c := range []protocol.Command{first, second} {
		job, e := s.Job(ctx, c.ID)
		if e != nil || job.State != "queued" || job.Command.Fingerprint() != c.Fingerprint() {
			t.Fatal("FRP queue changed", job, e)
		}
	}
	if binary := os.Getenv("NODRIX_TEST_TYPED_ROUTE_LEGACY_CONTROLLER"); binary != "" {
		url, stop := startFixtureController(t, ctx, os.Getenv("NODRIX_TEST_PG_DSN"), binary, os.Getenv("NODRIX_TEST_TYPED_ROUTE_LEGACY_CONTROLLER_SHA256"), serverCert, caDER)
		current := n.sync.c.URL
		n.sync.c.URL = url
		err = n.sync.cycle(ctx)
		n.sync.c.URL = current
		stop()
		if err != nil || a.count != 0 || n.adapter.count != 1 {
			t.Fatal("legacy controller executed FRP or blocked sibling", err, a.count, n.adapter.count)
		}
		job, e := s.Job(ctx, first.ID)
		if e != nil || job.Receipt != nil || job.Command.Fingerprint() != first.Fingerprint() {
			t.Fatal("legacy controller changed FRP intent", job, e)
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
	assertSQLiteVersion(t, n.j.db, journalTyped)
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
	assertSQLiteVersion(t, n.j.db, journalTyped)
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
