package agent

import (
	"context"
	"crypto/tls"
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

func testFRPRegistrationMTLS(t *testing.T, ctx context.Context, s *controller.Store, n *fixtureNode, serverCert tls.Certificate, caDER []byte) {
	t.Helper()
	a := &frpFixtureAdapter{routeFixtureEngine{state: map[string]bool{}}}
	n.registry["frp"] = a
	n.reopen(t, ctx)
	v := frpServerResource("registry", "127.0.0.1:7000", "127.0.0.2")
	v.FRP.Server.Registration = &protocol.FRPRegistrationConfig{Bind: "127.0.0.1:7500", Credential: "observer"}
	enqueue := func(id, action string, r protocol.Resource) protocol.Command {
		t.Helper()
		c := cmd(id, action, r, 0)
		c.Node = n.id
		if err := s.Enqueue(ctx, c, c.Actor); err != nil {
			t.Fatal(err)
		}
		j, err := s.Job(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		return j.Command
	}
	head := enqueue("registration-head", "ensure", v)
	next := enqueue("registration-next", "inspect", v)
	sibling := enqueue("registration-sibling", "ensure", n.spec)
	if head.Version != protocol.CommandFRPRegistrationVersion {
		t.Fatal("missing wire version")
	}
	var oldFeatures []string
	for _, f := range protocol.ResourceFeatures() {
		if f != protocol.ResourceFeatureFRPRegistration {
			oldFeatures = append(oldFeatures, f)
		}
	}
	p, err := s.Poll(ctx, n.id, protocol.PollRequest{Version: protocol.Version, Node: n.id, Epoch: n.j.epoch, WriterGeneration: n.j.writerGeneration, ConfiguredAdapters: []string{"frp", "address"}, ResourceFeatures: oldFeatures})
	if err != nil || len(p.Commands) != 1 || p.Commands[0].ID != sibling.ID {
		t.Fatal("predecessor feature deferral", p, err)
	}
	legacy := os.Getenv("NODRIX_TEST_PRE_REGISTRATION_CONTROLLER")
	if legacy != "" {
		url, stop := startFixtureController(t, ctx, os.Getenv("NODRIX_TEST_PG_DSN"), legacy, os.Getenv("NODRIX_TEST_PRE_REGISTRATION_CONTROLLER_SHA256"), serverCert, caDER)
		current := n.sync.c.URL
		n.sync.c.URL = url
		err = n.sync.cycle(ctx)
		n.sync.c.URL = current
		stop()
		if err != nil || a.count != 0 || n.adapter.count != 1 {
			t.Fatal("predecessor Controller altered effect or blocked sibling", err, a.count, n.adapter.count)
		}
		j, e := s.Job(ctx, head.ID)
		if e != nil || j.Receipt != nil || j.Command.Fingerprint() != head.Fingerprint() {
			t.Fatal("lost exact intent", e)
		}
	}
	for _, c := range []protocol.Command{head, next, sibling} {
		if err = n.sync.cycle(ctx); err != nil {
			t.Fatal(err)
		}
		j, e := s.Job(ctx, c.ID)
		if e != nil || j.State != "verified" || j.Receipt == nil || !j.Receipt.Match(c) || a.count != 1 || n.adapter.count != 1 {
			t.Fatal("negotiated receipt", j, e)
		}
	}
	assertSQLiteVersion(t, n.j.db, journalVersionedCommands)
	sample, err := n.j.ObserveManagedFRP(ctx, v)
	if err != nil || sample.Reading == nil {
		t.Fatal(err)
	}
	sample.SourceAnchor = *n.j.sourceAnchor.Load()
	sample.RuntimeOrder = protocol.RuntimeOrder{Series: "registration-fixture", Sequence: 1}
	sample.Reading.Registration = &engine.FRPRegistrationReading{Source: engine.FRPRegistrationSource, State: "observed", Listener: engine.ListenerEvidence{State: "verified", OwnedMatch: true}, Clients: []engine.FRPRegisteredClient{}, Proxies: []engine.FRPRegisteredProxy{}}
	sp, err := OpenTelemetrySpool(ctx, filepath.Join(t.TempDir(), "registration-spool"), n.id, n.j.epoch, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	defer sp.Close()
	if _, lost, e := sp.Append(ctx, sample); e != nil || lost {
		t.Fatal("append", lost, e)
	}
	initial, err := sp.publication(ctx)
	if err != nil || initial.ResourceFeature != protocol.ResourceFeatureFRPRegistration {
		t.Fatal(err)
	}
	if legacy != "" {
		url, stop := startFixtureController(t, ctx, os.Getenv("NODRIX_TEST_PG_DSN"), legacy, os.Getenv("NODRIX_TEST_PRE_REGISTRATION_CONTROLLER_SHA256"), serverCert, caDER)
		current := n.sync.c.URL
		n.sync.c.URL = url
		n.sync.telemetryAllowed.Store(true)
		// Simulate a stale positive capability after actual Controller rollback.
		n.sync.telemetryCapabilities.Store(&telemetryPeerCapabilities{kinds: protocol.TelemetryKinds(), features: protocol.TelemetryFeatures()})
		ack, e := n.sync.publishTelemetry(ctx, sp, protocol.TelemetryPosition{})
		n.sync.c.URL = current
		stop()
		if e == nil || ack.Sequence != 0 {
			t.Fatal("unsupported observation acknowledged", ack, e)
		}
		pending, conflict, exists, e := readDelivery(ctx, sp.db)
		if e != nil || conflict || !exists || !reflect.DeepEqual(pending, initial) {
			t.Fatal("retained observation changed", e)
		}
	}
	if err = n.sync.cycle(ctx); err != nil {
		t.Fatal(err)
	}
	n.sync.telemetryAllowed.Store(true)
	ack, err := n.sync.publishTelemetry(ctx, sp, protocol.TelemetryPosition{})
	if err != nil || ack != initial.TelemetryPosition {
		t.Fatal("exact ACK", ack, err)
	}
	got, err := s.ReadSourceObservation(ctx, controller.SourceObservationQuery{Node: n.id, Epoch: n.j.epoch, Resource: v.Key(), Stream: ack.Stream, Sequence: ack.Sequence, PayloadSHA256: ack.PayloadSHA256}, time.Minute, time.Minute)
	if err != nil || !reflect.DeepEqual(got.Observation, evidence.TelemetrySample(sample)) {
		t.Fatal("exact registration history lost", err)
	}
	t.Log("FRP_REGISTRATION_NEGOTIATED_HISTORY_PASS")
}
