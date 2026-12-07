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

func testFRPRegistrationMTLS(t *testing.T, ctx context.Context, s *controller.Store, n, remote *fixtureNode, serverCert tls.Certificate, caDER []byte) {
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
	client := frpClientResource("registry-client", "", "127.0.0.1:8080")
	client.FRP.Client.Server = v.FRP.Server.Control
	client.FRP.Client.User, client.FRP.Client.ClientID = "fixture", "stable"
	clientCmd := enqueue("registration-client", "ensure", client)
	if err = n.sync.cycle(ctx); err != nil {
		t.Fatal(err)
	}
	clientJob, err := s.Job(ctx, clientCmd.ID)
	if err != nil || clientJob.State != "verified" || clientJob.Receipt == nil || !clientJob.Receipt.Match(clientCmd) {
		t.Fatal("selected client intent not verified", err)
	}
	selectRecord := func(c protocol.Command) controller.InspectSelection {
		return controller.InspectSelection{Node: c.Node, Resource: c.Resource.Key(), Source: "central", OperationID: c.ID, Fence: c.Fence, Epoch: c.Epoch, WriterGeneration: c.WriterGeneration}
	}
	// Equal resource keys on different nodes must select different exact
	// client intents, not whichever record happens to be encountered first.
	remoteAdapter := &frpFixtureAdapter{routeFixtureEngine{state: map[string]bool{}}}
	remote.registry["frp"] = remoteAdapter
	remote.reopen(t, ctx)
	remoteIntent := frpClientResource(client.Instance, "", "127.0.0.1:8081")
	remoteIntent.FRP.Client.Server = v.FRP.Server.Control
	remoteIntent.FRP.Client.User, remoteIntent.FRP.Client.ClientID = "remote", "remote-stable"
	remoteCmd := cmd("registration-remote-client", "ensure", remoteIntent, 0)
	remoteCmd.Node = remote.id
	if err = s.Enqueue(ctx, remoteCmd, remoteCmd.Actor); err != nil {
		t.Fatal(err)
	}
	if err = remote.sync.cycle(ctx); err != nil {
		t.Fatal(err)
	}
	remoteJob, err := s.Job(ctx, remoteCmd.ID)
	if err != nil || remoteJob.State != "verified" || remoteJob.Receipt == nil || !remoteJob.Receipt.Match(remoteJob.Command) {
		t.Fatal("independent client intent not verified", err)
	}
	remoteCmd = remoteJob.Command
	q := controller.FRPRegistrationQuery{Server: selectRecord(head), Client: selectRecord(clientCmd), Proxy: "proxy"}
	qRemote := q
	qRemote.Client = selectRecord(remoteCmd)
	read := func(q controller.FRPRegistrationQuery, want string) controller.FRPRegistrationReport {
		t.Helper()
		r, err := s.ReadFRPRegistration(ctx, q)
		if err != nil || r.State != want || r.SnapshotAt.IsZero() {
			t.Fatalf("registration read want=%s got=%s reason=%s error=%v", want, r.State, r.Reason, err)
		}
		if r.Server.Selection != q.Server || r.Client.Selection != q.Client || !r.Server.Present || !r.Client.Present {
			t.Fatal("selected records substituted")
		}
		if r.Assessment != nil && (r.Assessment.PeerState != "unmeasured" || r.Assessment.ServiceState != "unmeasured") {
			t.Fatal("registration promoted to peer or service evidence")
		}
		return r
	}
	if r := read(q, "unavailable"); r.Retained == nil || r.Retained.State != "no_retained" || r.Observation != nil || r.Assessment != nil {
		t.Fatal("missing observations promoted")
	}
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
	if r := read(q, "not_observed"); r.Retained == nil || r.Retained.State != "unique_retained" || r.Observation == nil || r.Observation.Reference.PayloadSHA256 != ack.PayloadSHA256 {
		t.Fatal("empty observed registry not bound to exact sample")
	}
	port, remotePort := uint16(58191), uint16(58192)
	sample.Reading.Registration.Clients = []engine.FRPRegisteredClient{
		{Key: "fixture.stable", User: "fixture", ClientID: "stable", RunID: "first-run", Online: true},
		{Key: "remote.remote-stable", User: "remote", ClientID: "remote-stable", RunID: "remote-run", Online: true},
	}
	sample.Reading.Registration.Proxies = []engine.FRPRegisteredProxy{
		{Name: "fixture.proxy", User: "fixture", ClientID: "stable", Protocol: "tcp", Phase: "online", RemotePort: &port},
		{Name: "remote.proxy", User: "remote", ClientID: "remote-stable", Protocol: "tcp", Phase: "online", RemotePort: &remotePort},
	}
	publish := func() controller.SourceObservationQuery {
		t.Helper()
		if _, lost, err := sp.Append(ctx, sample); err != nil || lost {
			t.Fatal("append registration correlation fixture", lost, err)
		}
		next, err := n.sync.publishTelemetry(ctx, sp, ack)
		if err != nil || next.Sequence <= ack.Sequence {
			t.Fatal("publish correlation fixture", err)
		}
		ack = next
		return controller.SourceObservationQuery{Node: n.id, Epoch: n.j.epoch, Resource: v.Key(), Stream: ack.Stream, Sequence: ack.Sequence, PayloadSHA256: ack.PayloadSHA256}
	}
	sample.RuntimeOrder.Sequence++
	matched := publish()
	if r := read(q, "matched"); r.Assessment == nil || r.Assessment.RemotePort == nil || *r.Assessment.RemotePort != port || r.Observation.Query != matched {
		t.Fatal("dynamic port or source identity lost")
	}
	if r := read(qRemote, "matched"); r.Assessment == nil || r.Assessment.RemotePort == nil || *r.Assessment.RemotePort != remotePort ||
		r.Client.Expectation.Node != remote.id || r.Client.Expectation.Resource != client.Key() || r.Observation.Query != matched {
		t.Fatal("same resource key across nodes conflated")
	}
	sample.RuntimeOrder.Sequence++
	sample.Reading.Registration.Clients[0].Online = false
	sample.Reading.Registration.Clients[0].RunID = ""
	sample.Reading.Registration.Proxies[0].Phase = "offline"
	sample.Reading.Registration.Proxies[0].RemotePort = nil
	offline := publish()
	if r := read(q, "historical"); r.Observation.Query != offline || r.Assessment.RemotePort != nil {
		t.Fatal("offline registration interpreted as online")
	}
	if r := read(qRemote, "matched"); r.Assessment == nil || r.Assessment.RemotePort == nil || *r.Assessment.RemotePort != remotePort {
		t.Fatal("independent client correlation lost when sibling went offline")
	}
	exact := q
	exact.Observation = &matched
	policy := controller.DefaultDiscoveryPolicy()
	policy.SourceMaxAge, policy.ReceiptMaxAge = time.Nanosecond, time.Nanosecond
	exact.Policy = &policy
	if r := read(exact, "matched"); r.Mode != "exact" || r.Retained != nil || r.Observation.Query != matched || r.Observation.Receipt.State != "stale" {
		t.Fatal("historical exact reference or advisory age lost", r.Mode, r.Observation.Receipt.State)
	}
	// A duplicate acquisition ordinal is incomparable even if received
	// later. Do not substitute an apparently newer registry publication.
	sample.Reading.Registration.State = "partial"
	sample.Reading.Registration.Reason = "fixture-churn"
	partial := publish()
	if r := read(q, "unavailable"); r.Retained == nil || r.Retained.State != "ambiguous_retained" || r.Observation != nil || r.Assessment != nil {
		t.Fatal("ambiguous retained head promoted")
	}
	exact.Observation = &partial
	if r := read(exact, "unavailable"); r.Assessment == nil || r.Assessment.Reason != "registration_snapshot_incomplete" {
		t.Fatal("explicit partial evidence lost")
	}
	for _, change := range []func(*controller.FRPRegistrationQuery){
		func(q *controller.FRPRegistrationQuery) { q.Server, q.Client = q.Client, q.Server },
		func(q *controller.FRPRegistrationQuery) { q.Proxy = "missing" },
		func(q *controller.FRPRegistrationQuery) { q.Client.OperationID = "missing-record" },
		func(q *controller.FRPRegistrationQuery) { q.Server.WriterGeneration = "stale-writer" },
		func(q *controller.FRPRegistrationQuery) { q.Client.Fence++ },
		func(q *controller.FRPRegistrationQuery) {
			ref := matched
			ref.Node = "other-node"
			q.Observation = &ref
		},
		func(q *controller.FRPRegistrationQuery) {
			ref := matched
			ref.PayloadSHA256 = protocol.Digest([]byte("foreign"))
			q.Observation = &ref
		},
		func(q *controller.FRPRegistrationQuery) { ref := matched; ref.Sequence += 100; q.Observation = &ref },
	} {
		invalid := q
		change(&invalid)
		if r, err := s.ReadFRPRegistration(ctx, invalid); err == nil || r.Assessment != nil {
			t.Fatal("invalid selection or exact reference accepted", err)
		}
	}
	// A real local authority return in the synthetic remote Agent changes
	// the selected record/fence but never changes what a historical native
	// server observation measured. Preserve central and returned selections.
	local := func(id, action string, fence int64) protocol.Receipt {
		t.Helper()
		c := remoteCmd
		c.ID, c.Action, c.Fence = id, action, fence
		c.WriterGeneration, c.Actor = "", "local-uid:0"
		return execute(t, remote.j, c, "local", "verified")
	}
	if r := local("registration-remote-takeover", "takeover", 0); r.CurrentFence != 1 || !r.LocalAuthority {
		t.Fatal("fixture takeover not verified")
	}
	if r := local("registration-remote-return", "release", 1); r.CurrentFence != 2 || r.LocalAuthority || r.Observed != "present" {
		t.Fatal("fixture return not verified")
	}
	if err = remote.sync.cycle(ctx); err != nil {
		t.Fatal(err)
	}
	qRemote.Observation = &matched
	if r, err := s.ReadFRPRegistration(ctx, qRemote); err == nil || r.Assessment != nil {
		t.Fatal("stale displayed fence silently accepted")
	}
	qRemote.Client.Fence = 2
	if r := read(qRemote, "matched"); r.Client.Expectation.Fence != 0 || r.Client.Selection.Fence != 2 {
		t.Fatal("historical central record silently substituted")
	}
	qRemote.Client.Source, qRemote.Client.OperationID = "returned", "registration-remote-return"
	if r := read(qRemote, "matched"); r.Client.Expectation.Fence != 2 || r.Client.LocalAuthority || r.Client.Selection.Source != "returned" {
		t.Fatal("exact returned record lost")
	}
	// Verify the read-only workflow does not mutate any verified operation.
	for _, c := range []protocol.Command{head, clientCmd, remoteCmd} {
		j, err := s.Job(ctx, c.ID)
		if err != nil || j.State != "verified" || j.Receipt == nil || !j.Receipt.Match(c) {
			t.Fatal("registration read changed a verified receipt", err)
		}
	}
	if a.count != 2 || remoteAdapter.count != 1 {
		t.Fatal("registration read invoked native effect", a.count, remoteAdapter.count)
	}
	t.Log("FRP_REGISTRATION_OPERATOR_READ_PASS")
}
