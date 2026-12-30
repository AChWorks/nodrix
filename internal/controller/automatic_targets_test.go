package controller

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

// These addresses are classification inputs. No network or provider calls.
func automaticTestNetwork() *engine.ConnectionNetwork {
	return &engine.ConnectionNetwork{AddressState: "partial", RouteState: "unknown", BindState: "unknown", Addresses: []engine.ConnectionAddress{
		{Interface: "eth0", Prefix: "1.1.1.1/24", Candidate: true},
		{Interface: "eth1", Prefix: "1.1.1.1/32", Candidate: true},
		{Interface: "eth1", Prefix: "2606:4700:4700::1111/64", Candidate: true},
		{Interface: "dummy", Prefix: "8.8.8.8/32"},
		{Interface: "lan", Prefix: "10.0.0.2/24", Candidate: true},
		{Interface: "lan", Prefix: "100.64.0.1/32", Candidate: true},
		{Interface: "lan", Prefix: "2001:db8::1/64", Candidate: true},
		{Interface: "overlay", Prefix: "8.8.4.4/32", Candidate: true},
	}, Routes: []string{}, Binds: []string{}}
}

func TestAutomaticNodeAddresses(t *testing.T) {
	d := &NodeFleetDiscovery{Report: &evidence.CapabilityEvidence{Network: automaticTestNetwork()}}
	d.Selection = RetainedSelection{State: "unique_retained", NodeEnrolled: true}
	d.Source = &evidence.SourceFreshness{State: "recent"}
	d.Receipt = &evidence.ReceiptFreshness{State: "recent"}
	for _, k := range []string{"if:overlay", "8.8.4.4"} {
		got := automaticNodeAddresses("edge", d, map[string]bool{k: true})
		if len(got) != 2 || got[0].Address != "1.1.1.1" || got[1].Address != "2606:4700:4700::1111" || got[0].Method != "ping" || got[1].Port != 0 {
			t.Fatalf("unexpected candidates %#v", got)
		}
	}
	d.Receipt.State = "stale"
	if len(automaticNodeAddresses("edge", d, nil)) != 0 {
		t.Fatal("stale receipt")
	}
	d.Receipt.State = "recent"
	d.Source.State = "unknown"
	if len(automaticNodeAddresses("edge", d, nil)) != 0 {
		t.Fatal("unqualified source")
	}
	d.Source.State = "recent"
	d.Selection.State = "partial_retained"
	if len(automaticNodeAddresses("edge", d, nil)) != 0 {
		t.Fatal("ambiguous head")
	}
}

func TestAutomaticIngressMembership(t *testing.T) {
	b := InspectSelection{Node: "edge", Resource: "frp:web", OperationID: "admission", Epoch: "current", Source: "central", Fence: 1}
	r := ServiceRecord{ID: "web", ServiceDocument: ServiceDocument{
		Endpoints: []ServiceEndpoint{
			{ID: "tcp", Role: "ingress", Address: "1.1.1.1", Protocol: "https", Port: 443},
			{ID: "udp", Role: "ingress", Address: "1.1.1.1", Protocol: "udp", Port: 443},
			{ID: "private", Role: "ingress", Address: "172.16.0.1", Protocol: "tcp", Port: 80},
			{ID: "origin", Role: "origin", Address: "1.1.1.1", Protocol: "tcp", Port: 80},
			{ID: "unknown", Address: "1.1.1.1", Protocol: "tcp", Port: 80},
			{ID: "dns", Role: "ingress", Address: "example.org", Protocol: "https", Port: 443},
			{ID: "scoped", Role: "ingress", Address: "2606:4700:4700::1111%eth0", Protocol: "tcp", Port: 443},
		}, Bindings: []ServiceBinding{{ServiceBindingSelection: ServiceBindingSelection{Selection: b, Endpoints: []string{"tcp"}}}},
	}}
	got := automaticIngress(r)
	if len(got) != 2 || got[0].Method != "tcp" || got[0].Port != 443 || got[1].Method != "ping" || got[1].Port != 0 {
		t.Fatal(got)
	}
	d := ConnectionDetail{CurrentRevision: 1, ConnectionSummary: ConnectionSummary{Revision: 1, Nodes: []string{"edge"}}}
	d.Evidence.Members = []CreationEvidenceMember{{CreationPairMember: CreationPairMember{Selection: b, RecordState: "retained_match", Current: &CreationPairCurrentRecord{Selection: b, Present: true}}}}
	targets := append(got, AutomaticTarget{Node: "edge", Address: "1.1.1.1"}, AutomaticTarget{Node: "peer", Address: "1.1.1.1"})
	if a := automaticForConnection(targets, d); len(a) != 2 || a[0].Endpoint != "tcp" || a[1].Node != "edge" {
		t.Fatal(a)
	}
	r.Bindings[0].Endpoints = nil
	if a := automaticForConnection(automaticIngress(r), d); len(a) != 2 {
		t.Fatal("service-wide dependency", a)
	}
	d.Evidence.Members[0].Selection.Fence++
	if a := automaticForConnection(targets, d); len(a) != 1 || a[0].Node != "edge" {
		t.Fatal("shared IP or resource transferred association", a)
	}
	d.CurrentRevision++
	if a := automaticForConnection(targets, d); len(a) != 0 {
		t.Fatal("historical group", a)
	}
	r.Retired = true
	if len(automaticIngress(r)) != 0 {
		t.Fatal("retired service")
	}
}

func TestAutomaticTargetsPostgres(t *testing.T) {
	dsn := os.Getenv("NODRIX_TEST_AUTOMATIC_TARGETS_DSN")
	if dsn == "" {
		t.Skip("requires dedicated private PostgreSQL automatic targets fixture")
	}
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil || cfg.Database != "nodrix_stage_b_test_automatic_targets" || !filepath.IsAbs(cfg.Host) || cfg.Password != "" {
		t.Fatal("select private socket database")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	must := func(e error) {
		t.Helper()
		if e != nil {
			t.Fatal(e)
		}
	}
	c, err := pgx.ConnectConfig(ctx, cfg)
	must(err)
	var count int
	err = c.QueryRow(ctx, "SELECT count(*) FROM pg_catalog.pg_tables WHERE schemaname='public'").Scan(&count)
	c.Close(ctx)
	if err != nil || count != 0 {
		t.Fatal("fixture not empty", err)
	}
	s, err := Open(ctx, dsn, "fixture")
	must(err)
	defer s.Close()
	const node, secret = "edge", "automatic-target-fixture-enrollment-secret"
	cert := protocol.Digest([]byte(node))
	must(s.Register(ctx, protocol.NodeRegistration{Node: node, CertificateSHA256: cert, JoinSHA256: protocol.Digest([]byte(secret)), ExpiresAt: time.Now().Add(time.Hour).UTC().Format(time.RFC3339)}))
	_, err = s.Join(ctx, cert, protocol.Join{Version: protocol.Version, Node: node, Epoch: s.epoch, WriterGeneration: s.writerGeneration, Secret: secret})
	must(err)
	result, err := s.Poll(ctx, node, protocol.PollRequest{Version: protocol.Version, Node: node, Epoch: s.epoch, WriterGeneration: s.writerGeneration, ConfiguredAdapters: []string{}, ResourceFeatures: protocol.ResourceFeatures()})
	must(err)
	now := time.Now().UTC()
	raw, err := json.Marshal(evidence.CapabilityEvidence{TelemetryIdentity: evidence.TelemetryIdentity{Node: node, Epoch: s.epoch, Resource: protocol.TelemetryCapabilityResource, StartedAt: now, ObservedAt: now, SourceAnchor: result.SourceAnchor, RuntimeOrder: protocol.RuntimeOrder{Series: "discovery", Sequence: 1}}, Configured: []string{}, Adapters: []engine.AdapterCapability{}, State: "complete", Network: automaticTestNetwork()})
	must(err)
	typed, feature := protocol.ObservationCompatibility(raw)
	_, err = s.AcceptTelemetry(ctx, node, protocol.TelemetryPublication{TelemetryPosition: protocol.TelemetryPosition{Version: protocol.Version, Node: node, Epoch: s.epoch, Stream: "discovery", Sequence: 1, LastSequence: 1, PayloadSHA256: protocol.Digest(raw)}, Observation: raw, TypedRouteAttachment: typed, ResourceFeature: feature})
	must(err)
	v := ServiceChange{ID: "web", Name: "Web", CatalogEdit: CatalogEdit{WriterGeneration: s.writerGeneration}, Endpoints: []ServiceEndpoint{{ID: "front", Address: "1.1.1.1", Role: "ingress", Protocol: "tcp", Port: 443}}, Bindings: []ServiceBindingSelection{}, PathRunIDs: []string{}}
	_, err = s.SaveService(ctx, v, creationPanelActor("fixture-owner"))
	must(err)
	_, err = s.db.Exec(ctx, `INSERT INTO jobs(id,node,resource,command,fingerprint,state) VALUES ('pending','edge','stl:overlay','{"resource":{"link":{"local":"8.8.4.4/32"}}}','fixture','queued')`)
	must(err)
	read := func(advance time.Duration) []AutomaticTarget {
		tx, at, e := beginBrowse(ctx, s)
		must(e)
		defer tx.Rollback(ctx)
		at = at.Add(advance)
		all, e := s.automaticTargets(ctx, tx, at)
		must(e)
		for _, target := range all {
			ok, e := s.automaticTargetCurrent(ctx, tx, at, target)
			must(e)
			if !ok {
				t.Fatal("eligible target not confirmed", target)
			}
		}
		return all
	}
	targets := read(0)
	if len(targets) != 3 || targets[0].Address != "1.1.1.1" || targets[1].Address != "2606:4700:4700::1111" || targets[2].Port != 443 {
		t.Fatal(targets)
	}
	if got := read(20 * time.Minute); len(got) != 1 || got[0].Service != "web" {
		t.Fatal("expired discovery", got)
	}
	s.publicOptions = PublicCheckOptions{NodeSourceAgeSeconds: 1800, NodeReceiptAgeSeconds: 1800}
	if got := read(20 * time.Minute); len(got) != 3 {
		t.Fatal("extended discovery", got)
	}
	s.publicOptions = PublicCheckOptions{}
	staleSnapshot := func() pgx.Tx {
		t.Helper()
		tx, e := s.db.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead})
		must(e)
		_, e = tx.Exec(ctx, "SELECT id FROM services")
		must(e)
		return tx
	}
	before := staleSnapshot()
	must(s.Revoke(ctx, node))
	if s.lockAutomaticSource(ctx, before, targets[0]) == nil {
		t.Fatal("reserved after node revocation")
	}
	must(before.Rollback(ctx))
	if got := read(0); len(got) != 1 || got[0].Service != "web" {
		t.Fatal("revocation", got)
	}
	before = staleSnapshot()
	v.ExpectedRevision = 1
	v.Retired = true
	_, err = s.SaveService(ctx, v, creationPanelActor("fixture-owner"))
	must(err)
	if s.lockAutomaticSource(ctx, before, targets[2]) == nil {
		t.Fatal("reserved after retirement")
	}
	must(before.Rollback(ctx))
	tx, at, err := beginBrowse(ctx, s)
	must(err)
	defer tx.Rollback(ctx)
	for _, old := range targets {
		current, e := s.automaticTargetCurrent(ctx, tx, at, old)
		must(e)
		if current {
			t.Fatal("stale target still eligible", old)
		}
	}
}
