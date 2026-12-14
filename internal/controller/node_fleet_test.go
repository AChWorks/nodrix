package controller

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/alexedwards/argon2id"
	"github.com/jackc/pgx/v5"
)

func fleetPtr[T any](v T) *T { return &v }
func fleetReading[T any](v T) evidence.ResourceReading[T] {
	return evidence.ResourceReading[T]{State: "observed", Value: &v}
}

func TestNodeFleetPostgres(t *testing.T) {
	dsn := os.Getenv("NODRIX_TEST_NODE_FLEET_DSN")
	if dsn == "" {
		t.Skip("requires dedicated private PostgreSQL node fleet fixture")
	}
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil || cfg.Database != "nodrix_stage_b_test_node_fleet" || !filepath.IsAbs(cfg.Host) || cfg.Password != "" {
		t.Fatal("select empty private socket database")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	c, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	var tables int
	err = c.QueryRow(ctx, "SELECT count(*) FROM pg_catalog.pg_tables WHERE schemaname='public'").Scan(&tables)
	c.Close(ctx)
	if err != nil || tables != 0 {
		t.Fatal("fixture not empty", err)
	}
	s, err := Open(ctx, dsn, "fleet-epoch")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	must := func(e error) {
		t.Helper()
		if e != nil {
			t.Fatal(e)
		}
	}
	const a, b, n = "fleet-a", "fleet-b", "fleet-c"
	for _, id := range []string{a, b, n} {
		cert, secret := protocol.Digest([]byte(id)), id+"-fixture-only-enrollment-secret"
		must(s.Register(ctx, protocol.NodeRegistration{Node: id, CertificateSHA256: cert, JoinSHA256: protocol.Digest([]byte(secret)), ExpiresAt: time.Now().Add(time.Hour).UTC().Format(time.RFC3339)}))
		_, e := s.Join(ctx, cert, protocol.Join{Version: protocol.Version, Node: id, Epoch: s.epoch, WriterGeneration: s.writerGeneration, Secret: secret})
		must(e)
	}
	resource := func(id string, port int) protocol.Resource {
		return protocol.Resource{Engine: "frp", Instance: id, FRP: &protocol.FRP{Credential: "fixture-ref", Server: &protocol.FRPServer{Control: fmt.Sprintf("127.0.0.1:%d", port)}}}
	}
	actor := creationPanelActor("fixture-owner")
	ab := CreationPair{a, b}
	draft := PairCreationDraft{WorkflowID: "pair", Name: "Paired workflow", Pair: ab, Transfer: []PairEndpoint{{Node: a, Resource: resource("workflow", 24001)}}}
	review, e := s.PreviewPanelCreationPair(ctx, draft, "fixture-owner")
	must(e)
	_, e = s.ConfirmPanelCreation(ctx, review, "fixture-owner")
	must(e)
	group := func(id string, pair CreationPair) ConnectionChange {
		v := ConnectionChange{ID: id, CatalogEdit: CatalogEdit{WriterGeneration: s.writerGeneration}, ConnectionDocument: ConnectionDocument{Name: id, Pair: &pair, Members: []InspectSelection{}}}
		_, e := s.SaveConnection(ctx, v, actor)
		must(e)
		return v
	}
	// Same ID in distinct namespaces, many groups involving the same
	// peer and another independent peer; exceed the internal scan batch.
	group("pair", ab)
	for i := 0; i < 65; i++ {
		group(fmt.Sprintf("group-%03d", i), ab)
	}
	group("third", CreationPair{a, n})
	retired := group("retired", CreationPair{b, n})
	retired.ExpectedRevision = 1
	retired.Retired = true
	_, e = s.SaveConnection(ctx, retired, actor)
	must(e)
	for i, id := range []string{"present", "gone", "returned", "pending"} {
		must(s.Enqueue(ctx, protocol.Command{ID: "ensure-" + id, Node: n, Action: "ensure", Resource: resource(id, 24100+i)}, actor))
	}
	poll := func(node string) protocol.PollResult {
		r, e := s.Poll(ctx, node, protocol.PollRequest{Version: protocol.Version, Node: node, Epoch: s.epoch, WriterGeneration: s.writerGeneration, ConfiguredAdapters: []string{"frp"}, ResourceFeatures: protocol.ResourceFeatures()})
		must(e)
		return r
	}
	for _, cmd := range poll(n).Commands {
		if cmd.ID == "ensure-pending" {
			continue
		}
		r := protocol.NewReceipt(cmd, "verified", "synthetic fixture receipt")
		r.Observed = "present"
		must(s.AcceptReceipt(ctx, n, r))
	}
	// These two deliberately composed retained-record states test the
	// count's read-side precedence only, without native effects. Valid
	// typed ensure rows above supply the native spec/receipt provenance.
	for _, id := range []string{"gone", "returned"} {
		_, e = s.db.Exec(ctx, "INSERT INTO local_evidence(node,id,command,receipt) SELECT node,id,command,receipt FROM jobs WHERE id=$1", "ensure-"+id)
		must(e)
		_, e = s.db.Exec(ctx, "INSERT INTO returned_state(node,resource,fence,spec,present,operation_id) SELECT node,resource,verified_fence,spec,true,operation_id FROM desired WHERE node=$1 AND resource=$2", n, "frp:"+id)
		must(e)
	}
	_, e = s.db.Exec(ctx, "UPDATE desired SET present=false WHERE node=$1 AND resource='frp:gone'", n)
	must(e)
	_, e = s.db.Exec(ctx, "UPDATE resource_authority SET fence=fence+1 WHERE node=$1 AND resource='frp:returned'", n)
	must(e)
	_, e = s.db.Exec(ctx, "UPDATE returned_state SET fence=fence+1 WHERE node=$1 AND resource='frp:returned'", n)
	must(e)
	// Shared native membership is counted once by exact authority key.
	page, e := s.ListResources(ctx, BrowseQuery{Node: n, Search: "frp:present"})
	must(e)
	sel := ConnectionSelectableMembers(page)
	if len(sel) != 1 {
		t.Fatal("missing retained present member", page)
	}
	for _, id := range []string{"member-one", "member-two"} {
		_, e = s.SaveConnection(ctx, ConnectionChange{ID: id, CatalogEdit: CatalogEdit{WriterGeneration: s.writerGeneration}, ConnectionDocument: ConnectionDocument{Name: id, Members: sel}}, actor)
		must(e)
	}
	publish := func(node, stream string, sample evidence.TelemetrySample) {
		raw, e := json.Marshal(sample)
		must(e)
		_, e = s.AcceptTelemetry(ctx, node, protocol.TelemetryPublication{TelemetryPosition: protocol.TelemetryPosition{Version: protocol.Version, Node: node, Epoch: s.epoch, Stream: stream, Sequence: 1, LastSequence: 1, PayloadSHA256: protocol.Digest(raw)}, Observation: raw})
		must(e)
	}
	anchor := poll(a).SourceAnchor
	now := time.Now().UTC()
	cap := evidence.CapabilityEvidence{TelemetryIdentity: evidence.TelemetryIdentity{Node: a, Epoch: s.epoch, Resource: protocol.TelemetryCapabilityResource, StartedAt: now, ObservedAt: now, SourceAnchor: anchor, RuntimeOrder: protocol.RuntimeOrder{Series: "fleet-discovery", Sequence: 1}}, Configured: []string{}, Adapters: []engine.AdapterCapability{}, State: "complete", Network: &engine.ConnectionNetwork{AddressState: "observed", RouteState: "unknown", BindState: "unknown", Addresses: []engine.ConnectionAddress{{Interface: "eth-fixture", Prefix: "192.0.2.11/24", Candidate: true}, {Interface: "eth-fixture", Prefix: "2001:db8::11/64", Candidate: true}}, Routes: []string{}, Binds: []string{}}}
	publish(a, "fleet-discovery", cap)
	anchor = poll(n).SourceAnchor
	now = time.Now().UTC()
	sample := evidence.NodeResourceEvidence{Node: n, Epoch: s.epoch, Resource: protocol.TelemetryNodeResource, StartedAt: now, ObservedAt: now, SourceAnchor: anchor, BootID: fleetReading("boot"), MountNamespace: fleetReading("mnt:[1]"), NetworkNamespace: fleetReading("net:[2]"), TimeNamespace: fleetReading("time:[3]"), CPU: fleetReading(evidence.NodeCPUReading{Source: "linux_proc_stat", LogicalCPUs: fleetPtr(uint64(4))}), Memory: fleetReading(evidence.NodeMemoryReading{Source: "linux_proc_meminfo", Total: fleetPtr(uint64(100_000_000)), Available: fleetPtr(uint64(70_000_000))}), Network: fleetReading(evidence.NodeNetworkReading{Source: "linux_proc_net_dev", Interfaces: []evidence.NodeInterfaceReading{{Name: "eth-fixture-private", State: "observed", Ingress: evidence.NodeNetworkDirection{DirectionCounters: engine.DirectionCounters{Bytes: fleetPtr(uint64(123456))}}, Egress: evidence.NodeNetworkDirection{DirectionCounters: engine.DirectionCounters{Bytes: fleetPtr(uint64(0))}}}}}), Filesystems: []evidence.NodeFilesystemObservation{}}
	publish(n, "fleet-capacity", sample)
	view, e := s.ReadNodeFleet(ctx, []string{n, a, b, a}, false)
	must(e)
	if len(view.Nodes) != 3 || view.AsOf.IsZero() {
		t.Fatal("wrong selected page", view)
	}
	if x := view.Nodes[a]; *x.Connections != (NodeConnectionCounts{67 + 1, 2}) || x.Discovery.Network() == nil || len(x.Discovery.Network().Addresses) != 2 || x.Resources != nil {
		t.Fatalf("bad node a: %+v counts=%+v", x, *x.Connections)
	}
	if x := view.Nodes[b]; *x.Connections != (NodeConnectionCounts{67, 1}) || x.Discovery.Report != nil {
		t.Fatalf("bad node b: %+v counts=%+v", x, *x.Connections)
	}
	if x := view.Nodes[n]; *x.Connections != (NodeConnectionCounts{3, 1}) || *x.Instances != (NodeInstanceCounts{2, 1}) {
		t.Fatalf("bad node c: counts=%+v instances=%+v", *x.Connections, *x.Instances)
	}
	// An independent exact catalog scan agrees across every visible page.
	count := 0
	cursor := ""
	for {
		p, e := s.ListConnections(ctx, BrowseQuery{Node: a, State: "active", Limit: 7, Cursor: cursor})
		must(e)
		count += len(p.Items)
		if p.NextCursor == "" {
			break
		}
		if p.NextCursor == cursor {
			t.Fatal("cursor did not advance")
		}
		cursor = p.NextCursor
	}
	if count != view.Nodes[a].Connections.Connections {
		t.Fatal("catalog count disagreement", count)
	}
	detail, e := s.ReadNodeFleet(ctx, []string{n}, true)
	must(e)
	rs := detail.Nodes[n].Resources
	if rs == nil || rs.Capacity == nil || rs.Capacity.Capacity.MemoryUnavailable.UsedFraction == nil || *rs.Capacity.Capacity.MemoryUnavailable.UsedFraction != .3 || rs.LogicalCPUs == nil || *rs.LogicalCPUs != 4 || len(rs.Interfaces) != 1 {
		t.Fatalf("detail resources missing %+v", rs)
	}
	if _, e = s.ReadNodeFleet(ctx, []string{"missing"}, false); !errors.Is(e, pgx.ErrNoRows) {
		t.Fatal("missing node became zero", e)
	}
	// Human supplements follow the existing independent operation grants,
	// not just the fact that a node was visible in the initial list.
	hash, e := argon2id.CreateHash("fleet-test-password", argon2id.DefaultParams)
	must(e)
	grants := []AccessGrant{
		{Operation: "nodes", Node: a, Resource: "*"}, {Operation: "nodes", Node: n, Resource: "*"},
		{Operation: "node", Node: a, Resource: "*"}, {Operation: "node", Node: n, Resource: "*"},
		{Operation: "connections", Node: a, Resource: "*"}, {Operation: "connections", Node: b, Resource: "*"},
		{Operation: "resources", Node: n, Resource: "frp:present"},
		{Operation: "capacity", Node: n, Resource: protocol.TelemetryNodeResource},
	}
	account, e := s.SaveHumanAccount(ctx, HumanAccountChange{HumanAccount: HumanAccount{ID: "fleet-reader", Revision: diagnostic.NewRequestID(), Enabled: true, Grants: grants}, PasswordHash: hash}, actor)
	must(e)
	session, e := s.AuthenticateHuman(ctx, account.ID, "fleet-test-password")
	must(e)
	h, e := s.NewHumanAccess(nil)
	must(e)
	scoped, e := h.ReadNodeFleet(ctx, session, []string{a, n}, false)
	must(e)
	if x := scoped.Nodes[a]; x.Discovery != nil || x.Instances != nil || *x.Connections != (NodeConnectionCounts{67, 1}) {
		t.Fatalf("wrong human a scope %+v", x)
	}
	if x := scoped.Nodes[n]; x.Connections != nil || x.Discovery != nil || *x.Instances != (NodeInstanceCounts{1, 0}) {
		t.Fatalf("wrong human c scope %+v", x)
	}
	if _, e = h.ReadNodeFleet(ctx, session, []string{b}, false); !errors.Is(e, ErrDenied) {
		t.Fatal("foreign node exposed", e)
	}
	restricted, e := h.ReadNodeFleet(ctx, session, []string{n}, true)
	must(e)
	rr := restricted.Nodes[n].Resources
	if rr == nil || rr.Capacity == nil || rr.HistoryAllowed || rr.LogicalCPUs != nil || len(rr.Interfaces) != 0 {
		t.Fatal("capacity grant exposed history", rr)
	}
	// Re-read current grants without requiring a new login.
	updated := account
	updated.Revision = diagnostic.NewRequestID()
	updated.Grants = append(grants, AccessGrant{Operation: "capabilities", Node: a, Resource: "*"}, AccessGrant{Operation: "history", Node: n, Resource: protocol.TelemetryNodeResource})
	account, e = s.SaveHumanAccount(ctx, HumanAccountChange{HumanAccount: updated, ExpectedRevision: account.Revision}, actor)
	must(e)
	scoped, e = h.ReadNodeFleet(ctx, session, []string{a}, false)
	must(e)
	if scoped.Nodes[a].Discovery.Network() == nil {
		t.Fatal("current capability grant not applied")
	}
	restricted, e = h.ReadNodeFleet(ctx, session, []string{n}, true)
	must(e)
	if rr = restricted.Nodes[n].Resources; !rr.HistoryAllowed || len(rr.Interfaces) != 1 {
		t.Fatal("current history grant not applied")
	}
	updated = account
	updated.Revision = diagnostic.NewRequestID()
	updated.Grants = grants
	_, e = s.SaveHumanAccount(ctx, HumanAccountChange{HumanAccount: updated, ExpectedRevision: account.Revision}, actor)
	must(e)
	scoped, e = h.ReadNodeFleet(ctx, session, []string{a}, false)
	must(e)
	if scoped.Nodes[a].Discovery != nil {
		t.Fatal("revoked capability still disclosed")
	}
	t.Log("NODE_FLEET_POSTGRES_PASS: batched exact catalog, distinct peers, shared membership, current-fence precedence, scoped counts/addresses/capacity/history and live grant change")
}

func TestNodeFleetUnqualifiedObservation(t *testing.T) {
	sample := evidence.CapabilityEvidence{Network: &engine.ConnectionNetwork{AddressState: "observed"}}
	r := retainedResult{selection: RetainedSelection{State: "partial_retained"}, candidate: &SourceObservationAssessment{Observation: sample}}
	if d := fleetDiscovery(r); d.Report != nil || d.Network() != nil {
		t.Fatal("partial retained frontier promoted to selected addresses")
	}
	r.selection.State = "unique_retained"
	if fleetDiscovery(r).Report == nil {
		t.Fatal("unique retained observation lost")
	}
}
