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
	_, e := s.SaveNodeMetadata(ctx, NodeMetadataChange{CatalogEdit: CatalogEdit{WriterGeneration: s.writerGeneration}, Node: b, Labels: map[string]string{"name": "Private peer label"}, Groups: []string{"fleet-region"}}, actor)
	must(e)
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
	run := protocol.PathRun{ID: "fleet-path", PlanID: "fleet-plan", Revision: 1, WindowSeconds: 10, Directions: []protocol.PathDirection{{Direction: "a_to_b", Sender: protocol.PathEndpoint{Node: a, Address: "192.0.2.1"}, Receiver: protocol.PathEndpoint{Node: b, Address: "192.0.2.2"}, Port: 12345, Protocol: "tcp", DurationSeconds: 1, Streams: 1}}}
	must(s.EnqueuePathRun(ctx, run, actor))
	for _, id := range []string{"fleet-service-one", "fleet-service-two"} {
		_, e = s.SaveService(ctx, ServiceChange{ID: id, Name: id, CatalogEdit: CatalogEdit{WriterGeneration: s.writerGeneration}, Endpoints: []ServiceEndpoint{}, Bindings: []ServiceBindingSelection{{Selection: sel[0], Endpoints: []string{}}}, PathRunIDs: []string{}}, actor)
		must(e)
	}
	_, e = s.SaveService(ctx, ServiceChange{ID: "fleet-path-service", Name: "Path dependency", CatalogEdit: CatalogEdit{WriterGeneration: s.writerGeneration}, Endpoints: []ServiceEndpoint{}, Bindings: []ServiceBindingSelection{}, PathRunIDs: []string{run.ID}}, actor)
	must(e)
	publish := func(node, stream string, sample evidence.TelemetrySample) {
		raw, e := json.Marshal(sample)
		must(e)
		typedRoute, feature := protocol.ObservationCompatibility(raw)
		_, e = s.AcceptTelemetry(ctx, node, protocol.TelemetryPublication{TelemetryPosition: protocol.TelemetryPosition{Version: protocol.Version, Node: node, Epoch: s.epoch, Stream: stream, Sequence: 1, LastSequence: 1, PayloadSHA256: protocol.Digest(raw)}, Observation: raw, TypedRouteAttachment: typedRoute, ResourceFeature: feature})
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
	overview, e := s.ReadMonitoringOverview(ctx)
	must(e)
	if overview.AsOf.IsZero() || !overview.AsOf.Equal(overview.Fleet.Nodes.AsOf) || len(overview.Fleet.Nodes.Items) != 3 {
		t.Fatal("overview and monitoring fleet do not share the snapshot")
	}
	counts := func(values []OperationalCount) map[string]int64 {
		out := map[string]int64{}
		for _, c := range values {
			out[c.State] = c.Count
		}
		return out
	}
	connectionCounts, serviceCounts := counts(overview.Connections), counts(overview.Services)
	if connectionCounts["group"] != 70 || connectionCounts["workflow"] != 1 || serviceCounts["active"] != 3 {
		t.Fatalf("incorrect current catalog counts: %v / %v", connectionCounts, serviceCounts)
	}
	var present, unqualified int64
	for _, entry := range view.Nodes {
		present += entry.Instances.Present
		unqualified += entry.Instances.Unqualified
	}
	if len(overview.Instances) != 1 || overview.Instances[0].Engine != "frp" || overview.Instances[0].Present != present || overview.Instances[0].Unqualified != unqualified || overview.Instances[0].Absent < 1 {
		t.Fatalf("instance aggregation diverges from distinct node authority records: %+v", overview.Instances)
	}
	if r := overview.Fleet.Resources[n]; r == nil || r.Capacity == nil || r.Capacity.Capacity.MemoryUnavailable.UsedFraction == nil || *r.Capacity.Capacity.MemoryUnavailable.UsedFraction != .3 {
		t.Fatalf("missing shared monitoring evidence: %+v", r)
	}

	if len(view.Nodes) != 3 || view.AsOf.IsZero() {
		t.Fatal("wrong selected page", view)
	}
	if x := view.Nodes[a]; *x.Connections != (NodeConnectionCounts{67 + 1, 2}) || x.Discovery.Network() == nil || len(x.Discovery.Network().Addresses) != 2 || x.Resources == nil || x.Resources.Capacity != nil || x.Resources.HistoryAllowed {
		t.Fatalf("bad node a: %+v counts=%+v", x, *x.Connections)
	}
	if x := view.Nodes[b]; *x.Connections != (NodeConnectionCounts{67, 1}) || x.Discovery.Report != nil {
		t.Fatalf("bad node b: %+v counts=%+v", x, *x.Connections)
	}
	if x := view.Nodes[n]; *x.Connections != (NodeConnectionCounts{3, 1}) || *x.Instances != (NodeInstanceCounts{2, 1}) {
		t.Fatalf("bad node c: counts=%+v instances=%+v", *x.Connections, *x.Instances)
	}
	if r := view.Nodes[n].Resources; r == nil || r.Capacity == nil || r.Capacity.Capacity.MemoryUnavailable.UsedFraction == nil || *r.Capacity.Capacity.MemoryUnavailable.UsedFraction != .3 || r.HistoryAllowed || r.Interfaces != nil {
		t.Fatalf("inventory capacity or history scope incorrect: %+v", r)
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
	if len(view.Nodes[a].ConnectionPreview) != 0 || view.Nodes[a].Services != nil || view.Nodes[a].Paths != nil {
		t.Fatal("list unexpectedly loaded detail")
	}
	ownerDetail, e := s.ReadNodeFleetDetail(ctx, a, NodeFleetSelection{Connection: &ConnectionSelection{Kind: "workflow", ID: "pair"}, PathRun: run.ID})
	must(e)
	oa := ownerDetail.Nodes[a]
	if len(oa.ConnectionPreview) != nodeConnectionPreviewSize || oa.ConnectionPreview[0].Peers[0].Name != "Private peer label" || !oa.ConnectionPreview[0].CanDetail || oa.SelectedConnection == nil || oa.SelectedConnection.Evidence.AsOf != ownerDetail.AsOf || oa.Paths == nil || len(oa.Paths.Items) != 1 || oa.SelectedPath == nil || oa.SelectedPath.Intent.ID != run.ID || oa.Services == nil || len(oa.Services.Items) != 1 || oa.Services.Items[0].ID != "fleet-path-service" {
		t.Fatalf("owner detail incorrect: %+v", oa)
	}
	foreign, e := s.ReadNodeFleetDetail(ctx, n, NodeFleetSelection{Connection: &ConnectionSelection{Kind: "workflow", ID: "pair"}, PathRun: run.ID})
	must(e)
	f := foreign.Nodes[n]
	if !f.ConnectionUnavailable || !f.PathUnavailable || f.SelectedConnection != nil || f.SelectedPath != nil || len(f.Services.Items) != 2 || len(f.Paths.Items) != 0 {
		t.Fatal("foreign selection not rejected", f)
	}
	services, e := s.ListServices(ctx, BrowseQuery{Node: n, Limit: 1})
	must(e)
	if len(services.Items) != 1 || services.NextCursor == "" || !services.Items[0].CanDetail {
		t.Fatal("service dependency filter did not page", services)
	}
	services2, e := s.ListServices(ctx, BrowseQuery{Node: n, Limit: 1, Cursor: services.NextCursor})
	must(e)
	if len(services2.Items) != 1 || services.Items[0].ID == services2.Items[0].ID {
		t.Fatal("service dependency pagination failed", services2)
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
	if x := scoped.Nodes[a]; x.Discovery != nil || x.Instances != nil || x.Resources != nil || *x.Connections != (NodeConnectionCounts{67, 1}) {
		t.Fatalf("wrong human a scope %+v", x)
	}
	if x := scoped.Nodes[n]; x.Connections != nil || x.Discovery != nil || *x.Instances != (NodeInstanceCounts{1, 0}) || x.Resources == nil || x.Resources.Capacity == nil || x.Resources.HistoryAllowed || x.Resources.Interfaces != nil {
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
	hidden, e := h.ReadNodeFleetDetail(ctx, session, a, NodeFleetSelection{Connection: &ConnectionSelection{Kind: "workflow", ID: "pair"}, PathRun: run.ID})
	must(e)
	ha := hidden.Nodes[a]
	if len(ha.ConnectionPreview) != nodeConnectionPreviewSize || ha.ConnectionPreview[0].CanDetail || ha.ConnectionPreview[0].Peers[0].Name != b || ha.ConnectionPreview[0].Peers[0].CanDetail || !ha.ConnectionUnavailable || !ha.PathUnavailable || ha.Paths != nil || ha.Services != nil {
		t.Fatal("independent grant bypass", ha)
	}
	// Monitoring uses the same current grants and resource frontier on a
	// bounded catalog page. The list grant alone does not reveal gauges.
	ownerMonitor, e := s.ReadMonitoringFleet(ctx, BrowseQuery{Search: "Private peer label", Group: "fleet-region"})
	must(e)
	if len(ownerMonitor.Nodes.Items) != 1 || ownerMonitor.Nodes.Items[0].Node != b || ownerMonitor.Resources[b] == nil || ownerMonitor.Resources[b].Capacity != nil || ownerMonitor.Links[b] == nil {
		t.Fatal("wrong filtered owner monitoring", ownerMonitor)
	}
	ownerMonitor, e = s.ReadMonitoringFleet(ctx, BrowseQuery{Search: n})
	must(e)
	if len(ownerMonitor.Nodes.Items) != 1 || ownerMonitor.Resources[n].Capacity == nil || ownerMonitor.Resources[n].HistoryAllowed || ownerMonitor.Resources[n].Interfaces != nil || !ownerMonitor.Resources[n].Selection.SnapshotAt.Equal(ownerMonitor.Nodes.AsOf) {
		t.Fatal("monitoring did not reuse exact gauge snapshot", ownerMonitor)
	}
	monitorQ := BrowseQuery{Limit: 1}
	monitor, e := h.ReadMonitoringFleet(ctx, session, monitorQ)
	must(e)
	if len(monitor.Nodes.Items) != 1 || monitor.Nodes.Items[0].Node != a || monitor.Resources[a] != nil || monitor.Links[a] != nil || monitor.Nodes.NextCursor == "" {
		t.Fatal("ungranted monitoring data or bad cursor", monitor)
	}
	monitorQ.Cursor = monitor.Nodes.NextCursor
	monitor, e = h.ReadMonitoringFleet(ctx, session, monitorQ)
	must(e)
	if len(monitor.Nodes.Items) != 1 || monitor.Nodes.Items[0].Node != n || monitor.Resources[n] == nil || monitor.Resources[n].Capacity == nil || monitor.Links[n] == nil || monitor.Nodes.NextCursor != "" {
		t.Fatal("monitoring scoped page mismatch", monitor)
	}
	// Re-read current grants without requiring a new login.
	updated := account
	updated.Revision = diagnostic.NewRequestID()
	updated.Grants = append(append([]AccessGrant{}, grants...), AccessGrant{Operation: "capabilities", Node: a, Resource: "*"}, AccessGrant{Operation: "history", Node: n, Resource: protocol.TelemetryNodeResource},
		AccessGrant{Operation: "node", Node: b, Resource: "*"},
		AccessGrant{Operation: "connection_detail", Node: a, Resource: "*"}, AccessGrant{Operation: "connection_detail", Node: b, Resource: "*"},
		AccessGrant{Operation: "services", Node: "*", Resource: "service:fleet-service-one"}, AccessGrant{Operation: "services", Node: n, Resource: "frp:present"},
		AccessGrant{Operation: "path_run", Node: a, Resource: "*"}, AccessGrant{Operation: "path_run", Node: b, Resource: "*"})
	account, e = s.SaveHumanAccount(ctx, HumanAccountChange{HumanAccount: updated, ExpectedRevision: account.Revision}, actor)
	must(e)
	if _, e = h.ReadMonitoringFleet(ctx, session, monitorQ); !errors.Is(e, ErrBrowseQuery) {
		t.Fatal("monitoring cursor survived grant revision", e)
	}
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
	granted, e := h.ReadNodeFleetDetail(ctx, session, a, NodeFleetSelection{Connection: &ConnectionSelection{Kind: "workflow", ID: "pair"}, PathRun: run.ID})
	must(e)
	ga := granted.Nodes[a]
	if !ga.ConnectionPreview[0].CanDetail || ga.ConnectionPreview[0].Peers[0].Name != "Private peer label" || !ga.ConnectionPreview[0].Peers[0].CanDetail || ga.SelectedConnection == nil || ga.SelectedPath == nil || ga.Paths != nil {
		t.Fatal("detail-only grant did not qualify", ga)
	}
	restricted, e = h.ReadNodeFleetDetail(ctx, session, n, NodeFleetSelection{})
	must(e)
	gs := restricted.Nodes[n].Services
	if gs == nil || len(gs.Items) != 1 || gs.Items[0].ID != "fleet-service-one" || gs.Items[0].CanDetail {
		t.Fatal("service scope/filter not conjunctive", gs)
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
	// Independent engine inventory: exact current record precedence,
	// native-only pagination, and separate runtime authorization.
	anchor = poll(n).SourceAnchor
	now = time.Now().UTC()
	dep, e := s.ResolvePathDependency(ctx, n, "frp:present")
	must(e)
	publish(n, "fleet-frp-runtime", evidence.ManagedFRPEvidence{
		TelemetryIdentity: evidence.TelemetryIdentity{Node: n, Epoch: s.epoch, Resource: "frp:present", StartedAt: now, ObservedAt: now, SourceAnchor: anchor, RuntimeOrder: protocol.RuntimeOrder{Series: "fleet-frp", Sequence: 1}},
		Fence:             fleetPtr(dep.Fence), SpecSHA256: dep.SpecSHA256, PeerState: "unmeasured", ServiceState: "unmeasured",
		Reading: &engine.FRPRuntimeReading{Role: "server", ConfigurationState: "verified", UnitActiveState: "active", MainPID: fleetPtr(12), ProcessState: "verified", Sockets: &engine.FRPSocketReading{Complete: true, Control: engine.ListenerEvidence{State: "verified", OwnedMatch: true}}},
	})
	// Verify a qualified observed component failure for Backhaul and
	// exclusion of address authority keys before native pagination.
	backhaul := protocol.Resource{Engine: "backhaul", Instance: "fleet-bh", Backhaul: &protocol.Backhaul{Role: "client", Transport: "tcp", Tunnel: "127.0.0.1:24901", Credential: "fixture-ref"}}
	must(s.Enqueue(ctx, protocol.Command{ID: "fleet-bh-ensure", Node: n, Action: "ensure", Resource: backhaul}, actor))
	must(s.Enqueue(ctx, protocol.Command{ID: "fleet-address", Node: n, Action: "ensure", Resource: protocol.Resource{Engine: "address", Instance: "fleet-address", Address: &protocol.LogicalAddress{IP: "192.0.2.77"}}}, actor))
	bhPoll, e := s.Poll(ctx, n, protocol.PollRequest{Version: protocol.Version, Node: n, Epoch: s.epoch, WriterGeneration: s.writerGeneration, ConfiguredAdapters: []string{"frp", "backhaul", "address"}, ResourceFeatures: protocol.ResourceFeatures()})
	must(e)
	dispatched := false
	for _, cmd := range bhPoll.Commands {
		if cmd.ID != "fleet-bh-ensure" {
			continue
		}
		r := protocol.NewReceipt(cmd, "verified", "synthetic backhaul fixture")
		r.Observed = "present"
		must(s.AcceptReceipt(ctx, n, r))
		dispatched = true
	}
	if !dispatched {
		t.Fatal("missing backhaul fixture command")
	}
	bhDep, e := s.ResolvePathDependency(ctx, n, backhaul.Key())
	must(e)
	now = time.Now().UTC()
	publish(n, "fleet-backhaul-runtime", evidence.ManagedBackhaulEvidence{
		Node: n, Epoch: s.epoch, Resource: backhaul.Key(), StartedAt: now, ObservedAt: now, SourceAnchor: bhPoll.SourceAnchor, RuntimeOrder: protocol.RuntimeOrder{Series: "fleet-bh", Sequence: 1},
		Fence: fleetPtr(bhDep.Fence), SpecSHA256: bhDep.SpecSHA256, PeerState: "unmeasured", ServiceState: "unmeasured",
		Reading: &engine.BackhaulRuntimeReading{Role: "client", Transport: backhaul.Backhaul.EvidenceTransport(), ConfigurationState: "verified", UnitActiveState: "failed", MainPID: fleetPtr(0), ProcessState: "no_main_pid"},
	})
	instances := map[string]MonitoringInstance{}
	var firstCursor string
	for cursor := ""; ; {
		page, e := s.ReadMonitoringInstances(ctx, BrowseQuery{Node: n, Limit: 1, Cursor: cursor})
		must(e)
		if len(page.Items) != 1 {
			t.Fatal("native instance pagination", page)
		}
		item := page.Items[0]
		if _, ok := instances[item.Resource]; ok {
			t.Fatal("duplicate native identity", item.Resource)
		}
		instances[item.Resource] = item
		if firstCursor == "" {
			firstCursor = page.NextCursor
		}
		if page.NextCursor == "" {
			break
		}
		cursor = page.NextCursor
	}
	if len(instances) != 5 || instances[backhaul.Key()].LocalState != "local_not_ready" || instances["frp:gone"].RecordState != "retained_absent" ||
		instances["frp:returned"].Selection == nil || instances["frp:returned"].Selection.Source != "returned" ||
		instances["frp:pending"].RecordState != "unobserved" || instances["frp:present"].LocalState != "local_ready" {
		t.Fatalf("incorrect native evidence projection: %+v", instances)
	}
	if _, e = s.ListResources(ctx, BrowseQuery{Node: n, Limit: 1, Cursor: firstCursor}); !errors.Is(e, ErrBrowseQuery) {
		t.Fatal("monitoring cursor accepted by different catalog", e)
	}
	limitedInstances, e := h.ReadMonitoringInstances(ctx, session, BrowseQuery{Node: n})
	must(e)
	if len(limitedInstances.Items) != 1 || limitedInstances.Items[0].Resource != "frp:present" ||
		limitedInstances.Items[0].LocalState != "not_read" || limitedInstances.Items[0].Runtime != nil ||
		limitedInstances.Items[0].Selection != nil || limitedInstances.Items[0].CanDiagnose {
		t.Fatal("resource grant implied diagnosis", limitedInstances)
	}
	// Deliberate timestamp alterations in this private fixture only.
	// Overview and browse filters must use the same classification, not
	// treat a stale/future contact as a confirmed outage.
	_, e = s.db.Exec(ctx, "UPDATE nodes SET last_seen=clock_timestamp()-interval '10 minutes' WHERE id=$1", b)
	must(e)
	_, e = s.db.Exec(ctx, "UPDATE nodes SET last_seen=clock_timestamp()+interval '10 minutes' WHERE id=$1", n)
	must(e)
	overview, e = s.ReadMonitoringOverview(ctx)
	must(e)
	contactCounts := counts(overview.Contacts)
	for state, id := range map[string]string{"recent": a, "stale": b, "unknown": n} {
		p, e := s.ReadMonitoringFleet(ctx, BrowseQuery{Contact: state, Limit: 1})
		must(e)
		if contactCounts[state] != 1 || len(p.Nodes.Items) != 1 || p.Nodes.Items[0].Node != id || p.Nodes.NextCursor != "" {
			t.Fatal("contact filter/count disagreement", state, contactCounts, p.Nodes)
		}
	}
	noForeign, e := h.ReadMonitoringFleet(ctx, session, BrowseQuery{Contact: "stale"})
	must(e)
	if len(noForeign.Nodes.Items) != 0 {
		t.Fatal("contact filter exposed foreign node")
	}
	p, e := s.ReadMonitoringFleet(ctx, BrowseQuery{Limit: 1})
	must(e)
	if _, e = s.ReadMonitoringFleet(ctx, BrowseQuery{Limit: 1, Contact: "recent", Cursor: p.Nodes.NextCursor}); !errors.Is(e, ErrBrowseQuery) {
		t.Fatal("contact filter failed to bind cursor", e)
	}
	t.Log("MONITORING_OPERATIONS_POSTGRES_PASS: exact native FRP readiness and Backhaul component failure, native-only pagination, current record precedence, native cursor isolation, independent authorization, fleet contact aggregate and scoped filters")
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
