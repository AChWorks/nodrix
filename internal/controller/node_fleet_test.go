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

	"github.com/AChWorks/nodrix/internal/artifact"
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
	publish(n, "fleet-instance-discovery", evidence.CapabilityEvidence{
		TelemetryIdentity: evidence.TelemetryIdentity{Node: n, Epoch: s.epoch, Resource: protocol.TelemetryCapabilityResource, StartedAt: now, ObservedAt: now, SourceAnchor: anchor, RuntimeOrder: protocol.RuntimeOrder{Series: "fleet-instance-discovery", Sequence: 1}},
		Configured:        []string{"frp"}, State: "complete",
		Adapters: []engine.AdapterCapability{{Adapter: "frp", StartedAt: now, ObservedAt: now, Qualification: "needs_validation", Profiles: []engine.ModeProfile{}, Checks: []engine.CapabilityCheck{}, RoleArtifacts: []engine.RoleArtifactEvidence{{Role: "server", Artifact: engine.ArtifactEvidence{Version: "fixture-version"}}}}},
	})
	sample := evidence.NodeResourceEvidence{Node: n, Epoch: s.epoch, Resource: protocol.TelemetryNodeResource, StartedAt: now, ObservedAt: now, SourceAnchor: anchor, BootID: fleetReading("boot"), MountNamespace: fleetReading("mnt:[1]"), NetworkNamespace: fleetReading("net:[2]"), TimeNamespace: fleetReading("time:[3]"), CPU: fleetReading(evidence.NodeCPUReading{Source: "linux_proc_stat", LogicalCPUs: fleetPtr(uint64(4))}), Memory: fleetReading(evidence.NodeMemoryReading{Source: "linux_proc_meminfo", Total: fleetPtr(uint64(100_000_000)), Available: fleetPtr(uint64(70_000_000))}), Network: fleetReading(evidence.NodeNetworkReading{Source: "linux_proc_net_dev", Interfaces: []evidence.NodeInterfaceReading{{Name: "eth-fixture-private", State: "observed", Ingress: evidence.NodeNetworkDirection{DirectionCounters: engine.DirectionCounters{Bytes: fleetPtr(uint64(123456))}}, Egress: evidence.NodeNetworkDirection{DirectionCounters: engine.DirectionCounters{Bytes: fleetPtr(uint64(0))}}}}}), Filesystems: []evidence.NodeFilesystemObservation{}}
	publish(n, "fleet-capacity", sample)
	txCPU, atCPU, e := beginBrowse(ctx, s)
	must(e)
	countedCPU := &instanceGroupCountingTx{Tx: txCPU}
	for _, ids := range [][]string{{n}, {a, b, n}} {
		entries := map[string]*NodeFleetEntry{}
		for _, id := range ids {
			entries[id] = &NodeFleetEntry{}
		}
		countedCPU.queries = 0
		must(s.readFleetCPU(ctx, countedCPU, atCPU, ids, nil, entries))
		if countedCPU.queries > 4 {
			t.Fatal("CPU query count grew with page size", len(ids), countedCPU.queries)
		}
		if entries[n].CPU == nil || entries[n].CPU.Fraction != nil {
			t.Fatal("single sample must not produce a CPU interval", entries[n].CPU)
		}
	}
	must(txCPU.Rollback(ctx))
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
	if connectionCounts["group"] != 69 || connectionCounts["workflow"] != 1 || serviceCounts["active"] != 3 {
		t.Fatalf("incorrect current catalog counts: %v / %v", connectionCounts, serviceCounts)
	}
	workflow, e := s.ListConnections(ctx, BrowseQuery{Search: "Paired workflow", State: "active", Limit: 10})
	must(e)
	if len(workflow.Items) != 1 || workflow.Items[0].Progress == nil || counts(overview.WorkflowProgress)[workflow.Items[0].Progress.State] != 1 {
		t.Fatalf("workflow progress diverges from catalog: %+v / %+v", overview.WorkflowProgress, workflow.Items)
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
	if oa.PathNodeNames[b] != "Private peer label" {
		t.Fatal("owner path endpoint name missing", oa.PathNodeNames)
	}
	foreign, e := s.ReadNodeFleetDetail(ctx, n, NodeFleetSelection{Connection: &ConnectionSelection{Kind: "workflow", ID: "pair"}, PathRun: run.ID})
	must(e)
	f := foreign.Nodes[n]
	if !f.ConnectionUnavailable || !f.PathUnavailable || f.SelectedConnection != nil || f.SelectedPath != nil || len(f.Services.Items) != 2 || len(f.Paths.Items) != 0 {
		t.Fatal("foreign selection not rejected", f)
	}
	services, e := s.ListServices(ctx, BrowseQuery{Node: n, Limit: 1})
	must(e)
	if len(services.Items) != 1 || services.NextCursor == "" || !services.Items[0].CanDetail || services.Items[0].Detail == nil {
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
	if _, e = h.ReadEngineDiscovery(ctx, session, "", "", 1); !errors.Is(e, ErrDenied) {
		t.Fatal("resource grant implied capability discovery", e)
	}
	names, e := h.PathNodeNames(ctx, session, []string{a, b})
	must(e)
	if _, ok := names[b]; ok {
		t.Fatal("path name lookup exposed ungranted peer", names)
	}
	scoped, e := h.ReadNodeFleet(ctx, session, []string{a, n}, false)
	must(e)
	if x := scoped.Nodes[a]; x.Discovery != nil || x.Instances != nil || x.Resources != nil || x.CPU != nil || *x.Connections != (NodeConnectionCounts{67, 1}) {
		t.Fatalf("wrong human a scope %+v", x)
	}
	if x := scoped.Nodes[n]; x.Connections != nil || x.Discovery != nil || x.CPU != nil || *x.Instances != (NodeInstanceCounts{1, 0}) || x.Resources == nil || x.Resources.Capacity == nil || x.Resources.HistoryAllowed || x.Resources.Interfaces != nil {
		t.Fatalf("wrong human c scope %+v", x)
	}
	if _, e = h.ReadNodeFleet(ctx, session, []string{b}, false); !errors.Is(e, ErrDenied) {
		t.Fatal("foreign node exposed", e)
	}
	restricted, e := h.ReadNodeFleet(ctx, session, []string{n}, true)
	must(e)
	rr := restricted.Nodes[n].Resources
	if restricted.Nodes[n].CPU != nil || rr == nil || rr.Capacity == nil || rr.HistoryAllowed || rr.LogicalCPUs != nil || len(rr.Interfaces) != 0 {
		t.Fatal("capacity grant exposed history", rr)
	}
	hidden, e := h.ReadNodeFleetDetail(ctx, session, a, NodeFleetSelection{Connection: &ConnectionSelection{Kind: "workflow", ID: "pair"}, PathRun: run.ID})
	must(e)
	ha := hidden.Nodes[a]
	if len(ha.ConnectionPreview) != nodeConnectionPreviewSize || ha.ConnectionPreview[0].CanDetail || ha.ConnectionPreview[0].Peers[0].Name != b || ha.ConnectionPreview[0].Peers[0].CanDetail || !ha.ConnectionUnavailable || !ha.PathUnavailable || ha.Paths != nil || ha.Services != nil {
		t.Fatal("independent grant bypass", ha)
	}
	pathGrants := append(append([]AccessGrant{}, grants...), AccessGrant{Operation: "path_runs", Node: "*", Resource: "*"})
	pathAccount := account
	pathAccount.Revision = diagnostic.NewRequestID()
	pathAccount.Grants = pathGrants
	account, e = s.SaveHumanAccount(ctx, HumanAccountChange{HumanAccount: pathAccount, ExpectedRevision: account.Revision}, actor)
	must(e)
	pathDetail, e := h.ReadNodeFleetDetail(ctx, session, a, NodeFleetSelection{})
	must(e)
	if pathDetail.Nodes[a].Paths == nil || len(pathDetail.Nodes[a].Paths.Items) != 1 || pathDetail.Nodes[a].PathNodeNames[b] != "" {
		t.Fatal("path listing exposed an ungranted node name", pathDetail.Nodes[a])
	}
	pathAccount = account
	pathAccount.Revision = diagnostic.NewRequestID()
	pathAccount.Grants = append(pathGrants, AccessGrant{Operation: "node", Node: b, Resource: "*"})
	account, e = s.SaveHumanAccount(ctx, HumanAccountChange{HumanAccount: pathAccount, ExpectedRevision: account.Revision}, actor)
	must(e)
	pathDetail, e = h.ReadNodeFleetDetail(ctx, session, a, NodeFleetSelection{})
	must(e)
	if pathDetail.Nodes[a].PathNodeNames[b] != "Private peer label" {
		t.Fatal("path listing ignored node name grant", pathDetail.Nodes[a].PathNodeNames)
	}
	pathAccount = account
	pathAccount.Revision = diagnostic.NewRequestID()
	pathAccount.Grants = grants
	account, e = s.SaveHumanAccount(ctx, HumanAccountChange{HumanAccount: pathAccount, ExpectedRevision: account.Revision}, actor)
	must(e)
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
	if monitor.Summary.Total != 2 || monitor.Summary.OutsideScope != 1 || len(monitor.Summary.Preview) != 0 {
		t.Fatalf("wrong scoped summary: %+v", monitor.Summary)
	}
	firstCoverage := monitor.Summary.MonitoringFleetCoverage
	monitorQ.Cursor = monitor.Nodes.NextCursor
	monitor, e = h.ReadMonitoringFleet(ctx, session, monitorQ)
	must(e)
	if len(monitor.Nodes.Items) != 1 || monitor.Nodes.Items[0].Node != n || monitor.NodeRates[n] != nil || len(monitor.Metrics()[0].Points) != 0 || monitor.Summary.MonitoringFleetCoverage != firstCoverage || monitor.Resources[n] == nil || monitor.Resources[n].Capacity == nil || monitor.Links[n] == nil || monitor.Nodes.NextCursor != "" {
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
	checkEngineFleetDiscovery(t, ctx, s, h, session, a, n)
	names, e = h.PathNodeNames(ctx, session, []string{a, b})
	must(e)
	if names[b] != "Private peer label" {
		t.Fatal("current node grant not applied to path name lookup", names)
	}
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
	cpuScoped, e := h.ReadNodeFleet(ctx, session, []string{n}, false)
	must(e)
	if cpuScoped.Nodes[n].CPU == nil || cpuScoped.Nodes[n].CPU.Fraction != nil {
		t.Fatal("history grant or single-sample CPU qualification incorrect", cpuScoped.Nodes[n].CPU)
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
	if gs == nil || len(gs.Items) != 1 || gs.Items[0].ID != "fleet-service-one" || gs.Items[0].CanDetail || gs.Items[0].Detail != nil {
		t.Fatal("service scope/filter not conjunctive", gs)
	}
	updated = account
	updated.Revision = diagnostic.NewRequestID()
	updated.Grants = grants
	account, e = s.SaveHumanAccount(ctx, HumanAccountChange{HumanAccount: updated, ExpectedRevision: account.Revision}, actor)
	must(e)
	if _, e = h.ReadEngineDiscovery(ctx, session, "", "", 1); !errors.Is(e, ErrDenied) {
		t.Fatal("revoked capability still disclosed by discovery", e)
	}
	scoped, e = h.ReadNodeFleet(ctx, session, []string{a}, false)
	must(e)
	if scoped.Nodes[a].Discovery != nil {
		t.Fatal("revoked capability still disclosed")
	}
	// Independent engine inventory: exact current record precedence,
	// native-only pagination, and separate runtime authorization.
	returnedPage, e := s.ListResources(ctx, BrowseQuery{Node: n, Search: "frp:returned"})
	must(e)
	combined := append(append([]InspectSelection{}, sel...), ConnectionSelectableMembers(returnedPage)...)
	if len(combined) != 2 {
		t.Fatal("missing second member fixture", combined)
	}
	_, e = s.SaveConnection(ctx, ConnectionChange{ID: "member-private", CatalogEdit: CatalogEdit{WriterGeneration: s.writerGeneration}, ConnectionDocument: ConnectionDocument{Name: "private association", Members: combined}}, actor)
	must(e)
	retiredMember := ConnectionChange{ID: "member-retired", CatalogEdit: CatalogEdit{WriterGeneration: s.writerGeneration}, ConnectionDocument: ConnectionDocument{Name: "retired association", Members: sel}}
	_, e = s.SaveConnection(ctx, retiredMember, actor)
	must(e)
	retiredMember.ExpectedRevision, retiredMember.Retired = 1, true
	_, e = s.SaveConnection(ctx, retiredMember, actor)
	must(e)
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
	if instances[backhaul.Key()].Mode != "tcp" || instances[backhaul.Key()].Role != "client" ||
		instances["frp:present"].Role != "server" || instances["frp:pending"].Role != "" ||
		len(instances["frp:present"].Connections) != 3 {
		t.Fatal("incorrect instance role, mode or exact membership", instances)
	}
	checkConnectionListEvidence(t, ctx, s, *instances[backhaul.Key()].Selection, *instances["frp:present"].Selection)
	connectionPage, e := s.ListConnections(ctx, BrowseQuery{Search: "member-retired", State: "retired", Limit: 1})
	must(e)
	if len(connectionPage.Items) != 1 || len(connectionPage.Items[0].NativeEvidence) != 1 ||
		connectionPage.Items[0].NativeEvidence[0].Role != "server" || connectionPage.Items[0].NativeEvidence[0].State != "local_ready" {
		t.Fatal("connection list lost exact selected member evidence", connectionPage)
	}
	if _, e = s.ListResources(ctx, BrowseQuery{Node: n, Limit: 1, Cursor: firstCursor}); !errors.Is(e, ErrBrowseQuery) {
		t.Fatal("monitoring cursor accepted by different catalog", e)
	}
	limitedInstances, e := h.ReadMonitoringInstances(ctx, session, BrowseQuery{Node: n})
	must(e)
	if len(limitedInstances.Items) != 1 || limitedInstances.Items[0].Resource != "frp:present" ||
		limitedInstances.Items[0].LocalState != "not_read" || limitedInstances.Items[0].Runtime != nil ||
		limitedInstances.Items[0].Selection != nil || limitedInstances.Items[0].CanDiagnose ||
		limitedInstances.Items[0].Role != "" || len(limitedInstances.Items[0].Connections) != 0 || len(limitedInstances.Discovery) != 0 {
		t.Fatal("resource grant implied diagnosis", limitedInstances)
	}
	presentOnly, e := s.ListResources(ctx, BrowseQuery{Node: n, Search: "frp:present"})
	must(e)
	unreadModes, e := h.ReadInventoryInstances(ctx, session, presentOnly)
	must(e)
	if len(unreadModes) != 0 {
		t.Fatal("resource grant implied recorded mode/role access", unreadModes)
	}
	// An independently scoped list grant reveals only fully authorized
	// associations; detail and discovery remain independently granted.
	updated = account
	updated.Revision = diagnostic.NewRequestID()
	updated.Grants = append(append([]AccessGrant{}, grants...),
		AccessGrant{Operation: "connections", Node: n, Resource: "frp:present"},
		AccessGrant{Operation: "diagnosis", Node: n, Resource: "frp:present"})
	account, e = s.SaveHumanAccount(ctx, HumanAccountChange{HumanAccount: updated, ExpectedRevision: account.Revision}, actor)
	must(e)
	limitedInstances, e = h.ReadMonitoringInstances(ctx, session, BrowseQuery{Node: n})
	must(e)
	row := limitedInstances.Items[0]
	if row.Role != "server" || !row.ConnectionsRead || len(row.Connections) != 2 || row.Connections[0].CanDetail || len(limitedInstances.Discovery) != 0 {
		t.Fatal("independent instance grants not respected", limitedInstances)
	}
	inventory, e := h.ReadInventoryInstances(ctx, session, presentOnly)
	must(e)
	if len(inventory) != 1 || len(inventory[0].Connections) != 2 || inventory[0].Connections[0].CanDetail || inventory[0].LocalState != row.LocalState {
		t.Fatal("inventory evidence diverged from granted runtime or associations", inventory)
	}
	stale := presentOnly
	stale.WriterGeneration = "prior-writer"
	inventory, e = h.ReadInventoryInstances(ctx, session, stale)
	must(e)
	if len(inventory) != 0 {
		t.Fatal("cross-writer runtime attached")
	}
	updated = account
	updated.Revision = diagnostic.NewRequestID()
	updated.Grants = append(append([]AccessGrant{}, account.Grants...), AccessGrant{Operation: "capabilities", Node: n, Resource: "*"})
	account, e = s.SaveHumanAccount(ctx, HumanAccountChange{HumanAccount: updated, ExpectedRevision: account.Revision}, actor)
	must(e)
	limitedInstances, e = h.ReadMonitoringInstances(ctx, session, BrowseQuery{Node: n})
	must(e)
	if len(limitedInstances.Discovery) != 1 || limitedInstances.Discovery[0].Report == nil ||
		limitedInstances.Discovery[0].Report.Adapters[0].RoleArtifacts[0].Artifact.Version != "fixture-version" {
		t.Fatal("authorized discovery missing", limitedInstances.Discovery)
	}
	// Capability discovery includes an authorized node with no native
	// instances, and its cursor cannot survive a grant revision.
	emptyInstances, e := s.ReadMonitoringInstances(ctx, BrowseQuery{Node: b})
	must(e)
	if len(emptyInstances.Items) != 0 {
		t.Fatal("expected node without native instances", emptyInstances.Items)
	}
	anchor = poll(b).SourceAnchor
	now = time.Now().UTC()
	publish(b, "fleet-empty-node-capability", evidence.CapabilityEvidence{
		TelemetryIdentity: evidence.TelemetryIdentity{Node: b, Epoch: s.epoch, Resource: protocol.TelemetryCapabilityResource, StartedAt: now, ObservedAt: now, SourceAnchor: anchor, RuntimeOrder: protocol.RuntimeOrder{Series: "fleet-empty-node-capability", Sequence: 1}},
		Configured:        []string{"frp"}, State: "complete",
		Adapters: []engine.AdapterCapability{{Adapter: "frp", StartedAt: now, ObservedAt: now, Qualification: "needs_validation", Profiles: []engine.ModeProfile{}, Checks: []engine.CapabilityCheck{}, RoleArtifacts: []engine.RoleArtifactEvidence{{Role: "client", Artifact: engine.ArtifactEvidence{Version: "empty-node-version"}}}}},
	})
	updated = account
	updated.Revision = diagnostic.NewRequestID()
	updated.Grants = append(append([]AccessGrant{}, account.Grants...), AccessGrant{Operation: "capabilities", Node: b, Resource: "*"})
	account, e = s.SaveHumanAccount(ctx, HumanAccountChange{HumanAccount: updated, ExpectedRevision: account.Revision}, actor)
	must(e)
	discovery, e := h.ReadEngineDiscovery(ctx, session, "", "", 1)
	must(e)
	if len(discovery.Items) != 1 || discovery.Items[0].Node != b || discovery.Items[0].Report == nil ||
		discovery.Items[0].Report.Adapters[0].RoleArtifacts[0].Artifact.Version != "empty-node-version" || discovery.NextCursor == "" {
		t.Fatal("instance-independent capability discovery", discovery)
	}
	updated = account
	updated.Revision = diagnostic.NewRequestID()
	updated.Grants = updated.Grants[:len(updated.Grants)-1]
	account, e = s.SaveHumanAccount(ctx, HumanAccountChange{HumanAccount: updated, ExpectedRevision: account.Revision}, actor)
	must(e)
	if _, e = h.ReadEngineDiscovery(ctx, session, "", discovery.NextCursor, 1); !errors.Is(e, ErrBrowseQuery) {
		t.Fatal("discovery cursor survived grant revision", e)
	}
	// A retained FRP client projects its actual, possibly mixed, proxy
	// protocols, not a guessed transport or server mode.
	client := protocol.Resource{Engine: "frp", Instance: "fleet-client", FRP: &protocol.FRP{Credential: "fixture-ref", Client: &protocol.FRPClient{
		Server: "127.0.0.1:24999", Proxies: []protocol.FRPProxy{{Name: "tcp-proxy", Protocol: "tcp", Backend: "127.0.0.1:8080", RemotePort: 18080}, {Name: "udp-proxy", Protocol: "udp", Backend: "127.0.0.1:5353", RemotePort: 15353}},
	}}}
	must(s.Enqueue(ctx, protocol.Command{ID: "fleet-client-ensure", Node: n, Action: "ensure", Resource: client}, actor))
	dispatched = false
	for _, cmd := range poll(n).Commands {
		if cmd.ID == "fleet-client-ensure" {
			r := protocol.NewReceipt(cmd, "verified", "synthetic client fixture")
			r.Observed = "present"
			must(s.AcceptReceipt(ctx, n, r))
			dispatched = true
		}
	}
	if !dispatched {
		t.Fatal("missing FRP client fixture command")
	}
	clientPage, e := s.ReadMonitoringInstances(ctx, BrowseQuery{Node: n, Search: client.Key()})
	must(e)
	if len(clientPage.Items) != 1 || clientPage.Items[0].Mode != "tcp, udp" || clientPage.Items[0].Role != "client" {
		t.Fatal("recorded FRP proxy modes missing", clientPage.Items)
	}
	clientInventory, e := s.ListResources(ctx, BrowseQuery{Node: n, Search: client.Key()})
	must(e)
	modes, e := s.ReadInventoryInstances(ctx, clientInventory)
	must(e)
	if len(modes) != 1 || modes[0].Mode != "tcp, udp" || modes[0].Role != "client" {
		t.Fatal("resource page mode projection missing", modes)
	}
	modes, e = h.ReadInventoryInstances(ctx, session, clientInventory)
	must(e)
	if len(modes) != 0 {
		t.Fatal("resource and diagnosis scope bypassed", modes)
	}
	presentInventory, e := s.ListResources(ctx, BrowseQuery{Node: n, Search: "frp:present"})
	must(e)
	modes, e = h.ReadInventoryInstances(ctx, session, presentInventory)
	must(e)
	if len(modes) != 1 || modes[0].Role != "server" {
		t.Fatal("independently granted resource and diagnosis missing", modes)
	}
	presentInventory.Items[0].Fence++
	modes, e = h.ReadInventoryInstances(ctx, session, presentInventory)
	must(e)
	if len(modes) != 0 {
		t.Fatal("mode attached to a different inventory fence", modes)
	}
	restrictedClient, e := h.ReadMonitoringInstances(ctx, session, BrowseQuery{Node: n, Search: client.Key()})
	must(e)
	if len(restrictedClient.Items) != 0 {
		t.Fatal("foreign FRP client exposed", restrictedClient.Items)
	}
	// Deliberate timestamp alterations in this private fixture only.
	// Overview and browse filters must use the same classification, not
	// treat a stale/future contact as a confirmed outage.
	poll(b)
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
	{
		// Negative contact selection belongs before scope-aware pagination.
		exceptions := BrowseQuery{Contact: "exceptions", Limit: 1}
		first, e := s.ListNodes(ctx, exceptions)
		must(e)
		if len(first.Items) != 1 || first.NextCursor == "" || first.Items[0].Node == a {
			t.Fatal("invalid first contact exception page")
		}
		exceptions.Cursor = first.NextCursor
		second, e := s.ListNodes(ctx, exceptions)
		must(e)
		if len(second.Items) != 1 || second.Items[0].Node == a || second.Items[0].Node == first.Items[0].Node {
			t.Fatal("invalid continuation for contact exceptions")
		}
		scoped, e := h.ReadMonitoringFleet(ctx, session, BrowseQuery{Contact: "exceptions"})
		must(e)
		for _, item := range scoped.Nodes.Items {
			if item.Node == b || item.Node == a {
				t.Fatal("foreign or recent contact in exceptions")
			}
		}
	}
	noForeign, e := h.ReadMonitoringFleet(ctx, session, BrowseQuery{Contact: "stale"})
	must(e)
	if len(noForeign.Nodes.Items) != 0 {
		t.Fatal("contact filter exposed foreign node")
	}
	summary, e := s.ReadNodeSummary(ctx)
	must(e)
	if summary.Nodes != 3 || summary.Recent != 1 || summary.Stale != 1 || summary.Unknown != 1 || summary.NotEnrolled != 0 {
		t.Fatal("owner summary disagrees with contact filters", summary)
	}
	humanSummary, e := h.ReadNodeSummary(ctx, session)
	must(e)
	if humanSummary.Nodes != 2 || humanSummary.Recent != 1 || humanSummary.Stale != 0 || humanSummary.Unknown != 1 {
		t.Fatal("summary exposed ungranted nodes", humanSummary)
	}
	updated = account
	updated.Revision = diagnostic.NewRequestID()
	updated.Grants = append(append([]AccessGrant{}, account.Grants...), AccessGrant{Operation: "nodes", Node: b, Resource: "*"})
	account, e = s.SaveHumanAccount(ctx, HumanAccountChange{HumanAccount: updated, ExpectedRevision: account.Revision}, actor)
	must(e)
	humanSummary, e = h.ReadNodeSummary(ctx, session)
	must(e)
	if humanSummary.Nodes != 3 || humanSummary.Stale != 1 {
		t.Fatal("summary ignored current node grants", humanSummary)
	}
	adapterScoped, e := h.ReadMonitoringFleet(ctx, session, BrowseQuery{Search: "FRP", Contact: "stale"})
	must(e)
	if len(adapterScoped.Nodes.Items) != 1 || adapterScoped.Nodes.Items[0].Node != b {
		t.Fatal("adapter search ignored current node grants", adapterScoped.Nodes)
	}
	updated = account
	updated.Revision = diagnostic.NewRequestID()
	updated.Grants = account.Grants[:len(account.Grants)-1]
	account, e = s.SaveHumanAccount(ctx, HumanAccountChange{HumanAccount: updated, ExpectedRevision: account.Revision}, actor)
	must(e)
	adapterPage, e := s.ListNodes(ctx, BrowseQuery{Search: "FRP", Limit: 1})
	must(e)
	if len(adapterPage.Items) != 1 || adapterPage.Items[0].Node != a || adapterPage.NextCursor == "" {
		t.Fatal("adapter search did not filter before pagination", adapterPage)
	}
	adapterPage, e = s.ListNodes(ctx, BrowseQuery{Search: "FRP", Limit: 1, Cursor: adapterPage.NextCursor})
	must(e)
	if len(adapterPage.Items) != 1 || adapterPage.Items[0].Node != b || adapterPage.NextCursor == "" {
		t.Fatal("adapter search did not preserve pagination", adapterPage)
	}
	adapterPage, e = s.ListNodes(ctx, BrowseQuery{Search: "FRP", Limit: 1, Cursor: adapterPage.NextCursor})
	must(e)
	if len(adapterPage.Items) != 1 || adapterPage.Items[0].Node != n || adapterPage.NextCursor != "" {
		t.Fatal("adapter search omitted final page", adapterPage)
	}
	adapterScoped, e = h.ReadMonitoringFleet(ctx, session, BrowseQuery{Search: "FRP", Contact: "stale"})
	must(e)
	if len(adapterScoped.Nodes.Items) != 0 {
		t.Fatal("adapter search exposed ungranted node", adapterScoped.Nodes)
	}
	for _, id := range []string{"fleet-pending", "fleet-revoked"} {
		must(s.Register(ctx, protocol.NodeRegistration{Node: id, CertificateSHA256: protocol.Digest([]byte(id)), JoinSHA256: protocol.Digest([]byte(id + "-join")), ExpiresAt: time.Now().Add(time.Hour).UTC().Format(time.RFC3339)}))
	}
	must(s.Revoke(ctx, "fleet-revoked"))
	summary, e = s.ReadNodeSummary(ctx)
	must(e)
	if summary.Nodes != 4 || summary.NotEnrolled != 1 || summary.Recent != 1 || summary.Stale != 1 || summary.Unknown != 1 {
		t.Fatal("pending or revoked summary classification incorrect", summary)
	}
	overview, e = s.ReadMonitoringOverview(ctx)
	must(e)
	contactCounts = counts(overview.Contacts)
	if contactCounts["recent"] != summary.Recent || contactCounts["stale"] != summary.Stale ||
		contactCounts["unknown"] != summary.Unknown || contactCounts["not_enrolled"] != summary.NotEnrolled ||
		contactCounts["revoked"] != 0 || contactCounts["recent"]+contactCounts["stale"]+contactCounts["unknown"]+contactCounts["not_enrolled"] != summary.Nodes {
		t.Fatal("overview and nodes registered populations disagree", contactCounts, summary)
	}
	pending, e := s.ListNodes(ctx, BrowseQuery{Contact: "not_enrolled"})
	must(e)
	if len(pending.Items) != 1 || pending.Items[0].Node != "fleet-pending" {
		t.Fatal("pending summary and contact filter disagree", pending)
	}
	p, e := s.ReadMonitoringFleet(ctx, BrowseQuery{Limit: 1})
	must(e)
	if _, e = s.ReadMonitoringFleet(ctx, BrowseQuery{Limit: 1, Contact: "recent", Cursor: p.Nodes.NextCursor}); !errors.Is(e, ErrBrowseQuery) {
		t.Fatal("contact filter failed to bind cursor", e)
	}
	// Older resolved and never-opened domains sort before nine active
	// checkpoints; the active filter must precede cursor pagination.
	definition, e := json.Marshal(incidentDefinition{Node: a, Epoch: s.epoch, Resource: protocol.TelemetryNodeResource})
	must(e)
	domain, e := json.Marshal(incidentDomain{Boot: []byte("fixture")})
	must(e)
	for i := 0; i < 11; i++ {
		id := fmt.Sprintf("incident-%02d", i)
		checkpoint := IncidentCheckpoint{}
		if i == 0 {
			checkpoint.EventSequence = 2 // previously opened and resolved
		} else if i >= 2 {
			checkpoint.ActiveID, checkpoint.ActiveState, checkpoint.EventSequence = fmt.Sprintf("active-%02d", i), "unresolved", 1
		}
		raw, e := json.Marshal(checkpoint)
		must(e)
		_, e = s.db.Exec(ctx, `INSERT INTO incident_policy_revisions(policy_id,revision,definition,fingerprint) VALUES($1,'r1',$2,$3)`, id, definition, protocol.Digest(definition))
		must(e)
		_, e = s.db.Exec(ctx, `INSERT INTO incident_domains(policy_id,revision,domain_key,native_scope,origin_ns,version,checkpoint) VALUES($1,'r1',$2,$3,0,1,$4)`, id, protocol.Digest(domain), domain, raw)
		must(e)
	}
	overview, e = s.ReadMonitoringOverview(ctx)
	must(e)
	if overview.IncidentDomains != 11 || overview.RecordedFindings != 9 || len(overview.Findings) != 8 {
		t.Fatalf("incorrect incident summary: %+v", overview)
	}
	query := IncidentBrowseQuery{State: "active", Limit: 3}
	var active []string
	for {
		page, err := s.ListIncidentDomains(ctx, query)
		must(err)
		for _, item := range page.Items {
			if !overviewRecordedFinding(item.Checkpoint) {
				t.Fatal("inactive checkpoint passed active filter", item)
			}
			active = append(active, item.PolicyID)
		}
		if page.NextCursor == "" {
			break
		}
		if query.Cursor == "" {
			_, err = s.ListIncidentDomains(ctx, IncidentBrowseQuery{Limit: 3, Cursor: page.NextCursor})
			if err == nil {
				t.Fatal("active cursor accepted without its filter")
			}
		}
		query.Cursor = page.NextCursor
	}
	if len(active) != 9 || active[0] != "incident-02" || active[8] != "incident-10" {
		t.Fatal("active pagination missed or included checkpoints", active)
	}
	// Counts need only checkpoint identities; the ninth domain is not
	// decoded for the bounded preview, but its own drill-down must still
	// enforce the immutable definition digest.
	_, e = s.db.Exec(ctx, `UPDATE incident_policy_revisions SET fingerprint=$1 WHERE policy_id='incident-10'`, protocol.Digest([]byte("tampered")))
	must(e)
	overview, e = s.ReadMonitoringOverview(ctx)
	must(e)
	if overview.RecordedFindings != 9 || len(overview.Findings) != 8 {
		t.Fatal("unbounded detail decode or incorrect checkpoint count", overview.RecordedFindings, len(overview.Findings))
	}
	if _, e = s.ListIncidentDomains(ctx, IncidentBrowseQuery{PolicyID: "incident-10", State: "active", Limit: 3}); e == nil {
		t.Fatal("unpreviewed domain bypassed integrity validation on drill-down")
	}
	_, e = s.db.Exec(ctx, `UPDATE incident_policy_revisions SET fingerprint=$1 WHERE policy_id='incident-10'`, protocol.Digest(definition))
	must(e)
	// A non-string identity cannot silently become a counted finding.
	_, e = s.db.Exec(ctx, `UPDATE incident_domains SET checkpoint=$1 WHERE policy_id='incident-10'`, []byte(`{"ActiveID":7}`))
	must(e)
	if _, e = s.ReadMonitoringOverview(ctx); e == nil {
		t.Fatal("malformed active checkpoint accepted by aggregate")
	}
	raw, e := json.Marshal(IncidentCheckpoint{ActiveID: "active-10", ActiveState: "unresolved", EventSequence: 1})
	must(e)
	_, e = s.db.Exec(ctx, `UPDATE incident_domains SET checkpoint=$1 WHERE policy_id='incident-10'`, raw)
	must(e)
	_, e = s.db.Exec(ctx, `UPDATE incident_policy_revisions SET fingerprint=$1 WHERE policy_id='incident-02'`, protocol.Digest([]byte("tampered")))
	must(e)
	if _, e = s.ReadMonitoringOverview(ctx); e == nil {
		t.Fatal("previewed domain bypassed integrity validation")
	}
	if _, e = s.ListIncidentDomains(ctx, IncidentBrowseQuery{State: "active", Limit: 3}); e == nil {
		t.Fatal("active filter bypassed selected domain integrity validation")
	}
	// Model a recreated key with a new returned record and fence, while
	// the old groups retain their original exact central selection.
	_, e = s.db.Exec(ctx, "INSERT INTO local_evidence(node,id,command,receipt) SELECT node,id,command,receipt FROM jobs WHERE id='ensure-present'")
	must(e)
	_, e = s.db.Exec(ctx, "INSERT INTO returned_state(node,resource,fence,spec,present,operation_id) SELECT node,resource,verified_fence,spec,true,operation_id FROM desired WHERE node=$1 AND resource='frp:present'", n)
	must(e)
	_, e = s.db.Exec(ctx, "UPDATE resource_authority SET fence=fence+1 WHERE node=$1 AND resource='frp:present'", n)
	must(e)
	_, e = s.db.Exec(ctx, "UPDATE returned_state SET fence=fence+1 WHERE node=$1 AND resource='frp:present'", n)
	must(e)
	currentPage, e := s.ListResources(ctx, BrowseQuery{Node: n, Search: "frp:present"})
	must(e)
	current := ConnectionSelectableMembers(currentPage)
	if len(current) != 1 || current[0].Fence == sel[0].Fence || current[0].Source != "returned" {
		t.Fatal("recreated selection fixture", current)
	}
	_, e = s.SaveConnection(ctx, ConnectionChange{ID: "member-current", CatalogEdit: CatalogEdit{WriterGeneration: s.writerGeneration}, ConnectionDocument: ConnectionDocument{Name: "current association", Members: current}}, actor)
	must(e)
	_, e = s.SaveConnection(ctx, ConnectionChange{ID: "member-current-private", CatalogEdit: CatalogEdit{WriterGeneration: s.writerGeneration}, ConnectionDocument: ConnectionDocument{Name: "private current association", Members: append(append([]InspectSelection{}, current...), combined[1])}}, actor)
	must(e)
	ownerInstances, e := s.ReadMonitoringInstances(ctx, BrowseQuery{Node: n, Search: "frp:present"})
	must(e)
	if len(ownerInstances.Items) != 1 || len(ownerInstances.Items[0].Connections) != 2 ||
		ownerInstances.Items[0].Connections[0].ID != "member-current" || ownerInstances.Items[0].Connections[1].ID != "member-current-private" {
		t.Fatal("historical or missing exact association", ownerInstances.Items)
	}
	updated = account
	updated.Revision = diagnostic.NewRequestID()
	updated.Grants = append(append([]AccessGrant{}, grants...), AccessGrant{Operation: "connections", Node: n, Resource: "frp:present"})
	account, e = s.SaveHumanAccount(ctx, HumanAccountChange{HumanAccount: updated, ExpectedRevision: account.Revision}, actor)
	must(e)
	limitedInstances, e = h.ReadMonitoringInstances(ctx, session, BrowseQuery{Node: n, Search: "frp:present"})
	must(e)
	if len(limitedInstances.Items) != 1 || limitedInstances.Items[0].Selection != nil ||
		!limitedInstances.Items[0].ConnectionsRead || len(limitedInstances.Items[0].Connections) != 1 ||
		limitedInstances.Items[0].Connections[0].ID != "member-current" || limitedInstances.Items[0].Connections[0].CanDetail {
		t.Fatal("exact linkage ignored independent or full participant grants", limitedInstances.Items)
	}
	checkInstanceGroupBatch(t, ctx, s, []string{a, n})

	// A corrupted document must never project detail through a grant based
	// on the retained scope. List-only users still receive the summary.
	var originalService []byte
	e = s.db.QueryRow(ctx, "SELECT document FROM service_revisions WHERE service='fleet-service-one' AND revision=1").Scan(&originalService)
	must(e)
	_, e = s.db.Exec(ctx, `UPDATE service_revisions SET document=jsonb_set(document,'{bindings,0,dependencies}',(document->'bindings'->0->'dependencies') || '[{"node":"fleet-b","resource":"frp:private"}]'::jsonb) WHERE service='fleet-service-one' AND revision=1`)
	must(e)
	updated = account
	updated.Revision = diagnostic.NewRequestID()
	updated.Grants = append(append([]AccessGrant{}, grants...),
		AccessGrant{Operation: "services", Node: "*", Resource: "service:fleet-service-one"},
		AccessGrant{Operation: "services", Node: n, Resource: "frp:present"})
	account, e = s.SaveHumanAccount(ctx, HumanAccountChange{HumanAccount: updated, ExpectedRevision: account.Revision}, actor)
	must(e)
	listScopedService := func() (BrowsePage[ServiceSummary], error) {
		p, err := s.humanSessionPrincipal(ctx, session)
		if err != nil {
			return BrowsePage[ServiceSummary]{}, err
		}
		q, err := p.serviceBrowse(BrowseQuery{Search: "fleet-service-one"})
		if err != nil {
			return BrowsePage[ServiceSummary]{}, err
		}
		return s.listServices(ctx, q, p.connectionAuthorizer("service"))
	}
	listOnly, e := listScopedService()
	must(e)
	if len(listOnly.Items) != 1 || listOnly.Items[0].Bindings != 1 || listOnly.Items[0].Detail != nil || listOnly.Items[0].CanDetail {
		t.Fatal("list-only counts unavailable or detail exposed", listOnly)
	}
	updated = account
	updated.Revision = diagnostic.NewRequestID()
	updated.Grants = append(append([]AccessGrant{}, account.Grants...),
		AccessGrant{Operation: "service", Node: "*", Resource: "service:fleet-service-one"},
		AccessGrant{Operation: "service", Node: n, Resource: "frp:present"})
	account, e = s.SaveHumanAccount(ctx, HumanAccountChange{HumanAccount: updated, ExpectedRevision: account.Revision}, actor)
	must(e)
	if result, err := listScopedService(); err == nil || len(result.Items) != 0 {
		t.Fatal("inconsistent service detail projected", result, err)
	}
	if _, e = s.ReadService(ctx, "fleet-service-one", 0); e == nil {
		t.Fatal("exact service read accepted inconsistent scope")
	}
	_, e = s.db.Exec(ctx, "UPDATE service_revisions SET document=$1 WHERE service='fleet-service-one' AND revision=1", originalService)
	must(e)
	consistent, e := listScopedService()
	must(e)
	if len(consistent.Items) != 1 || !consistent.Items[0].CanDetail || consistent.Items[0].Detail == nil || len(consistent.Items[0].Detail.Bindings) != 1 {
		t.Fatal("consistent service detail unavailable", consistent)
	}
	// Address search uses the same uniquely selected discovery as the node
	// table, and must apply both node and capabilities grants before paging.
	capB := cap
	capB.Node = b
	capB.SourceAnchor = poll(b).SourceAnchor
	capB.StartedAt, capB.ObservedAt = time.Now().UTC(), time.Now().UTC()
	capB.Network = &engine.ConnectionNetwork{AddressState: "observed", RouteState: "unknown", BindState: "unknown", Addresses: []engine.ConnectionAddress{{Interface: "eth-b", Prefix: "192.0.2.12/24", Candidate: true}}, Routes: []string{}, Binds: []string{}}
	publish(b, "fleet-discovery-b", capB)
	first, e := s.ListNodes(ctx, BrowseQuery{Search: "192.0.2.", Limit: 1})
	must(e)
	if len(first.Items) != 1 || first.Items[0].Node != a || first.NextCursor == "" {
		t.Fatal("address search before pagination", first)
	}
	second, e := s.ListNodes(ctx, BrowseQuery{Search: "192.0.2.", Limit: 1, Cursor: first.NextCursor})
	must(e)
	if len(second.Items) != 1 || second.Items[0].Node != b || second.NextCursor != "" {
		t.Fatal("address search continuation", second)
	}
	onlyB, e := s.ListNodes(ctx, BrowseQuery{Search: "192.0.2.12", Limit: 1})
	must(e)
	if len(onlyB.Items) != 1 || onlyB.Items[0].Node != b || onlyB.NextCursor != "" {
		t.Fatal("nonmatching earlier node consumed page", onlyB)
	}
	if _, e = s.ListNodes(ctx, BrowseQuery{Search: "192.0.2.", Role: "agent", Cursor: first.NextCursor}); !errors.Is(e, ErrBrowseQuery) {
		t.Fatal("role not bound to cursor", e)
	}
	updated = account
	updated.Revision = diagnostic.NewRequestID()
	updated.Grants = append(append([]AccessGrant{}, grants...), AccessGrant{Operation: "capabilities", Node: b, Resource: "*"})
	account, e = s.SaveHumanAccount(ctx, HumanAccountChange{HumanAccount: updated, ExpectedRevision: account.Revision}, actor)
	must(e)
	hiddenAddress, e := h.ReadMonitoringFleet(ctx, session, BrowseQuery{Search: "192.0.2."})
	must(e)
	if len(hiddenAddress.Nodes.Items) != 0 {
		t.Fatal("address search exposed ungranted node or discovery", hiddenAddress.Nodes)
	}
	updated = account
	updated.Revision = diagnostic.NewRequestID()
	updated.Grants = append(append([]AccessGrant{}, account.Grants...), AccessGrant{Operation: "capabilities", Node: a, Resource: "*"})
	account, e = s.SaveHumanAccount(ctx, HumanAccountChange{HumanAccount: updated, ExpectedRevision: account.Revision}, actor)
	must(e)
	visibleAddress, e := h.ReadMonitoringFleet(ctx, session, BrowseQuery{Search: "2001:DB8::11"})
	must(e)
	if len(visibleAddress.Nodes.Items) != 1 || visibleAddress.Nodes.Items[0].Node != a {
		t.Fatal("authorized IPv6 discovery search", visibleAddress.Nodes)
	}
	status, invoked := h.Invoke(ctx, session, "nodes", json.RawMessage(`{"q":"192.0.2."}`))
	if status != 200 {
		t.Fatal("human typed nodes search", status)
	}
	apiPage, ok := invoked.Result.(BrowsePage[protocol.NodeInventory])
	if !ok || len(apiPage.Items) != 1 || apiPage.Items[0].Node != a {
		t.Fatal("typed nodes search scope", invoked.Result)
	}
	identity := protocol.AgentRuntimeIdentity{Artifact: artifact.Identity{Bytes: 1, SHA256: protocol.Digest([]byte("fleet-role-fixture"))}, OS: "linux", Arch: "amd64", PID: 1, BootID: "fixture", StartTicks: "1"}
	_, e = s.Poll(ctx, a, protocol.PollRequest{Version: protocol.Version, Node: a, Epoch: s.epoch, WriterGeneration: s.writerGeneration, ConfiguredAdapters: []string{"frp"}, ResourceFeatures: protocol.ResourceFeatures(), Runtime: &protocol.AgentRuntimeReport{Identity: identity}})
	must(e)
	rolePage, e := s.ListNodes(ctx, BrowseQuery{Role: "agent", Search: "192.0.2.", Limit: 1})
	must(e)
	if len(rolePage.Items) != 1 || rolePage.Items[0].Node != a || rolePage.NextCursor != "" {
		t.Fatal("role must use actual runtime observation before paging", rolePage)
	}
	status, invoked = h.Invoke(ctx, session, "nodes", json.RawMessage(`{"role":"agent","q":"192.0.2."}`))
	if status != 200 {
		t.Fatal("human typed role filter", status)
	}
	apiPage, ok = invoked.Result.(BrowsePage[protocol.NodeInventory])
	if !ok || len(apiPage.Items) != 1 || apiPage.Items[0].Node != a {
		t.Fatal("human role filter", invoked.Result)
	}
	_, e = s.Poll(ctx, n, protocol.PollRequest{Version: protocol.Version, Node: n, Epoch: s.epoch, WriterGeneration: s.writerGeneration, ConfiguredAdapters: []string{"frp"}, ResourceFeatures: protocol.ResourceFeatures(), Runtime: &protocol.AgentRuntimeReport{Identity: identity}})
	must(e)
	rolePage, e = s.ListNodes(ctx, BrowseQuery{Role: "agent", Search: "fleet-", Limit: 1})
	must(e)
	if len(rolePage.Items) != 1 || rolePage.Items[0].Node != a || rolePage.NextCursor == "" {
		t.Fatal("first runtime role page", rolePage)
	}
	rolePage, e = s.ListNodes(ctx, BrowseQuery{Role: "agent", Search: "fleet-", Limit: 1, Cursor: rolePage.NextCursor})
	must(e)
	if len(rolePage.Items) != 1 || rolePage.Items[0].Node != n || rolePage.NextCursor != "" {
		t.Fatal("runtime role pagination", rolePage)
	}
	// Management locators are visible with node inventory, independently of
	// the capability grant needed to search discovered interface addresses.
	for i, node := range []string{a, b, n} {
		paths := protocol.ManagementPathSelection{Node: node, Epoch: s.epoch, ControllerURL: "https://controller.example.invalid:7790", Alternates: []string{fmt.Sprintf("198.51.100.%d:7790", i+1)}}
		_, e = s.Poll(ctx, node, protocol.PollRequest{Version: protocol.Version, Node: node, Epoch: s.epoch, WriterGeneration: s.writerGeneration, ConfiguredAdapters: []string{"frp"}, ResourceFeatures: protocol.ResourceFeatures(), Runtime: &protocol.AgentRuntimeReport{Identity: identity, ManagementPath: 1, ManagementPaths: &paths}})
		must(e)
	}
	savedGrants := account.Grants
	updated = account
	updated.Revision = diagnostic.NewRequestID()
	updated.Grants = append([]AccessGrant{}, grants...)
	account, e = s.SaveHumanAccount(ctx, HumanAccountChange{HumanAccount: updated, ExpectedRevision: account.Revision}, actor)
	must(e)
	for _, scoped := range []bool{false, true} {
		list := func(q BrowseQuery) BrowsePage[protocol.NodeInventory] {
			t.Helper()
			if scoped {
				result, err := h.ReadMonitoringFleet(ctx, session, q)
				must(err)
				return result.Nodes
			}
			result, err := s.ListNodes(ctx, q)
			must(err)
			return result
		}
		page := list(BrowseQuery{Search: "198.51.100.", Limit: 1})
		if len(page.Items) != 1 || page.Items[0].Node != a || page.NextCursor == "" {
			t.Fatalf("scoped=%v first locator page: %+v", scoped, page)
		}
		page = list(BrowseQuery{Search: "198.51.100.", Limit: 1, Cursor: page.NextCursor})
		want := b
		if scoped {
			want = n
		}
		if len(page.Items) != 1 || page.Items[0].Node != want {
			t.Fatalf("scoped=%v second locator page: %+v", scoped, page)
		}
		page = list(BrowseQuery{Search: "198.51.100.3", Limit: 1})
		if len(page.Items) != 1 || page.Items[0].Node != n {
			t.Fatalf("scoped=%v locator beyond first page: %+v", scoped, page)
		}
		page = list(BrowseQuery{Search: "192.0.2.11"})
		if scoped && len(page.Items) != 0 || !scoped && (len(page.Items) != 1 || page.Items[0].Node != a) {
			t.Fatalf("scoped=%v interface address grant: %+v", scoped, page)
		}
		if scoped && len(list(BrowseQuery{Search: "198.51.100.2"}).Items) != 0 {
			t.Fatal("locator search exposed an unauthorized node")
		}
	}
	updated = account
	updated.Revision = diagnostic.NewRequestID()
	updated.Grants = savedGrants
	account, e = s.SaveHumanAccount(ctx, HumanAccountChange{HumanAccount: updated, ExpectedRevision: account.Revision}, actor)
	must(e)
	// Two real retained publications exercise the SQL-backed CPU meter, not
	// just the in-memory interval projection. A fresh anchor follows the
	// first receipt so the unordered resource observations can be selected.
	for seq := uint64(1); seq <= 2; seq++ {
		clock := poll(b).SourceAnchor
		cpuSample := monitoringTestNode(seq, "fleet-cpu-boot")
		cpuSample.Node, cpuSample.Epoch = b, s.epoch
		cpuSample.StartedAt, cpuSample.ObservedAt = time.Now().UTC(), time.Now().UTC()
		cpuSample.SourceAnchor = clock
		cpuSample.Memory = sample.Memory
		cpuSample.Filesystems = []evidence.NodeFilesystemObservation{}
		raw, e := json.Marshal(cpuSample)
		must(e)
		_, e = s.AcceptTelemetry(ctx, b, protocol.TelemetryPublication{TelemetryPosition: protocol.TelemetryPosition{Version: protocol.Version, Node: b, Epoch: s.epoch, Stream: "fleet-cpu-two", Sequence: int64(seq), LastSequence: int64(seq), PayloadSHA256: protocol.Digest(raw)}, Observation: raw})
		must(e)
	}
	cpuView, e := s.ReadNodeFleet(ctx, []string{b}, false)
	must(e)
	if cpuView.Nodes[b].CPU == nil || cpuView.Nodes[b].CPU.Fraction == nil || *cpuView.Nodes[b].CPU.Fraction != .625 {
		t.Fatal("retained CPU interval missing", cpuView.Nodes[b].CPU)
	}
	updated = account
	updated.Revision = diagnostic.NewRequestID()
	updated.Grants = append(append([]AccessGrant{}, account.Grants...), AccessGrant{Operation: "nodes", Node: b, Resource: "*"}, AccessGrant{Operation: "node", Node: b, Resource: "*"})
	account, e = s.SaveHumanAccount(ctx, HumanAccountChange{HumanAccount: updated, ExpectedRevision: account.Revision}, actor)
	must(e)
	cpuHuman, e := h.ReadNodeFleet(ctx, session, []string{b}, false)
	must(e)
	if cpuHuman.Nodes[b].CPU != nil {
		t.Fatal("CPU history exposed without grant", cpuHuman.Nodes[b].CPU)
	}
	detailHuman, e := h.ReadNodeFleetDetail(ctx, session, b, NodeFleetSelection{})
	must(e)
	if detailHuman.Nodes[b].CPU != nil || detailHuman.Nodes[b].Resources != nil {
		t.Fatal("node detail exposed telemetry without grant")
	}
	denied, e := h.ReadMonitoringFleet(ctx, session, BrowseQuery{Search: b})
	must(e)
	if denied.NodeRates[b] != nil {
		t.Fatal("ungranted monitoring intervals")
	}
	updated = account
	updated.Revision = diagnostic.NewRequestID()
	updated.Grants = append(append([]AccessGrant{}, account.Grants...), AccessGrant{Operation: "history", Node: b, Resource: protocol.TelemetryNodeResource})
	account, e = s.SaveHumanAccount(ctx, HumanAccountChange{HumanAccount: updated, ExpectedRevision: account.Revision}, actor)
	must(e)
	cpuHuman, e = h.ReadNodeFleet(ctx, session, []string{b}, false)
	must(e)
	if cpuHuman.Nodes[b].CPU == nil || cpuHuman.Nodes[b].CPU.Fraction == nil || *cpuHuman.Nodes[b].CPU.Fraction != .625 {
		t.Fatal("authorized retained CPU interval missing", cpuHuman.Nodes[b].CPU)
	}
	detailHuman, e = h.ReadNodeFleetDetail(ctx, session, b, NodeFleetSelection{})
	must(e)
	bDetail := detailHuman.Nodes[b]
	if detailHuman.Epoch != s.epoch || bDetail.Resources == nil || bDetail.Resources.Capacity != nil || bDetail.CPU == nil || !bDetail.CPU.Fresh() ||
		!bDetail.CPU.ObservedAt.Equal(bDetail.Resources.ObservedAt) || bDetail.CPU.Fraction == nil || *bDetail.CPU.Fraction != .625 {
		t.Fatal("detail did not reuse the history-only sample for CPU", bDetail.CPU)
	}
	authorized, e := h.ReadMonitoringFleet(ctx, session, BrowseQuery{Search: b})
	must(e)
	if authorized.Resources[b] != nil || len(authorized.Metrics()[1].Points) != 0 || len(authorized.Metrics()[2].Points) != 0 {
		t.Fatal("history grant exposed capacity series")
	}
	if authorized.NodeRates[b] == nil || authorized.Metrics()[0].Count != 1 || *authorized.Metrics()[0].Mean != .625 || len(authorized.Metrics()[0].Points) != 1 {
		t.Fatal("missing monitoring interval")
	}
	// Populate two independent node histories through the real publication
	// path. A previously received competing acquisition must still arbitrate
	// node a's last interval, while node b remains qualified.
	for _, id := range []string{a, b} {
		start := uint64(1)
		if id == b {
			start = 3
		}
		for seq := start; seq <= 32; seq++ {
			clock := poll(id).SourceAnchor
			cpuSample := monitoringTestNode(seq, "fleet-cpu-boot")
			cpuSample.Node, cpuSample.Epoch = id, s.epoch
			cpuSample.StartedAt, cpuSample.ObservedAt = time.Now().UTC(), time.Now().UTC()
			cpuSample.SourceAnchor = clock
			cpuSample.Memory = sample.Memory
			cpuSample.Filesystems = []evidence.NodeFilesystemObservation{}
			if id == a && seq == 30 {
				cpuSample.CounterSeries = "fleet-cpu-competing"
				cpuSample.CounterSequence = 1
				cpuSample.CPU.Value.CounterWindow = &evidence.BootTimeWindow{StartNS: int64(315 * time.Second), EndNS: int64(316 * time.Second)}
			}
			raw, e := json.Marshal(cpuSample)
			must(e)
			stream := "fleet-cpu-populated"
			if id == b {
				stream = "fleet-cpu-two"
			}
			_, e = s.AcceptTelemetry(ctx, id, protocol.TelemetryPublication{TelemetryPosition: protocol.TelemetryPosition{Version: protocol.Version, Node: id, Epoch: s.epoch, Stream: stream, Sequence: int64(seq), LastSequence: int64(seq), PayloadSHA256: protocol.Digest(raw)}, Observation: raw})
			must(e)
		}
	}
	txPopulated, atPopulated, e := beginBrowse(ctx, s)
	must(e)
	countedPopulated := &fleetCPUCountingTx{Tx: txPopulated}
	for _, ids := range [][]string{{b}, {a, b}} {
		entries := make(map[string]*NodeFleetEntry, len(ids))
		for _, id := range ids {
			entries[id] = &NodeFleetEntry{}
		}
		countedPopulated.queries, countedPopulated.historyRows = 0, 0
		must(s.readFleetCPU(ctx, countedPopulated, atPopulated, ids, nil, entries))
		if countedPopulated.queries != 4 || countedPopulated.historyRows != 32*len(ids) {
			t.Fatalf("populated CPU database work nodes=%d queries=%d history rows=%d", len(ids), countedPopulated.queries, countedPopulated.historyRows)
		}
		if got := entries[b].CPU.Fraction; got == nil || *got != .625 {
			t.Fatalf("node b lost qualified CPU: %v", got)
		}
		if len(ids) == 2 && entries[a].CPU.Fraction != nil {
			t.Fatal("node a ignored competing acquisition", *entries[a].CPU.Fraction)
		}
	}
	// A preview must reuse this snapshot's selected samples. Re-reading
	// their full acquisition frontiers would add three avoidable queries.
	preview, e := s.readMonitoringFleetFrom(ctx, txPopulated, atPopulated, BrowseQuery{Limit: 64}, nil)
	must(e)
	countedPopulated.queries, countedPopulated.historyRows = 0, 0
	rates, e := s.pageRates(ctx, countedPopulated, atPopulated, preview.Summary.Preview, nil, &preview)
	must(e)
	if countedPopulated.queries != 1 || rates[b] == nil || rates[b].CPU == nil || *rates[b].CPU != .625 || preview.trends != nil {
		t.Fatalf("preview selection, queries=%d rates=%v", countedPopulated.queries, rates[b])
	}
	if rates[a] != nil && rates[a].CPU != nil {
		t.Fatal("preview ignored competing acquisition")
	}
	must(txPopulated.Rollback(ctx))
	// A display limit is not a measurement boundary. Use a population
	// larger than the Overview preview with both present and absent evidence.
	for i := 0; i < 26; i++ {
		id := fmt.Sprintf("additional-node-%02d", i)
		must(s.Register(ctx, protocol.NodeRegistration{Node: id, CertificateSHA256: protocol.Digest([]byte(id)), JoinSHA256: protocol.Digest([]byte(id + "-join")), ExpiresAt: time.Now().Add(time.Hour).UTC().Format(time.RFC3339)}))
	}
	start := time.Now()
	fleet30, e := s.ReadMonitoringFleet(ctx, BrowseQuery{Limit: 8})
	must(e)
	t.Logf("fleet summary + 8-row preview: %v", time.Since(start))
	if fleet30.Summary.Total != 30 || fleet30.Coverage.Total != 8 || len(fleet30.Summary.Preview) != 30 || fleet30.Summary.OutsideScope != 0 || fleet30.Summary.Unqualified < 26 {
		t.Fatalf("summary inherited preview, revoked node or missing observations: %+v", fleet30.Summary)
	}
	filtered, e := s.ReadMonitoringFleet(ctx, BrowseQuery{Limit: 1, Search: "additional-node-"})
	must(e)
	if filtered.Summary.Total != 26 || filtered.Summary.MemoryFraction() != nil {
		t.Fatalf("filter or missing sample lost: %+v", filtered.Summary)
	}

	t.Run("operation log filters", func(t *testing.T) {
		tx, err := s.db.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(ctx)
		_, err = tx.Exec(ctx, `CREATE TEMP TABLE jobs AS SELECT * FROM public.jobs WITH NO DATA;
            INSERT INTO jobs(seq,id,node,resource,command,state,created_at) SELECT i,'example-'||i,
             CASE WHEN i=5 THEN 'other' ELSE 'visible' END,'frp:test','{"action":"inspect"}',
             CASE i WHEN 2 THEN 'rejected' WHEN 4 THEN 'verified' ELSE 'uncertain' END,
             timestamptz '2026-01-01T00:00:00Z' + i*interval '1 hour' FROM generate_series(1,6) AS i`)
		if err != nil {
			t.Fatal(err)
		}
		q := BrowseQuery{State: "attention", Since: "2026-01-01T02:00:00Z", Until: "2026-01-01T07:00:00+01:00", accessScope: []accessPair{{"visible", "*"}}}
		items, pos, err := s.readOperationalJobs(ctx, tx, q, 0, 1)
		if err != nil || pos != 3 || len(items) != 1 || items[0].ID != "example-3" || items[0].NextAction != "verify_current_state" {
			t.Fatalf("first page %+v %d %v", items, pos, err)
		}
		items, pos, err = s.readOperationalJobs(ctx, tx, q, pos, 1)
		if err != nil || pos != 0 || len(items) != 1 || items[0].ID != "example-2" || items[0].NextAction != "review_receipt" {
			t.Fatalf("second page %+v %d %v", items, pos, err)
		}
		_, err = tx.Exec(ctx, "UPDATE jobs SET state = CASE seq WHEN 2 THEN 'queued' ELSE 'dispatched' END WHERE seq IN (2,3)")
		if err != nil {
			t.Fatal(err)
		}
		items, _, err = s.readOperationalJobs(ctx, tx, q, 0, 10)
		if err != nil || len(items) != 0 {
			t.Fatalf("attention included pending jobs %+v %v", items, err)
		}
		q.State, q.Since, q.Until = "follow_up", "", ""
		items, pos, err = s.readOperationalJobs(ctx, tx, q, 0, 2)
		if err != nil || pos != 3 || len(items) != 2 || items[0].ID != "example-6" || items[1].ID != "example-3" {
			t.Fatalf("pending and failed, first page %+v %d %v", items, pos, err)
		}
		items, pos, err = s.readOperationalJobs(ctx, tx, q, pos, 2)
		if err != nil || pos != 0 || len(items) != 2 || items[0].ID != "example-2" || items[1].ID != "example-1" {
			t.Fatalf("pending and failed, second page %+v %d %v", items, pos, err)
		}
	})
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
