package controller

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

func TestOverviewObservedIssues(t *testing.T) {
	issue := DeliverySamples{Check: ConnectionCheck{State: "delivery_issue"}}
	stale := DeliverySamples{Check: ConnectionCheck{State: "delivery_stale"}}
	ready := ConnectionListMember{State: "local_ready"}
	o := MonitoringOverview{ConnectionPreview: []OverviewConnectionTile{
		{Delivery: "mixed", Samples: []DeliverySamples{issue, issue, stale}},
		{Delivery: "mixed", Samples: []DeliverySamples{stale, {}}, NativeEvidence: []ConnectionListMember{ready, {State: "unknown"}}},
		{Delivery: "issue", NativeEvidence: []ConnectionListMember{ready, ready}},
	}}
	if o.DeliveryIssues() != 2 || o.ConnectionPreview[0].LocalReady() || o.ConnectionPreview[1].LocalReady() || !o.ConnectionPreview[2].LocalReady() {
		t.Fatal("lost independent application and member evidence")
	}
}

// This fixture uses a dedicated empty socket database, never an existing
// node-fleet fixture. Catalog parity does not imply live connection health.
func TestOverviewConnectionCountsPostgres(t *testing.T) {
	dsn := os.Getenv("NODRIX_TEST_OVERVIEW_CONNECTION_COUNTS_DSN")
	if dsn == "" {
		t.Skip("requires dedicated private PostgreSQL overview connection counts fixture")
	}
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil || cfg.Database != "nodrix_stage_b_test_overview_connection_counts" || !filepath.IsAbs(cfg.Host) || cfg.Password != "" {
		t.Fatal("select dedicated empty private socket database")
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
	s, err := Open(ctx, dsn, "overview-count-epoch")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	const owner = "fixture-owner"
	actor := creationPanelActor(owner)
	pair := CreationPair{NodeA: "overview-a", NodeB: "overview-b"}
	for _, node := range []string{pair.NodeA, pair.NodeB} {
		cert := protocol.Digest([]byte(node + "-cert"))
		secret := node + "-fixture-only-enrollment-secret"
		must(s.Register(ctx, protocol.NodeRegistration{Node: node, CertificateSHA256: cert, JoinSHA256: protocol.Digest([]byte(secret)), ExpiresAt: time.Now().Add(time.Hour).UTC().Format(time.RFC3339)}))
		_, err = s.Join(ctx, cert, protocol.Join{Version: protocol.Version, Node: node, Epoch: s.epoch, WriterGeneration: s.writerGeneration, Secret: secret})
		must(err)
	}
	assertParity := func(wantKinds, wantProgress map[string]int64) {
		t.Helper()
		kinds, progress := map[string]int64{}, map[string]int64{}
		query := BrowseQuery{State: "active", Limit: 7}
		for {
			page, err := s.ListConnections(ctx, query)
			must(err)
			for _, item := range page.Items {
				kinds[item.Kind]++
				if item.Progress != nil {
					progress[item.Progress.State]++
				}
			}
			if page.NextCursor == "" {
				break
			}
			query.Cursor = page.NextCursor
		}
		overview, err := s.ReadMonitoringOverview(ctx)
		must(err)
		counts := func(in []OperationalCount) map[string]int64 {
			out := map[string]int64{}
			for _, count := range in {
				if _, duplicate := out[count.State]; duplicate || count.Count <= 0 {
					t.Fatalf("invalid count: %+v", in)
				}
				out[count.State] = count.Count
			}
			return out
		}
		if !reflect.DeepEqual(kinds, wantKinds) || !reflect.DeepEqual(progress, wantProgress) {
			t.Fatalf("catalog: kinds=%v progress=%v; want %v %v", kinds, progress, wantKinds, wantProgress)
		}
		if got := counts(overview.Connections); !reflect.DeepEqual(got, kinds) {
			t.Fatalf("overview kinds=%v, catalog=%v", got, kinds)
		}
		if got := counts(overview.WorkflowProgress); !reflect.DeepEqual(got, progress) {
			t.Fatalf("overview progress=%v, catalog=%v", got, progress)
		}
		var statusTotal, unknown int64
		for _, count := range overview.ConnectionLifecycle {
			statusTotal += count.Count
			if count.State == "unknown" {
				unknown = count.Count
			}
		}
		var active int64
		for _, count := range kinds {
			active += count
		}
		if statusTotal != active || unknown != active {
			t.Fatalf("unmeasured lifecycle: total=%d unknown=%d active=%d", statusTotal, unknown, active)
		}
	}
	assertParity(map[string]int64{}, map[string]int64{})
	group := ConnectionChange{ID: "same", CatalogEdit: CatalogEdit{WriterGeneration: s.writerGeneration}, ConnectionDocument: ConnectionDocument{Name: "same", Pair: &pair, Members: []InspectSelection{}}}
	_, err = s.SaveConnection(ctx, group, actor)
	must(err)
	for i := 0; i < 65; i++ {
		v := ConnectionChange{ID: fmt.Sprintf("group-%03d", i), CatalogEdit: CatalogEdit{WriterGeneration: s.writerGeneration}, ConnectionDocument: ConnectionDocument{Name: "group", Pair: &pair, Members: []InspectSelection{}}}
		_, err = s.SaveConnection(ctx, v, actor)
		must(err)
	}
	draft := PairCreationDraft{WorkflowID: "same", Pair: pair, Transfer: []PairEndpoint{{
		Node: pair.NodeA,
		Resource: protocol.Resource{Engine: "frp", Instance: "overview-workflow", FRP: &protocol.FRP{
			Credential: "fixture-ref", Server: &protocol.FRPServer{Control: "127.0.0.1:24001"},
		}},
	}}}
	review, err := s.PreviewPanelCreationPair(ctx, draft, owner)
	must(err)
	_, err = s.ConfirmPanelCreation(ctx, review, owner)
	must(err)
	assertParity(map[string]int64{"group": 66, "workflow": 1}, map[string]int64{"pending": 1})

	// The Quality picker shares one read snapshot with the report. Compare
	// both sides of a cursor, an off-page selection and identical group and
	// workflow IDs. The batch size must never become a result limit.
	must(s.WithQualitySnapshot(ctx, func(ctx context.Context) bool {
		q := BrowseQuery{State: "active", Limit: 7}
		var selected []QualityConnection
		var at time.Time
		for {
			page, e := s.ListConnections(ctx, q)
			must(e)
			at = page.AsOf
			for _, c := range page.Items {
				selected = append(selected, QualityConnection{c.Kind, c.ID})
			}
			if page.NextCursor == "" {
				break
			}
			q.Cursor = page.NextCursor
		}
		if len(selected) != 67 || selected[65] != (QualityConnection{connectionGroup, "same"}) || selected[66] != (QualityConnection{connectionWorkflow, "same"}) {
			t.Fatal("quality picker lost a page or namespace", selected)
		}
		selected[0], selected[66] = selected[66], selected[0]
		snap := s.qualitySnapshot(ctx)
		counted := &projectionCountingTx{Tx: snap.tx}
		snap.tx = counted
		quality := QualityQuery{Connections: selected, From: at.Add(-time.Hour), Until: at}
		report, e := s.TunnelQuality(ctx, quality)
		must(e)
		if len(report.Connections) != len(selected) || !report.AsOf.Equal(at) {
			t.Fatal("picker and report snapshot divergence")
		}
		for i, c := range report.Connections {
			if c.ID != selected[i].ID || c.Kind != selected[i].Kind {
				t.Fatal("selection reordered", i)
			}
		}
		cached := counted.queries
		clear(snap.choices)
		counted.queries = 0
		exact, e := s.TunnelQuality(ctx, quality)
		must(e)
		if !reflect.DeepEqual(report, exact) || counted.queries <= cached {
			t.Fatal("off-page and listed reports differ or catalog re-read", cached, counted.queries)
		}
		counted.queries = 0
		quality.Connections = selected[1:51]
		_, e = s.TunnelQuality(ctx, quality)
		must(e)
		fifty := counted.queries
		counted.queries = 0
		quality.Connections = selected[1:2]
		_, e = s.TunnelQuality(ctx, quality)
		must(e)
		if fifty != counted.queries {
			t.Fatal("queries grew within a group batch", counted.queries, fifty)
		}
		return true
	}))

	group.ExpectedRevision, group.Retired = 1, true
	_, err = s.SaveConnection(ctx, group, actor)
	must(err)
	assertParity(map[string]int64{"group": 65, "workflow": 1}, map[string]int64{"pending": 1})
	group.ExpectedRevision, group.Retired = 2, false
	_, err = s.SaveConnection(ctx, group, actor)
	must(err)
	assertParity(map[string]int64{"group": 66, "workflow": 1}, map[string]int64{"pending": 1})

	polled, err := s.Poll(ctx, pair.NodeA, protocol.PollRequest{Version: protocol.Version, Node: pair.NodeA, Epoch: s.epoch, WriterGeneration: s.writerGeneration, ConfiguredAdapters: []string{"frp"}, ResourceFeatures: protocol.ResourceFeatures()})
	must(err)
	if len(polled.Commands) != 1 {
		t.Fatalf("expected one command, got %d", len(polled.Commands))
	}
	receipt := protocol.NewReceipt(polled.Commands[0], "rejected", "synthetic fixture receipt")
	must(s.AcceptReceipt(ctx, pair.NodeA, receipt))
	// A rejected receipt alone is not the terminal failure that retires a
	// logical workflow; it remains a catalog entry with rejected progress.
	assertParity(map[string]int64{"group": 66, "workflow": 1}, map[string]int64{"rejected": 1})
	plan, err := s.ReadCreationPlan(ctx, "same")
	must(err)
	retire, err := s.PreviewPanelConnectionRetirement(ctx, ConnectionRetirementSelection{WorkflowID: "same", PlanRevision: plan.Plan.Revision, StageRevision: plan.History.Revision, WriterGeneration: s.writerGeneration}, owner)
	must(err)
	_, err = s.ConfirmPanelConnectionRetirement(ctx, retire, ConnectionRetirementDetach, owner)
	must(err)
	assertParity(map[string]int64{"group": 66}, map[string]int64{})

	var retirementDigest string
	must(s.db.QueryRow(ctx, `SELECT retirement_sha256 FROM creation_workflow_plans WHERE workflow_id='same' AND revision=$1`, plan.Plan.Revision).Scan(&retirementDigest))
	_, err = s.db.Exec(ctx, `UPDATE creation_workflow_plans SET retirement_sha256='invalid' WHERE workflow_id='same' AND revision=$1`, plan.Plan.Revision)
	must(err)
	if _, err = s.ListConnections(ctx, BrowseQuery{Search: "same"}); err == nil {
		t.Fatal("catalog accepted a tampered workflow retirement")
	}
	if _, err = s.ReadMonitoringOverview(ctx); err == nil {
		t.Fatal("overview accepted a tampered workflow retirement")
	}
	_, err = s.db.Exec(ctx, `UPDATE creation_workflow_plans SET retirement_sha256=$2 WHERE workflow_id='same' AND revision=$1`, plan.Plan.Revision, retirementDigest)
	must(err)

	// The number of SQL statements must not depend on retained children.
	beforeOverview, beforeInventory := projectionQueryCounts(t, ctx, s, pair.NodeA, "frp:overview-workflow")
	var endpoints []PairEndpoint
	for i := 0; i < 32; i++ {
		endpoints = append(endpoints, PairEndpoint{Node: pair.NodeA, Resource: protocol.Resource{Engine: "frp", Instance: fmt.Sprintf("growth-%02d", i), FRP: &protocol.FRP{
			Credential: "fixture-ref", Server: &protocol.FRPServer{Control: fmt.Sprintf("127.0.0.1:%d", 25000+i)},
		}}})
	}
	review, err = s.PreviewPanelCreationPair(ctx, PairCreationDraft{WorkflowID: "growth", Pair: pair, Transfer: endpoints}, owner)
	must(err)
	_, err = s.ConfirmPanelCreation(ctx, review, owner)
	must(err)
	afterOverview, afterInventory := projectionQueryCounts(t, ctx, s, pair.NodeA, "frp:overview-workflow")
	_, wideInventory := projectionQueryCounts(t, ctx, s, pair.NodeA, "frp:growth-00")
	if beforeOverview != afterOverview || beforeInventory != afterInventory || beforeInventory != wideInventory {
		t.Fatalf("query growth with 32 more children: overview %d -> %d, inventory %d -> %d (wide %d)", beforeOverview, afterOverview, beforeInventory, afterInventory, wideInventory)
	}
	assertParity(map[string]int64{"group": 66, "workflow": 1}, map[string]int64{"pending": 1})
	assertWorkflowProjectionParity(t, ctx, s, pair.NodeA, "frp:growth-00")
	checkOverviewLifecycleReceipts(t, ctx, s, actor, owner)

	testMonitorAdmission(t, ctx, s, pair, actor)
	// The latest group revision must not silently contribute after tampering.
	_, err = s.db.Exec(ctx, `UPDATE connection_revisions SET document=jsonb_set(document,'{retired}','true') WHERE id='same' AND revision=3`)
	must(err)
	if _, err = s.ListConnections(ctx, BrowseQuery{Search: "same"}); err == nil {
		t.Fatal("catalog accepted a tampered current group revision")
	}
	if _, err = s.ReadMonitoringOverview(ctx); err == nil {
		t.Fatal("overview accepted a tampered current group revision")
	}
}

// Exercise the ordinary independent check too. Its empty dependency list
// must neither skip the group lock nor require a managed endpoint.
func testMonitorAdmission(t *testing.T, ctx context.Context, s *Store, pair CreationPair, actor string) {
	t.Helper()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	id := "group-001"
	plan, err := s.ReadConnectionProbePlan(ctx, connectionGroup, id, ConnectionProbeEdit{})
	must(err)
	if !plan.Independent(pair.NodeA) || plan.Blocked || plan.Pending {
		t.Fatal(plan)
	}
	spec := protocol.NativeProbeSpec{ID: "probe1", Kind: "http", Address: "192.0.2.4", Port: 80, Layer: "application", PathRef: &protocol.ProbeObjectRef{ID: id, Revision: plan.Revision}}
	c, err := s.PreviewOperation(ctx, protocol.Command{ID: "independent-job", Node: pair.NodeA, Action: "ensure", Resource: protocol.Resource{Engine: "probe", Instance: spec.ID, Probe: &protocol.ProbeDefinition{Interval: "30s", Spec: spec}}}, actor)
	must(err)
	tx, err := s.db.Begin(ctx)
	must(err)
	defer tx.Rollback(ctx)
	_, err = tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1,0))", "nodrix:connection:"+id)
	must(err)
	blocked, cancel := context.WithTimeout(ctx, 250*time.Millisecond)
	err = s.SubmitConnectionProbe(blocked, c, plan, actor)
	cancel()
	if err == nil || !errors.Is(blocked.Err(), context.DeadlineExceeded) {
		t.Fatalf("admission bypassed concurrent group edit: %v", err)
	}
	must(tx.Rollback(ctx))
	must(s.SubmitConnectionProbe(ctx, c, plan, actor))
	must(s.SubmitConnectionProbe(ctx, c, plan, actor))
	wrong := plan
	wrong.Kind = connectionWorkflow
	if !errors.Is(s.SubmitConnectionProbe(ctx, c, wrong, actor), ErrConflict) {
		t.Fatal("replayed against wrong connection kind")
	}
	_, err = s.SaveConnection(ctx, ConnectionChange{ID: id, CatalogEdit: CatalogEdit{WriterGeneration: s.writerGeneration, ExpectedRevision: 1}, ConnectionDocument: ConnectionDocument{Name: "group", Pair: &pair, Members: []InspectSelection{}, Retired: true}}, actor)
	must(err)
	c.ID = "stale-after-retirement"
	if !errors.Is(s.SubmitConnectionProbe(ctx, c, plan, actor), ErrConflict) {
		t.Fatal("retirement did not invalidate review")
	}
	var count int
	must(s.db.QueryRow(ctx, "select count(*) from jobs where id=$1", c.ID).Scan(&count))
	if count != 0 {
		t.Fatal("stale job recorded")
	}
}
