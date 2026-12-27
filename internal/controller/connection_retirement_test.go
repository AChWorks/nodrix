package controller

import (
	"context"
	"encoding/json"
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

func TestConnectionRetirementPostgres(t *testing.T) {
	dsn := os.Getenv("NODRIX_TEST_CONNECTION_RETIREMENT_DSN")
	if dsn == "" {
		t.Skip("requires new private PostgreSQL database")
	}
	cfg, e := pgx.ParseConfig(dsn)
	if e != nil || cfg.Database != "nodrix_stage_b_test_connection_retirement" || !filepath.IsAbs(cfg.Host) || cfg.Password != "" {
		t.Fatal("select dedicated empty private socket database")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	s, e := Open(ctx, dsn, "epoch-a")
	if e != nil {
		t.Fatal(e)
	}
	defer func() { s.Close() }()
	must := func(e error) {
		t.Helper()
		if e != nil {
			t.Fatal(e)
		}
	}
	conflict := func(e error) {
		t.Helper()
		if !errors.Is(e, ErrConflict) {
			t.Fatalf("expected conflict, got %v", e)
		}
	}
	var existing int
	must(s.db.QueryRow(ctx, "SELECT count(*) FROM nodes").Scan(&existing))
	if existing != 0 {
		t.Fatal("fixture not empty")
	}
	pair := CreationPair{"node-a", "node-b"}
	for _, node := range []string{pair.NodeA, pair.NodeB} {
		cert := protocol.Digest([]byte(node + "-cert"))
		secret := node + "-fixture-enrollment-secret"
		must(s.Register(ctx, protocol.NodeRegistration{Node: node, CertificateSHA256: cert, JoinSHA256: protocol.Digest([]byte(secret)), ExpiresAt: time.Now().Add(time.Hour).UTC().Format(time.RFC3339)}))
		_, e = s.Join(ctx, cert, protocol.Join{Version: protocol.Version, Node: node, Epoch: s.epoch, Secret: secret})
		must(e)
	}
	owner := "fixture-owner"
	actor := creationPanelActor(owner)
	endpoint := func(node, id string, port int) PairEndpoint {
		return PairEndpoint{Node: node, Resource: protocol.Resource{Engine: "frp", Instance: id, FRP: &protocol.FRP{Credential: "fixture", Server: &protocol.FRPServer{Control: fmt.Sprintf("127.0.0.1:%d", port)}}}}
	}
	poll := func(node string) []protocol.Command {
		t.Helper()
		r, e := s.Poll(ctx, node, protocol.PollRequest{Version: protocol.Version, Node: node, Epoch: s.epoch, WriterGeneration: s.writerGeneration, ConfiguredAdapters: []string{"frp"}, ResourceFeatures: protocol.ResourceFeatures()})
		must(e)
		return r.Commands
	}
	receipt := func(c protocol.Command, state, observed string) {
		t.Helper()
		r := protocol.NewReceipt(c, state, "synthetic native fixture receipt")
		r.Observed = observed
		must(s.AcceptReceipt(ctx, c.Node, r))
	}
	create := func(d PairCreationDraft) CreationOwnerReview {
		t.Helper()
		r, e := s.PreviewPanelCreationPair(ctx, d, owner)
		must(e)
		_, e = s.ConfirmPanelCreation(ctx, r, owner)
		must(e)
		return r
	}
	selection := func(id string) ConnectionRetirementSelection {
		t.Helper()
		v, e := s.ReadCreationPlan(ctx, id)
		must(e)
		return ConnectionRetirementSelection{WorkflowID: id, PlanRevision: v.Plan.Revision, StageRevision: v.History.Revision, WriterGeneration: s.writerGeneration}
	}
	preview := func(id string) ConnectionRetirementReview {
		t.Helper()
		r, e := s.PreviewPanelConnectionRetirement(ctx, selection(id), owner)
		must(e)
		return r
	}
	type catalogEntry struct {
		id, kind, progress string
		retired            bool
	}
	assertCatalog := func(stage string, wantActive, wantRetired []catalogEntry) {
		t.Helper()
		kinds, progress := map[string]int64{}, map[string]int64{}
		for _, check := range []struct {
			state string
			want  []catalogEntry
		}{{"active", wantActive}, {"retired", wantRetired}} {
			got := []catalogEntry{}
			query := BrowseQuery{State: check.state, Limit: 1}
			for {
				page, e := s.ListConnections(ctx, query)
				must(e)
				for _, item := range page.Items {
					entry := catalogEntry{id: item.ID, kind: item.Kind, retired: item.Retired}
					if item.Progress != nil {
						entry.progress = item.Progress.State
					}
					got = append(got, entry)
					if check.state == "active" {
						kinds[item.Kind]++
						if item.Progress != nil {
							progress[item.Progress.State]++
						}
					}
				}
				if page.NextCursor == "" {
					break
				}
				query.Cursor = page.NextCursor
			}
			if !reflect.DeepEqual(got, check.want) {
				t.Fatalf("%s: %s catalog = %+v, want %+v", stage, check.state, got, check.want)
			}
		}
		overview, e := s.ReadMonitoringOverview(ctx)
		must(e)
		counts := func(values []OperationalCount) map[string]int64 {
			t.Helper()
			out := map[string]int64{}
			for _, value := range values {
				if _, duplicate := out[value.State]; duplicate || value.Count <= 0 {
					t.Fatalf("%s: invalid overview counts: %+v", stage, values)
				}
				out[value.State] = value.Count
			}
			return out
		}
		if got := counts(overview.Connections); !reflect.DeepEqual(got, kinds) {
			t.Fatalf("%s: overview kinds = %v, active catalog = %v", stage, got, kinds)
		}
		if got := counts(overview.WorkflowProgress); !reflect.DeepEqual(got, progress) {
			t.Fatalf("%s: overview progress = %v, active catalog = %v", stage, got, progress)
		}
	}
	// Reproduce the installed failure shape: both endpoint ensures were
	// rejected, then ordinary verified removal of both selected resources.
	initial := create(PairCreationDraft{WorkflowID: "a-failed", Pair: pair, Transfer: []PairEndpoint{endpoint(pair.NodeA, "failed-a", 24001), endpoint(pair.NodeB, "failed-b", 24002)}})
	assertCatalog("pending", []catalogEntry{{id: "a-failed", kind: "workflow", progress: "pending"}}, []catalogEntry{})
	var oldSchema, newSchema int
	must(s.db.QueryRow(ctx, "SELECT schema_version FROM controller_identity WHERE singleton").Scan(&oldSchema))
	pending := preview("a-failed")
	if pending.CleanupVerified || len(pending.Findings) != 2 {
		t.Fatal(pending)
	}
	_, e = s.ConfirmPanelConnectionRetirement(ctx, pending, ConnectionRetirementCleanup, owner)
	conflict(e)
	must(s.db.QueryRow(ctx, "SELECT schema_version FROM controller_identity WHERE singleton").Scan(&newSchema))
	if newSchema != oldSchema {
		t.Fatal("failed confirmation changed schema")
	}
	var original []protocol.Command
	for _, node := range []string{pair.NodeA, pair.NodeB} {
		jobs := poll(node)
		if len(jobs) != 1 {
			t.Fatal(jobs)
		}
		original = append(original, jobs[0])
		receipt(jobs[0], "rejected", "")
	}
	failed := preview("a-failed")
	if failed.CleanupVerified {
		t.Fatal("rejected creation does not prove absence")
	}
	v, e := s.ReadCreationPlan(ctx, "a-failed")
	must(e)
	if v.Progress.State != "rejected" {
		t.Fatal(v.Progress)
	}
	assertCatalog("rejected before cleanup", []catalogEntry{{id: "a-failed", kind: "workflow", progress: "rejected"}}, []catalogEntry{})
	var before int
	must(s.db.QueryRow(ctx, "SELECT count(*) FROM jobs").Scan(&before))
	for i, c := range original {
		remove, e := s.PreviewOperation(ctx, protocol.Command{ID: fmt.Sprintf("remove-%d", i), Node: c.Node, Resource: c.Resource, Action: "remove"}, actor)
		must(e)
		must(s.SubmitPrepared(ctx, remove, actor))
		jobs := poll(c.Node)
		if len(jobs) != 1 || jobs[0].ID != remove.ID {
			t.Fatal(jobs)
		}
		receipt(remove, "verified", "absent")
		if i == 0 && preview("a-failed").CleanupVerified {
			t.Fatal("partial removal reported clean")
		}
	}
	clean := preview("a-failed")
	if !clean.CleanupVerified || len(clean.Findings) != 2 {
		t.Fatal(clean)
	}
	for _, f := range clean.Findings {
		if f.State != "verified_absent" || f.RemovalOperationID == "" {
			t.Fatal(f)
		}
	}
	_, e = s.ConfirmPanelConnectionRetirement(ctx, failed, ConnectionRetirementDetach, owner)
	conflict(e)
	_, e = s.ConfirmPanelConnectionRetirement(ctx, clean, ConnectionRetirementCleanup, "another-owner")
	if !errors.Is(e, ErrDenied) {
		t.Fatal(e)
	}
	retired, e := s.ConfirmPanelConnectionRetirement(ctx, clean, ConnectionRetirementCleanup, owner)
	must(e)
	must(s.db.QueryRow(ctx, "SELECT schema_version FROM controller_identity WHERE singleton").Scan(&newSchema))
	if newSchema != ControllerSchemaCurrent {
		t.Fatal("missing retirement schema activation", newSchema)
	}
	replay, e := s.ConfirmPanelConnectionRetirement(ctx, clean, ConnectionRetirementCleanup, owner)
	must(e)
	a, _ := json.Marshal(retired)
	b, _ := json.Marshal(replay)
	if string(a) != string(b) {
		t.Fatal("replay changed history")
	}
	_, e = s.ConfirmPanelConnectionRetirement(ctx, clean, ConnectionRetirementDetach, owner)
	conflict(e)
	var after int
	must(s.db.QueryRow(ctx, "SELECT count(*) FROM jobs").Scan(&after))
	if after != before+2 {
		t.Fatalf("retirement admitted native jobs: %d -> %d", before, after)
	}
	// Original exact review is unchanged and old confirmations remain
	// idempotent, but the retired workflow cannot admit another stage.
	_, e = s.ConfirmPanelCreation(ctx, initial, owner)
	must(e)
	v, e = s.ReadCreationPlan(ctx, "a-failed")
	must(e)
	if v.Progress.State != "retired" || v.History.Retirement == nil || v.History.Revision != 1 {
		t.Fatal(v)
	}
	assertCatalog("cleaned and retired", []catalogEntry{}, []catalogEntry{{id: "a-failed", kind: "workflow", progress: "retired", retired: true}})
	for _, c := range original {
		j, e := s.Job(ctx, c.ID)
		must(e)
		if j.State != "rejected" || j.Command.Fingerprint() != c.Fingerprint() {
			t.Fatal("original receipt changed")
		}
	}
	// A completed first stage with a real current retained resource is
	// not cleanup. Explicit detach preserves this resource and prevents
	// admission of the not-yet-admitted reviewed successor.
	staged := create(PairCreationDraft{WorkflowID: "b-detach", Pair: pair, Connectivity: []PairEndpoint{endpoint(pair.NodeA, "keep-a", 24003)}, Transfer: []PairEndpoint{endpoint(pair.NodeB, "never-b", 24004)}})
	got := poll(pair.NodeA)
	if len(got) != 1 {
		t.Fatal(got)
	}
	keep := got[0]
	receipt(keep, "verified", "present")
	sel := InspectSelection{Node: keep.Node, Resource: keep.Resource.Key(), Source: "central", OperationID: keep.ID, Fence: keep.Fence, Epoch: keep.Epoch, WriterGeneration: keep.WriterGeneration}
	_, e = s.SaveConnection(ctx, ConnectionChange{ID: "c-shared", ConnectionDocument: ConnectionDocument{Name: "Independent shared use", Members: []InspectSelection{sel}}}, actor)
	must(e)
	detach := preview("b-detach")
	if detach.CleanupVerified {
		t.Fatal("present resource called removed")
	}
	_, e = s.ConfirmPanelConnectionRetirement(ctx, detach, ConnectionRetirementCleanup, owner)
	conflict(e)
	_, e = s.ConfirmPanelConnectionRetirement(ctx, detach, ConnectionRetirementDetach, owner)
	must(e)
	progress, e := s.AdvanceCreationPlan(ctx, "b-detach", actor, creationPanelAuthorizer(actor, owner))
	must(e)
	if progress.State != "retired" || len(poll(pair.NodeB)) != 0 {
		t.Fatal("retired plan advanced", progress)
	}
	if _, e = s.Job(ctx, staged.Plan.Stages[1].Commands[0].ID); !errors.Is(e, pgx.ErrNoRows) {
		t.Fatal("unadmitted operation exists", e)
	}
	shared, e := s.ReadConnectionDetail(ctx, ConnectionSelection{Kind: "group", ID: "c-shared"})
	must(e)
	if shared.Retired || len(shared.Evidence.Members) != 1 || shared.Evidence.Members[0].Current == nil || !shared.Evidence.Members[0].Current.Present {
		t.Fatal("independent resource changed", shared)
	}
	assertCatalog("detached with shared resource",
		[]catalogEntry{{id: "c-shared", kind: "group"}},
		[]catalogEntry{{id: "a-failed", kind: "workflow", progress: "retired", retired: true}, {id: "b-detach", kind: "workflow", progress: "retired", retired: true}})
	// Active/history filters must run before visible pagination.
	for _, q := range []struct {
		state string
		ids   []string
	}{{"active", []string{"c-shared"}}, {"retired", []string{"a-failed", "b-detach"}}, {"all", []string{"a-failed", "b-detach", "c-shared"}}} {
		var ids []string
		query := BrowseQuery{State: q.state, Limit: 1}
		for {
			page, e := s.ListConnections(ctx, query)
			must(e)
			for _, item := range page.Items {
				ids = append(ids, item.ID)
			}
			if page.NextCursor == "" {
				break
			}
			query.Cursor = page.NextCursor
		}
		a, _ := json.Marshal(ids)
		b, _ := json.Marshal(q.ids)
		if string(a) != string(b) {
			t.Fatalf("filter %s: %s != %s", q.state, a, b)
		}
	}
	// Reviewed native selection reuses the ordinary queue and receipts.
	// A stopped member remains managed until an exact verified removal,
	// including reconciliation of the original uncertain removal result.
	create(PairCreationDraft{WorkflowID: "d-selected", Pair: pair, Transfer: []PairEndpoint{endpoint(pair.NodeA, "selected-a", 24005), endpoint(pair.NodeB, "selected-b", 24006)}})
	for i, node := range []string{pair.NodeA, pair.NodeB} {
		jobs := poll(node)
		if len(jobs) != 1 {
			t.Fatal(jobs)
		}
		created := jobs[0]
		receipt(created, "verified", "present")
		inspectID := fmt.Sprintf("selected-inspection-%d", i)
		must(s.QueueResourceInspection(ctx, InspectSelection{ID: inspectID, Node: node, Resource: created.Resource.Key(), Source: "central", OperationID: created.ID, Fence: created.Fence, Epoch: created.Epoch, WriterGeneration: created.WriterGeneration, Lifecycle: true}, actor))
		jobs = poll(node)
		if len(jobs) != 1 || jobs[0].ID != inspectID {
			t.Fatal(jobs)
		}
		inspection := jobs[0]
		ir := protocol.NewReceipt(inspection, "verified", "synthetic selected native configuration")
		ir.Observed = "present"
		ir.DesiredLifecycle = protocol.InstanceStopped
		ir.NativeLifecycle = protocol.InstanceStopped
		ir.LifecycleRevision = protocol.Digest([]byte("ownership-" + node))
		ir.NativeInstanceIdentity = protocol.Digest([]byte("native-" + node))
		ir.NativeInstanceRevision = protocol.Digest([]byte("revision-" + node))
		must(s.AcceptReceipt(ctx, node, ir))
		id := fmt.Sprintf("selected-removal-%d", i)
		remove, e := s.PreviewInstanceLifecycle(ctx, InstanceLifecyclePreview{InspectionID: inspectID, OperationID: id, Action: "remove"}, actor)
		must(e)
		if remove.InstanceLifecycle == nil || remove.InstanceLifecycle.Revision != ir.LifecycleRevision || remove.InstanceLifecycle.NativeIdentity != ir.NativeInstanceIdentity || remove.InstanceLifecycle.NativeRevision != ir.NativeInstanceRevision {
			t.Fatal("preview dropped exact selection", remove)
		}
		must(s.SubmitPrepared(ctx, remove, actor))
		must(s.SubmitPrepared(ctx, remove, actor))
		jobs = poll(node)
		if len(jobs) != 1 || jobs[0].Fingerprint() != remove.Fingerprint() {
			t.Fatal("dispatch dropped exact selection", jobs)
		}
		if i == 0 {
			receipt(remove, "uncertain", "")
			if preview("d-selected").CleanupVerified {
				t.Fatal("uncertain removal reported clean")
			}
			receipt(remove, "verified", "absent")
		} else {
			receipt(remove, "verified", "absent")
		}
	}
	selectedClean := preview("d-selected")
	if !selectedClean.CleanupVerified || len(selectedClean.Findings) != 2 {
		t.Fatal(selectedClean)
	}
	_, e = s.ConfirmPanelConnectionRetirement(ctx, selectedClean, ConnectionRetirementCleanup, owner)
	must(e)
	t.Log("SELECTED_REMOVAL_RETIREMENT_PASS: exact typed preview, ordinary idempotent jobs, uncertain-to-verified receipt, retirement; synthetic native receipts")
	// Reopening the exact same database preserves the records and the
	// original authority/receipts. No native effects are performed here.
	s.Close()
	s, e = Open(ctx, dsn, "epoch-a")
	must(e)
	for id, mode := range map[string]string{"a-failed": ConnectionRetirementCleanup, "b-detach": ConnectionRetirementDetach, "d-selected": ConnectionRetirementCleanup} {
		v, e := s.ReadCreationPlan(ctx, id)
		must(e)
		if v.History.Retirement == nil || v.History.Retirement.Mode != mode || v.Progress.State != "retired" {
			t.Fatal(v)
		}
	}
	assertCatalog("reopened",
		[]catalogEntry{{id: "c-shared", kind: "group"}},
		[]catalogEntry{{id: "a-failed", kind: "workflow", progress: "retired", retired: true}, {id: "b-detach", kind: "workflow", progress: "retired", retired: true}, {id: "d-selected", kind: "workflow", progress: "retired", retired: true}})
	t.Log("CONNECTION_RETIREMENT_POSTGRES_PASS: rejected pair, two exact removals, stale/tampered review, idempotent closure, preserved dependency, no successor, active/history paging, reopened persistence (synthetic native receipts)")
}
