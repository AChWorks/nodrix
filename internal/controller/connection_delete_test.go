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

	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

func TestConnectionDeletePostgres(t *testing.T) {
	dsn := os.Getenv("NODRIX_TEST_CONNECTION_DELETE_DSN")
	if dsn == "" {
		t.Skip("requires new private PostgreSQL database")
	}
	cfg, e := pgx.ParseConfig(dsn)
	if e != nil || cfg.Database != "nodrix_stage_b_test_connection_delete" || !filepath.IsAbs(cfg.Host) || cfg.Password != "" {
		t.Fatal("select dedicated empty private socket database")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	s, e := Open(ctx, dsn, "epoch-a")
	if e != nil {
		t.Fatal(e)
	}
	defer func() { s.Close() }()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	var n int
	must(s.db.QueryRow(ctx, "SELECT count(*) FROM nodes").Scan(&n))
	if n != 0 {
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
	s.creationCleanupAuthority.Store(&creationCleanupAuthority{panelOwner: owner})
	endpoint := func(node, id string, port int) PairEndpoint {
		return PairEndpoint{Node: node, Resource: protocol.Resource{Engine: "frp", Instance: id, FRP: &protocol.FRP{Credential: "fixture", Server: &protocol.FRPServer{Control: fmt.Sprintf("127.0.0.1:%d", port)}}}}
	}
	poll := func(node string, features []string) []protocol.Command {
		t.Helper()
		r, e := s.Poll(ctx, node, protocol.PollRequest{Version: protocol.Version, Node: node, Epoch: s.epoch, WriterGeneration: s.writerGeneration, ConfiguredAdapters: []string{"frp"}, ResourceFeatures: features})
		must(e)
		return r.Commands
	}
	next := func(node, action string) protocol.Command {
		t.Helper()
		commands := poll(node, protocol.ResourceFeatures())
		if len(commands) != 1 || commands[0].Action != action {
			t.Fatalf("expected one %s for %s, got %+v", action, node, commands)
		}
		return commands[0]
	}
	empty := func(node string) {
		t.Helper()
		if c := poll(node, protocol.ResourceFeatures()); len(c) != 0 {
			t.Fatalf("unexpected jobs: %+v", c)
		}
	}
	accept := func(c protocol.Command, state, observed string) {
		t.Helper()
		r := protocol.NewReceipt(c, state, "synthetic native fixture receipt")
		r.Observed = observed
		if c.Action == "ensure" && state == "verified" {
			r.CreationNativeIdentity = protocol.Digest([]byte(c.ID + "-native"))
			r.CreationNativeRevision = protocol.Digest([]byte(c.ID + "-revision"))
		}
		must(s.AcceptReceipt(ctx, c.Node, r))
	}
	inspect := func(c, origin protocol.Command, managed, native string) {
		t.Helper()
		r := protocol.NewReceipt(c, "verified", "synthetic exact native inspection")
		r.DesiredLifecycle, r.NativeLifecycle = managed, native
		r.Observed = "present"
		if native == protocol.InstanceAbsent {
			r.Observed = "absent"
		} else {
			r.NativeInstanceIdentity = protocol.Digest([]byte(origin.ID + "-native"))
			r.NativeInstanceRevision = protocol.Digest([]byte(origin.ID + "-revision"))
		}
		if managed == protocol.InstanceActive || managed == protocol.InstanceStopped {
			r.LifecycleRevision = protocol.Digest([]byte(origin.ID + "-ownership"))
		}
		must(s.AcceptReceipt(ctx, c.Node, r))
	}
	create := func(id string, ports int) ConnectionRetirementSelection {
		t.Helper()
		r, e := s.PreviewPanelCreationPair(ctx, PairCreationDraft{WorkflowID: id, Pair: pair, Transfer: []PairEndpoint{endpoint(pair.NodeA, id+"-a", ports), endpoint(pair.NodeB, id+"-b", ports+1)}}, owner)
		must(e)
		_, e = s.ConfirmPanelCreation(ctx, r, owner)
		must(e)
		v, e := s.ReadCreationPlan(ctx, id)
		must(e)
		return ConnectionRetirementSelection{WorkflowID: id, PlanRevision: v.Plan.Revision, StageRevision: v.History.Revision, WriterGeneration: s.writerGeneration}
	}
	view := func(id string) CreationPlanView { t.Helper(); v, e := s.ReadCreationPlan(ctx, id); must(e); return v }
	review := func(sel ConnectionRetirementSelection) ConnectionDeleteReview {
		t.Helper()
		r, e := s.PreviewPanelConnectionDelete(ctx, sel, owner)
		must(e)
		return r
	}
	confirm := func(r ConnectionDeleteReview) ConnectionDeleteRecord {
		t.Helper()
		d, e := s.ConfirmPanelConnectionDelete(ctx, r, owner)
		must(e)
		return d
	}
	// Confirm while the admitted creation is pending. No new creation
	// stage or removal may be admitted until the original outcome settles.
	sel := create("direct", 24001)
	r := review(sel)
	if len(r.Targets) != 2 || r.Targets[0].Disposition != deleteWaiting || r.Targets[1].Disposition != deleteWaiting {
		t.Fatal(r)
	}
	tampered := r
	tampered.Targets = append([]ConnectionDeleteTarget{}, r.Targets...)
	tampered.Targets[0].Reason = "altered"
	if _, e = s.ConfirmPanelConnectionDelete(ctx, tampered, owner); !errors.Is(e, ErrConflict) {
		t.Fatalf("tamper: %v", e)
	}
	if _, e = s.ConfirmPanelConnectionDelete(ctx, r, "another-owner"); !errors.Is(e, ErrDenied) {
		t.Fatalf("owner: %v", e)
	}
	confirm(r)
	confirm(r)
	if v := view(sel.WorkflowID); v.Progress.State != "deleting" || v.History.Retirement != nil {
		t.Fatal(v.Progress)
	}
	a, b := next(pair.NodeA, "ensure"), next(pair.NodeB, "ensure")
	accept(a, "verified", "present")
	accept(b, "verified", "present")
	// Incompatible Agent must not receive new versioned work.
	if c := poll(pair.NodeA, nil); len(c) != 0 {
		t.Fatal(c)
	}
	ia := next(pair.NodeA, "inspect")
	if again := next(pair.NodeA, "inspect"); again.Fingerprint() != ia.Fingerprint() {
		t.Fatal("duplicate inspection")
	}
	inspect(ia, a, protocol.InstanceStopped, protocol.InstanceStopped)
	ra := next(pair.NodeA, "remove")
	if ra.InstanceLifecycle == nil || ra.InstanceLifecycle.NativeIdentity != protocol.Digest([]byte(a.ID+"-native")) {
		t.Fatal("removal not selected", ra)
	}
	accept(ra, "uncertain", "")
	recovery := next(pair.NodeA, "reconcile")
	accept(recovery, "verified", "absent")
	accept(ra, "verified", "absent")
	empty(pair.NodeA)
	if v := view(sel.WorkflowID); v.History.Retirement != nil {
		t.Fatal("offline peer was treated as absent")
	}
	ib := next(pair.NodeB, "inspect")
	inspect(ib, b, protocol.InstanceActive, protocol.InstanceActive)
	rb := next(pair.NodeB, "remove")
	accept(rb, "verified", "absent")
	empty(pair.NodeB)
	v := view(sel.WorkflowID)
	if v.History.Retirement == nil || v.History.Retirement.Mode != ConnectionRetirementDelete || !v.History.Retirement.Review.CleanupVerified || v.Progress.State != "retired" {
		t.Fatal("no verified retirement", v)
	}
	confirm(r)
	empty(pair.NodeA)
	empty(pair.NodeB)
	// A restart reads the committed record and does not recreate a Job.
	s.Close()
	s, e = Open(ctx, dsn, "epoch-a")
	must(e)
	s.creationCleanupAuthority.Store(&creationCleanupAuthority{panelOwner: owner})
	if v = view(sel.WorkflowID); v.History.Retirement == nil {
		t.Fatal("retirement lost")
	}
	// A new connection can have shared use admitted after confirmation.
	sel = create("shared", 24011)
	a, b = next(pair.NodeA, "ensure"), next(pair.NodeB, "ensure")
	accept(a, "verified", "present")
	accept(b, "verified", "present")
	r = review(sel)
	confirm(r)
	// A current connection association admitted after inspection wins.
	ia = next(pair.NodeA, "inspect")
	inspect(ia, a, protocol.InstanceActive, protocol.InstanceActive)
	selection := InspectSelection{Node: a.Node, Resource: a.Resource.Key(), Source: "central", OperationID: a.ID, Fence: a.Fence, Epoch: a.Epoch, WriterGeneration: a.WriterGeneration}
	change := ConnectionChange{ID: "reused-by-other", ConnectionDocument: ConnectionDocument{Name: "independent", Members: []InspectSelection{selection}}}
	_, e = s.SaveConnection(ctx, change, actor)
	must(e)
	empty(pair.NodeA)
	ib = next(pair.NodeB, "inspect")
	inspect(ib, b, protocol.InstanceActive, protocol.InstanceActive)
	rb = next(pair.NodeB, "remove")
	accept(rb, "verified", "absent")
	empty(pair.NodeB)
	v = view(sel.WorkflowID)
	if v.History.Retirement == nil || v.History.Retirement.Review.CleanupVerified {
		t.Fatal("shared resource falsely removed", v)
	}
	// First creation rejected/uncertain and exact readback proves absence:
	// neither a rejected Ensure nor an offline Agent alone proves removal.
	sel = create("failed", 24021)
	a, b = next(pair.NodeA, "ensure"), next(pair.NodeB, "ensure")
	accept(a, "uncertain", "")
	accept(b, "rejected", "")
	r = review(sel)
	confirm(r)
	rec := next(pair.NodeA, "reconcile")
	accept(rec, "verified", "absent")
	accept(a, "rejected", "absent")
	ia = next(pair.NodeA, "inspect")
	inspect(ia, a, protocol.InstanceAbsent, protocol.InstanceAbsent)
	empty(pair.NodeA)
	ib = next(pair.NodeB, "inspect")
	inspect(ib, b, protocol.InstanceAbsent, protocol.InstanceAbsent)
	empty(pair.NodeB)
	v = view(sel.WorkflowID)
	if v.History.Retirement == nil || !v.History.Retirement.Review.CleanupVerified {
		t.Fatal(v)
	}
	for _, step := range v.History.Deletion.Steps {
		if step.State != deleteNoEffect || step.Removal != nil {
			t.Fatal(step)
		}
	}
	raw, _ := json.Marshal(v.History.Deletion)
	if len(raw) == 0 {
		t.Fatal("missing durable review")
	}
	t.Log("CONNECTION_DELETE_PASS: single confirmation, pending creation, exact stopped/active removal, uncertain reconciliation, offline peer, restart, shared preservation, rejected/absent readback")
}
