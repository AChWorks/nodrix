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
		var options protocol.FRPServerOptions
		if id == "direct-a" {
			options.KCPBindPort = 24004
		}
		return PairEndpoint{Node: node, Resource: protocol.Resource{Engine: "frp", Instance: id, FRP: &protocol.FRP{Credential: "fixture", Server: &protocol.FRPServer{Options: options, Control: fmt.Sprintf("127.0.0.1:%d", port)}}}}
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
	// Successful creation queues its own read-only checks. Settle them
	// before exercising distinct deletion inspections and retry identities.
	finishCreation := func(workflow string, a, b protocol.Command) {
		t.Helper()
		accept(a, "verified", "present")
		accept(b, "verified", "present")
		for _, origin := range []protocol.Command{a, b} {
			check := next(origin.Node, "inspect")
			if check.ID != "check-"+protocol.Digest([]byte(workflow+"|"+origin.ID+"|"+origin.WriterGeneration)) {
				t.Fatal("expected automatic creation check", check.ID)
			}
			inspect(check, origin, protocol.InstanceActive, protocol.InstanceActive)
		}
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
	assertWorkflowProjectionParity(t, ctx, s, pair.NodeA, "frp:direct-a")
	if c := poll(pair.NodeA, []string{protocol.ResourceFeatureFRP, protocol.ResourceFeatureInstanceLifecycle}); len(c) != 0 {
		t.Fatal("old agent admitted options", c)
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
	finishCreation(sel.WorkflowID, a, b)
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
	// Retry only a blocked member. A peer can finish while the retry is
	// being reviewed; that makes the old document stale, not a second
	// permission to repeat the peer's removal.
	sel = create("retry", 24031)
	a, b = next(pair.NodeA, "ensure"), next(pair.NodeB, "ensure")
	finishCreation(sel.WorkflowID, a, b)
	initial := review(sel)
	confirm(initial)
	ia = next(pair.NodeA, "inspect")
	accept(ia, "rejected", "")
	empty(pair.NodeA)
	if view(sel.WorkflowID).Progress.State != "delete_blocked" {
		t.Fatal("inspection failure was not blocked")
	}
	assertWorkflowProjectionParity(t, ctx, s, pair.NodeA, "frp:retry-a")
	stale := review(sel)
	if !protocol.ValidDigest(stale.RetryOf) || len(stale.Targets) != 1 || stale.Targets[0].Node != pair.NodeA {
		t.Fatal("retry must select only blocked member", stale)
	}
	ib = next(pair.NodeB, "inspect")
	inspect(ib, b, protocol.InstanceActive, protocol.InstanceActive)
	rb = next(pair.NodeB, "remove")
	accept(rb, "verified", "absent")
	empty(pair.NodeB)
	if _, e = s.ConfirmPanelConnectionDelete(ctx, stale, owner); !errors.Is(e, ErrConflict) {
		t.Fatalf("retry stale after peer progress: %v", e)
	}
	retry := review(sel)
	d := confirm(retry)
	if len(d.Retries) != 1 || len(d.Retries[0].Previous) != 1 || d.Retries[0].Previous[0].Inspection.ID != ia.ID {
		t.Fatal("lost prior inspection", d)
	}
	confirm(initial)
	confirm(retry)
	empty(pair.NodeB)
	ia2 := next(pair.NodeA, "inspect")
	if ia2.ID == ia.ID {
		t.Fatal("retry reused terminal inspection")
	}
	inspect(ia2, a, protocol.InstanceStopped, protocol.InstanceStopped)
	ra = next(pair.NodeA, "remove")
	accept(ra, "rejected", "")
	empty(pair.NodeA)
	retry = review(sel)
	confirm(retry)
	ia3 := next(pair.NodeA, "inspect")
	if ia3.ID == ia2.ID {
		t.Fatal("removal rejection reused stale inspection")
	}
	inspect(ia3, a, protocol.InstanceStopped, protocol.InstanceStopped)
	ra2 := next(pair.NodeA, "remove")
	if ra2.ID == ra.ID {
		t.Fatal("removal rejection reused terminal mutation")
	}
	accept(ra2, "uncertain", "")
	recovery = next(pair.NodeA, "reconcile")
	accept(recovery, "rejected", "")
	empty(pair.NodeA)
	if !errors.Is(checkCreationCleanupInFlight(ctx, s.db, pair.NodeA, a.Resource.Key()), ErrConflict) {
		t.Fatal("uncertain removal lost shared-use guard")
	}
	// A new retry of an uncertain Remove reconciles the SAME operation.
	// It cannot issue another Remove until the earlier receipt settles.
	retry = review(sel)
	if retry.Targets[0].Reason != "reconciling_removal" {
		t.Fatal(retry)
	}
	d = confirm(retry)
	for i, target := range d.Review.Targets {
		if target.Node == pair.NodeA && (d.Steps[i].Removal == nil || d.Steps[i].Removal.ID != ra2.ID || d.Steps[i].Recovery != nil) {
			t.Fatal("uncertain removal was dropped", d)
		}
	}
	if !errors.Is(checkCreationCleanupInFlight(ctx, s.db, pair.NodeA, a.Resource.Key()), ErrConflict) {
		t.Fatal("retry bypassed unresolved native-use guard")
	}
	rec2 := next(pair.NodeA, "reconcile")
	if rec2.ID == recovery.ID || rec2.Resource.Key() != ra2.Resource.Key() {
		t.Fatal("wrong recovery selection", rec2)
	}
	accept(rec2, "verified", "present")
	accept(ra2, "rejected", "present")
	empty(pair.NodeA)
	retry = review(sel)
	confirm(retry)
	ia4 := next(pair.NodeA, "inspect")
	// Independent replacement at the same native key is never selected
	// simply because the operator requested Retry.
	foreign := a
	foreign.ID = "independent-native-identity"
	inspect(ia4, foreign, protocol.InstanceActive, protocol.InstanceActive)
	empty(pair.NodeA)
	if view(sel.WorkflowID).Progress.State != "delete_blocked" {
		t.Fatal("changed native identity not blocked")
	}
	retry = review(sel)
	confirm(retry)
	ia5 := next(pair.NodeA, "inspect")
	inspect(ia5, a, protocol.InstanceActive, protocol.InstanceActive)
	ra3 := next(pair.NodeA, "remove")
	accept(ra3, "verified", "absent")
	empty(pair.NodeA)
	v = view(sel.WorkflowID)
	if v.Progress.State != "retired" || !v.History.Retirement.Review.CleanupVerified ||
		len(v.History.Deletion.Retries) != 5 {
		t.Fatal("retry did not retire", v)
	}
	confirm(initial)
	confirm(retry)
	empty(pair.NodeA)
	empty(pair.NodeB)
	for _, id := range []string{ia.ID, ia2.ID, ra.ID, ia3.ID, ra2.ID, recovery.ID, rec2.ID, ia4.ID} {
		if !errors.Is(checkMissingCreationJob(ctx, s.db, id), ErrConflict) {
			t.Fatalf("archived reference %s no longer protects identity", id)
		}
	}
	var schema int
	must(s.db.QueryRow(ctx, "SELECT schema_version FROM controller_identity WHERE singleton").Scan(&schema))
	if schema != ControllerSchemaCurrent {
		t.Fatalf("unbound retry reader schema=%d", schema)
	}
	s.Close()
	s, e = Open(ctx, dsn, "epoch-a")
	must(e)
	s.creationCleanupAuthority.Store(&creationCleanupAuthority{panelOwner: owner})
	if view(sel.WorkflowID).Progress.State != "retired" || view("direct").Progress.State != "retired" {
		t.Fatal("retry or original record lost on reopen")
	}
	// A failed reconciliation of an uncertain Ensure gets a new
	// reconciliation, not a second creation attempt.
	sel = create("retry-creation", 24041)
	a, b = next(pair.NodeA, "ensure"), next(pair.NodeB, "ensure")
	accept(a, "uncertain", "")
	accept(b, "rejected", "")
	confirm(review(sel))
	rec = next(pair.NodeA, "reconcile")
	accept(rec, "rejected", "")
	empty(pair.NodeA)
	retry = review(sel)
	if retry.Targets[0].Reason != "reconciling_creation" {
		t.Fatal(retry)
	}
	confirm(retry)
	rec2 = next(pair.NodeA, "reconcile")
	if rec2.ID == rec.ID {
		t.Fatal("terminal reconcile reused")
	}
	accept(rec2, "verified", "absent")
	accept(a, "rejected", "absent")
	ia = next(pair.NodeA, "inspect")
	inspect(ia, a, protocol.InstanceAbsent, protocol.InstanceAbsent)
	empty(pair.NodeA)
	ib = next(pair.NodeB, "inspect")
	inspect(ib, b, protocol.InstanceAbsent, protocol.InstanceAbsent)
	empty(pair.NodeB)
	if view(sel.WorkflowID).Progress.State != "retired" {
		t.Fatal("reconciled creation was not retired")
	}

	// New legitimate use after a review invalidates it. A fresh review
	// preserves the shared member rather than silently deleting it.
	sel = create("retry-shared", 24051)
	a, b = next(pair.NodeA, "ensure"), next(pair.NodeB, "ensure")
	finishCreation(sel.WorkflowID, a, b)
	confirm(review(sel))
	ia = next(pair.NodeA, "inspect")
	accept(ia, "rejected", "")
	empty(pair.NodeA)
	retry = review(sel)
	selection = InspectSelection{Node: a.Node, Resource: a.Resource.Key(), Source: "central", OperationID: a.ID, Fence: a.Fence, Epoch: a.Epoch, WriterGeneration: a.WriterGeneration}
	_, e = s.SaveConnection(ctx, ConnectionChange{ID: "retry-reused", ConnectionDocument: ConnectionDocument{Name: "new independent use", Members: []InspectSelection{selection}}}, actor)
	must(e)
	if _, e = s.ConfirmPanelConnectionDelete(ctx, retry, owner); !errors.Is(e, ErrConflict) {
		t.Fatalf("retry must recheck shared use: %v", e)
	}
	retry = review(sel)
	if len(retry.Targets) != 1 || retry.Targets[0].Disposition != deletePreserved {
		t.Fatal("fresh review must preserve shared member", retry)
	}
	confirm(retry)
	empty(pair.NodeA)
	ib = next(pair.NodeB, "inspect")
	inspect(ib, b, protocol.InstanceActive, protocol.InstanceActive)
	rb = next(pair.NodeB, "remove")
	accept(rb, "verified", "absent")
	empty(pair.NodeB)
	v = view(sel.WorkflowID)
	if v.Progress.State != "retired" || v.History.Retirement.Review.CleanupVerified {
		t.Fatal("shared retry outcome not preserved", v)
	}
	t.Log("CONNECTION_DELETE_RETRY_PASS: exact retry, stale preview, settled peer, rejected inspection/removal, uncertain prior removal/creation, shared guard, identity mismatch, retained references, restart")
	t.Log("CONNECTION_DELETE_PASS: single confirmation, pending creation, exact stopped/active removal, uncertain reconciliation, offline peer, restart, shared preservation, rejected/absent readback")
}
