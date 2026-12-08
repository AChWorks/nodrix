package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/localapi"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

// The owner application and runtime driver use real Unix peer credentials,
// PostgreSQL, mTLS Agent synchronization and SQLite journals. Only native
// engine effects are synthetic. No direct AdvanceCreationPlan invocation.
func testOwnerCreationRuntimeMTLS(t *testing.T, ctx context.Context, s *controller.Store, a, b *fixtureNode) {
	t.Helper()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	uid := uint32(os.Geteuid())
	actor := fmt.Sprintf("local-uid:%d", uid)
	var allowed atomic.Bool
	allowed.Store(true)
	owner := func(candidate uint32) bool { return candidate == uid && allowed.Load() }
	socket := filepath.Join(t.TempDir(), "owner.sock")
	var active *controller.Store = s
	openOwner := func(store *controller.Store) (*http.Client, func()) {
		t.Helper()
		server, l, err := localapi.Listen(socket, store.LocalWithOwnerCreation(5*time.Second, owner), owner)
		must(err)
		done := make(chan error, 1)
		go func() { done <- server.Serve(l) }()
		tr := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", socket)
		}}
		var stopped bool
		stop := func() {
			if stopped {
				return
			}
			stopped = true
			tr.CloseIdleConnections()
			server.Close()
			if err := <-done; !errors.Is(err, http.ErrServerClosed) {
				t.Error("owner server stop", err)
			}
		}
		t.Cleanup(stop)
		return &http.Client{Transport: tr}, stop
	}
	client, stopOwner := openOwner(active)
	request := func(method, path string, input any, want int, output any) {
		t.Helper()
		var body io.Reader
		if input != nil {
			raw, err := json.Marshal(input)
			must(err)
			body = bytes.NewReader(raw)
		}
		req, err := http.NewRequestWithContext(ctx, method, "http://nodrix"+path, body)
		must(err)
		resp, err := client.Do(req)
		must(err)
		defer resp.Body.Close()
		if resp.StatusCode != want {
			t.Fatalf("%s %s: got HTTP %d want %d", method, path, resp.StatusCode, want)
		}
		if output != nil {
			must(json.NewDecoder(resp.Body).Decode(output))
		}
	}
	preview := func(p controller.CreationPlanSubmission) controller.CreationOwnerReview {
		t.Helper()
		var out controller.CreationOwnerReview
		request("POST", "/v1/creation-plans/preview", p, 200, &out)
		if out.Plan.Actor != actor || out.Plan.Origin != "local-owner" || !protocol.ValidDigest(out.Digest) {
			t.Fatal("unbound owner review")
		}
		return out
	}
	selectedPair := controller.CreationPair{NodeA: a.id, NodeB: b.id}
	endpoints := func(commands []protocol.Command) []controller.PairEndpoint {
		out := []controller.PairEndpoint{}
		for _, c := range commands {
			out = append(out, controller.PairEndpoint{Node: c.Node, Resource: c.Resource})
		}
		return out
	}
	previewPair := func(p controller.PairCreationDraft) controller.CreationOwnerReview {
		t.Helper()
		var out controller.CreationOwnerReview
		request("POST", "/v1/creation-plans/pair-preview", p, 200, &out)
		if out.Plan.Actor != actor || out.Plan.Origin != "local-owner" || out.Plan.Pair == nil || *out.Plan.Pair != p.Pair || !protocol.ValidDigest(out.Digest) {
			t.Fatal("unbound pair review")
		}
		return out
	}
	confirm := func(v controller.CreationOwnerReview) {
		t.Helper()
		var out controller.CreationPlanRecord
		request("POST", "/v1/creation-plans/confirm", v, 202, &out)
		if !reflect.DeepEqual(out, v.Plan) {
			t.Fatal("confirmation changed reviewed intent")
		}
	}
	status := func(id string, want string) controller.CreationOwnerStatus {
		t.Helper()
		var out controller.CreationOwnerStatus
		request("GET", "/v1/creation-plans/"+id, nil, 200, &out)
		if out.Progress.State != want {
			t.Fatalf("%s: got state %s want %s", id, out.Progress.State, want)
		}
		return out
	}
	waitState := func(id, want string) {
		t.Helper()
		deadline := time.Now().Add(6 * time.Second)
		for {
			v, err := active.ReadCreationPlan(ctx, id)
			must(err)
			if v.Progress.State == want {
				return
			}
			if ctx.Err() != nil || time.Now().After(deadline) {
				t.Fatalf("%s: did not reach %s: %v", id, want, v.Progress)
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
	startDriver := func(store *controller.Store) func() {
		t.Helper()
		runCtx, cancel := context.WithCancel(ctx)
		done := make(chan struct{})
		go func() { defer close(done); store.RunOwnerCreationPlans(runCtx, owner, 5*time.Second) }()
		stop := func() {
			cancel()
			select {
			case <-done:
			case <-time.After(6 * time.Second):
				t.Error("runtime driver did not stop")
			}
		}
		t.Cleanup(stop)
		return stop
	}
	noJob := func(id string) {
		t.Helper()
		if _, err := active.Job(ctx, id); !errors.Is(err, pgx.ErrNoRows) {
			t.Fatal("unexpected admitted job", id, err)
		}
	}
	cycle := func() {
		t.Helper()
		must(a.sync.cycle(ctx))
		must(b.sync.cycle(ctx))
	}
	stage := func(id string, commands []protocol.Command, deps []controller.InspectSelection) controller.CreationPlannedStage {
		return controller.CreationPlannedStage{ID: id, Commands: commands, Dependencies: deps}
	}
	draft := func(id string, stages ...controller.CreationPlannedStage) controller.CreationPlanSubmission {
		return controller.CreationPlanSubmission{WorkflowID: id, Stages: stages}
	}
	dep := func(c protocol.Command) controller.InspectSelection {
		return controller.InspectSelection{Node: c.Node, Resource: c.Resource.Key(), Source: "central", OperationID: c.ID, Epoch: c.Epoch, WriterGeneration: c.WriterGeneration, Fence: c.Fence}
	}
	fa, fb := &fakeEngine{state: map[string]bool{}}, &fakeEngine{state: map[string]bool{}}
	a.registry["stl"], b.registry["stl"] = fa, fb
	ba, bb := &backhaulAddressFixtureEngine{routeFixtureEngine{state: map[string]bool{}}}, &backhaulAddressFixtureEngine{routeFixtureEngine{state: map[string]bool{}}}
	a.registry["backhaul"], b.registry["backhaul"] = ba, bb
	a.reopen(t, ctx)
	b.reopen(t, ctx)
	pair := func(id, instance, local, peer, bLocal, bPeer string) []protocol.Command {
		ra, rb := link(instance, local, peer), link(instance, bLocal, bPeer)
		ra.Link.UnderlayLocal, ra.Link.UnderlayPeer = a.spec.Address.IP, b.spec.Address.IP
		rb.Link.UnderlayLocal, rb.Link.UnderlayPeer = b.spec.Address.IP, a.spec.Address.IP
		ca, cb := cmd(id+"-a", "ensure", ra, 0), cmd(id+"-b", "ensure", rb, 0)
		ca.Node, cb.Node = a.id, b.id
		// Draft inputs are ordinary unprepared commands.
		ca.Epoch, cb.Epoch, ca.Actor, cb.Actor = "", "", "", ""
		return []protocol.Command{ca, cb}
	}
	transfer := func(id, host string, port int) []protocol.Command {
		tunnel := fmt.Sprintf("%s:%d", host, port)
		server := protocol.Resource{Engine: "backhaul", Instance: id, Backhaul: &protocol.Backhaul{Role: "server", Transport: "tcp", Tunnel: tunnel, Entry: fmt.Sprintf("%s:%d", a.spec.Address.IP, port+100), Backend: "127.0.0.1:18888", Credential: "fixture"}}
		consumer := protocol.Resource{Engine: "backhaul", Instance: id, Backhaul: &protocol.Backhaul{Role: "client", Transport: "tcp", Tunnel: tunnel, Credential: "fixture"}}
		ca, cb := cmd(id+"-a", "ensure", server, 0), cmd(id+"-b", "ensure", consumer, 0)
		ca.Node, cb.Node, ca.Epoch, cb.Epoch, ca.Actor, cb.Actor = a.id, b.id, "", "", "", ""
		return []protocol.Command{ca, cb}
	}
	// Same handler without a verified Unix peer cannot confirm or preview.
	raw, err := json.Marshal(draft("owner-direct", stage("transfer", transfer("owner-direct-transfer", a.spec.Address.IP, 19600), nil)))
	must(err)
	rec := httptest.NewRecorder()
	s.LocalWithOwnerCreation(5*time.Second, owner).ServeHTTP(rec, httptest.NewRequest("POST", "/v1/creation-plans/preview", bytes.NewReader(raw)))
	if rec.Code != 403 {
		t.Fatal("unverified owner request admitted", rec.Code)
	}
	directDraft := controller.PairCreationDraft{WorkflowID: "owner-direct", Pair: selectedPair, Transfer: endpoints(transfer("owner-direct-transfer", a.spec.Address.IP, 19600))}
	raw, err = json.Marshal(directDraft)
	must(err)
	rec = httptest.NewRecorder()
	s.LocalWithOwnerCreation(5*time.Second, owner).ServeHTTP(rec, httptest.NewRequest("POST", "/v1/creation-plans/pair-preview", bytes.NewReader(raw)))
	if rec.Code != 403 {
		t.Fatal("unverified pair preview admitted", rec.Code)
	}
	rec = httptest.NewRecorder()
	s.LocalWithOwnerCreation(5*time.Second, owner).ServeHTTP(rec, httptest.NewRequest("GET", "/v1/creation-plans", nil))
	if rec.Code != 403 {
		t.Fatal("unverified pair list admitted", rec.Code)
	}
	unknown := directDraft
	unknown.Pair.NodeB = "owner-unknown-node"
	unknown.Transfer = directDraft.Transfer[:1]
	request("POST", "/v1/creation-plans/pair-preview", unknown, 409, nil)
	direct := previewPair(directDraft)
	if len(direct.Plan.Stages) != 1 || len(direct.Plan.Stages[0].Dependencies) != 0 {
		t.Fatal("direct path inferred connectivity")
	}
	again := previewPair(directDraft)
	if !reflect.DeepEqual(direct, again) {
		t.Fatal("pair preview did not keep stable identities")
	}
	noJob(direct.Plan.Stages[0].Commands[0].ID)
	changed := direct
	changed.Digest = protocol.Digest([]byte("different review"))
	request("POST", "/v1/creation-plans/confirm", changed, 422, nil)
	noJob(direct.Plan.Stages[0].Commands[0].ID)
	changed = direct
	changed.Plan.Actor = "local-uid:4294967294"
	request("POST", "/v1/creation-plans/confirm", changed, 409, nil)
	noJob(direct.Plan.Stages[0].Commands[0].ID)
	confirm(direct)
	confirm(direct)
	cycle()
	directView := status("owner-direct", "complete")
	if directView.PairDetails == nil || directView.PairDetails.Pair != selectedPair || directView.PairDetails.Members != 2 ||
		!reflect.DeepEqual(directView.PairDetails.Engines, []string{"backhaul"}) {
		t.Fatal("direct pair projection missing")
	}
	for _, m := range directView.PairDetails.Resources {
		if m.Relation != "operation" || m.Admission != "verified" || m.RecordState != "retained_match" || m.Current == nil || !m.Current.Present {
			t.Fatal("direct member did not preserve effect and selected record")
		}
	}
	if fa.count != 0 || fb.count != 0 || ba.count != 1 || bb.count != 1 {
		t.Fatal("direct creation inferred an extra engine or duplicated effect")
	}

	linkDraft := pair("owner-link", "ee333333333333333333333333333333", "10.143.0.1/30", "10.143.0.2/30", "10.143.0.2/30", "10.143.0.1/30")
	composed := previewPair(controller.PairCreationDraft{WorkflowID: "owner-composed", Pair: selectedPair,
		Connectivity: endpoints(linkDraft), Transfer: endpoints(transfer("owner-composed-transfer", "10.143.0.1", 19601))})
	linkCommands := composed.Plan.Stages[0].Commands
	transferCommands := composed.Plan.Stages[1].Commands
	if !reflect.DeepEqual(composed.Plan.Stages[1].Dependencies, []controller.InspectSelection{dep(linkCommands[0]), dep(linkCommands[1])}) {
		t.Fatal("planned dependencies not bound to exact prepared children")
	}
	stopDriver := startDriver(s)
	confirm(composed)
	must(a.sync.cycle(ctx))
	fb.fail = true
	must(b.sync.cycle(ctx))
	partial := status("owner-composed", "uncertain")
	if partial.PairDetails == nil || len(partial.PairDetails.Resources) != 4 || partial.PairDetails.Resources[2].Admission != "not_admitted" {
		t.Fatal("pair view promoted an unadmitted stage")
	}
	noJob(transferCommands[0].ID)
	success, err := s.Job(ctx, linkCommands[0].ID)
	must(err)
	stopDriver()
	stopOwner()

	// New Store and owner socket, plus a newly started runtime worker.
	// The configured owner was removed: actor text and a durable plan
	// alone do not authorize the next effect. Restore the same configured
	// owner only after verifying that independent recovery stayed intact.
	reopened, err := controller.Open(ctx, os.Getenv("NODRIX_TEST_PG_DSN"), linkCommands[0].Epoch)
	must(err)
	defer reopened.Close()
	active = reopened
	allowed.Store(false)
	client, stopOwner = openOwner(active)
	stopDriver = startDriver(active)
	recCmd := linkCommands[1]
	recCmd.ID, recCmd.Actor, recCmd.Action, recCmd.WriterGeneration = "owner-link-reconcile", "local-uid:0", "reconcile", ""
	execute(t, b.j, recCmd, "local", "verified")
	fb.fail = false
	b.reopen(t, ctx)
	must(b.sync.cycle(ctx))
	waitState("owner-composed", "ready")
	request("GET", "/v1/creation-plans/owner-composed", nil, 403, nil)
	// At least one complete scan with the removed owner.
	time.Sleep(1200 * time.Millisecond)
	noJob(transferCommands[0].ID)
	allowed.Store(true)
	// Two concurrent drivers converge using existing workflow locking.
	stopSecond := startDriver(active)
	waitState("owner-composed", "pending")
	cycle()
	composedView := status("owner-composed", "complete")
	if composedView.PairDetails == nil || composedView.PairDetails.Members != 4 ||
		!reflect.DeepEqual(composedView.PairDetails.Engines, []string{"backhaul", "stl"}) {
		t.Fatal("composed pair grouping missing")
	}
	bindings := []controller.ServiceBindingSelection{}
	for _, m := range composedView.PairDetails.Resources {
		if m.Relation != "operation" || m.Admission != "verified" || m.RecordState != "retained_match" || m.Current == nil || !m.Current.Present {
			t.Fatal("composed member projection is not exact")
		}
		bindings = append(bindings, controller.ServiceBindingSelection{Selection: m.Current.Selection, Endpoints: []string{"entry"}})
	}
	service := controller.ServiceChange{CatalogEdit: controller.CatalogEdit{WriterGeneration: composed.Plan.WriterGeneration},
		ID: "owner-pair-service", Name: "Pair service", Endpoints: []controller.ServiceEndpoint{{ID: "entry", Address: "example.test", Protocol: "tcp", Port: 443}},
		Bindings: bindings, PathRunIDs: []string{}}
	var savedService controller.ServiceRecord
	request("POST", "/v1/services/save", service, 200, &savedService)
	if savedService.Revision != 1 || len(savedService.Bindings) != 4 {
		t.Fatal("explicit service binding from exact pair records failed")
	}
	confirm(composed) // lost confirmation ACK, even after advancement
	current, err := active.Job(ctx, linkCommands[0].ID)
	must(err)
	if !success.Receipt.Equal(*current.Receipt) || fa.count != 1 || fb.count != 1 || ba.count != 2 || bb.count != 2 {
		t.Fatal("restart/reconciliation repeated a native effect")
	}
	stopSecond()
	stopDriver()

	// Reuse a verified existing connection without changing it.
	shared := previewPair(controller.PairCreationDraft{WorkflowID: "owner-shared", Pair: selectedPair,
		Reuse: []controller.InspectSelection{dep(linkCommands[0]), dep(linkCommands[1])}, Transfer: endpoints(transfer("owner-shared-transfer", "10.143.0.1", 19602))})
	confirm(shared)
	cycle()
	sharedView := status("owner-shared", "complete")
	if sharedView.PairDetails == nil || sharedView.PairDetails.Members != 4 {
		t.Fatal("shared pair grouping missing")
	}
	for i, m := range sharedView.PairDetails.Resources {
		if m.RecordState != "retained_match" || i < 2 && (m.Relation != "dependency" || m.Admission != "selected_dependency") ||
			i >= 2 && (m.Relation != "operation" || m.Admission != "verified") {
			t.Fatal("shared connection was represented as a new effect")
		}
	}
	if fa.count != 1 || fb.count != 1 || ba.count != 3 || bb.count != 3 {
		t.Fatal("reuse recreated the connectivity")
	}

	// A stale dependency blocks its own workflow, not another reviewed
	// plan. The owner sees the actual dependency failure, corrects only
	// the remaining plan, and the already verified step stays retained.
	check := linkCommands[0]
	check.ID, check.Action = "owner-inspect-before-transfer", "inspect"
	blockedDraft := draft("owner-blocked", stage("inspect", []protocol.Command{check}, nil),
		stage("transfer", transfer("owner-blocked-transfer", "10.143.0.1", 19603), []controller.InspectSelection{dep(linkCommands[0]), dep(linkCommands[1])}))
	blockedDraft.Pair = &selectedPair
	blocked := preview(blockedDraft)
	confirm(blocked)
	must(a.sync.cycle(ctx))
	newA := linkCommands[0]
	newA.ID = "owner-dependency-changed"
	must(s.SubmitPrepared(ctx, newA, actor))
	must(a.sync.cycle(ctx))
	changedView := status("owner-composed", "complete")
	if changedView.PairDetails.Resources[0].RecordState != "selection_changed" ||
		changedView.PairDetails.Resources[0].Selection.OperationID != linkCommands[0].ID ||
		changedView.PairDetails.Resources[0].Current == nil || changedView.PairDetails.Resources[0].Current.Selection.OperationID != newA.ID {
		t.Fatal("independent changed resource silently rebound historical pair")
	}
	var serviceView controller.ServiceView
	request("GET", "/v1/services/owner-pair-service", nil, 200, &serviceView)
	if serviceView.Record.Revision != savedService.Revision || serviceView.Bindings[0].State != "selection_changed" ||
		serviceView.Record.Bindings[0].Selection.OperationID != linkCommands[0].ID {
		t.Fatal("independent service selection silently rebound")
	}
	st := status("owner-blocked", "ready")
	if st.NextAdmission == nil || st.NextAdmission.State != "blocked" || st.NextAdmission.Class != "conflict" {
		t.Fatal("stale dependency not actionable in owner status", st.NextAdmission)
	}
	// A generic internal plan with matching actor text has no owner
	// confirmation provenance and must never be driven by this worker.
	uncertified := check
	uncertified.ID = "owner-unproven-first"
	uncertifiedNext := check
	uncertifiedNext.ID = "owner-unproven-next"
	_, err = s.ConfirmCreationPlan(ctx, draft("owner-unproven", stage("first", []protocol.Command{uncertified}, nil), stage("next", []protocol.Command{uncertifiedNext}, nil)), actor, func(context.Context, controller.CreationPlannedStage) error { return nil })
	must(err)
	must(a.sync.cycle(ctx))
	stillReady := check
	stillReady.ID = "owner-independent-first"
	independentNext := check
	independentNext.ID = "owner-independent-next"
	independent := preview(draft("owner-independent", stage("first", []protocol.Command{stillReady}, nil), stage("next", []protocol.Command{independentNext}, nil)))
	confirm(independent)
	must(a.sync.cycle(ctx))
	stopDriver = startDriver(active)
	waitState("owner-independent", "pending")
	must(a.sync.cycle(ctx))
	status("owner-independent", "complete")
	noJob(blocked.Plan.Stages[1].Commands[0].ID)
	noJob(uncertifiedNext.ID)
	status("owner-unproven", "ready")
	correction := draft("owner-blocked", stage("transfer", blocked.Plan.Stages[1].Commands, []controller.InspectSelection{dep(newA), dep(linkCommands[1])}))
	correction.ExpectedPlanRevision, correction.ExpectedStageRevision = 1, 1
	swapped := correction
	reverse := controller.CreationPair{NodeA: b.id, NodeB: a.id}
	swapped.Pair = &reverse
	request("POST", "/v1/creation-plans/preview", swapped, 409, nil)
	corrected := preview(correction)
	if corrected.Plan.Pair == nil || *corrected.Plan.Pair != selectedPair {
		t.Fatal("correction lost selected server pair")
	}
	confirm(corrected)
	cycle()
	finished := status("owner-blocked", "complete")
	if finished.Progress.PlanRevision != 2 || finished.Progress.StageRevision != 2 || finished.History.Stages[0].Record.StageID != "inspect" {
		t.Fatal("correction lost prior stage")
	}
	if finished.PairDetails == nil || finished.PairDetails.Members != 4 ||
		finished.PairDetails.Resources[0].Selection.OperationID != newA.ID || finished.PairDetails.Resources[0].RecordState != "retained_match" {
		t.Fatal("corrected projection did not replace stale dependency")
	}
	// Paginate pair summaries before loading detail. Unrelated generic
	// plans must not appear; two-node selection stays distinct from jobs.
	var ids []string
	cursor := ""
	for {
		var page controller.BrowsePage[controller.CreationPairSummary]
		path := "/v1/creation-plans?limit=1&node=" + a.id + "&q=owner-"
		if cursor != "" {
			path += "&cursor=" + url.QueryEscape(cursor)
		}
		request("GET", path, nil, 200, &page)
		for _, item := range page.Items {
			if item.Pair != selectedPair || item.Progress.State != "complete" || item.Members == 0 {
				t.Fatal("invalid pair summary", item.WorkflowID)
			}
			ids = append(ids, item.WorkflowID)
		}
		if page.NextCursor == "" {
			break
		}
		cursor = page.NextCursor
	}
	if !reflect.DeepEqual(ids, []string{"owner-blocked", "owner-composed", "owner-direct", "owner-shared"}) {
		t.Fatal("pair pagination included unrelated or lost selected plans", ids)
	}
	var empty controller.BrowsePage[controller.CreationPairSummary]
	request("GET", "/v1/creation-plans?node=unrelated-node", nil, 200, &empty)
	if len(empty.Items) != 0 {
		t.Fatal("pair list ignored node selection")
	}
	stopDriver()
	stopOwner()
	t.Log("OWNER_CREATION_PAIR_PG_MTLS_PASS native typed direct/composed/reused preview, exact dependency binding, stable selected pair across correction, separate service binding, changed record detection and paginated list")
	t.Log("OWNER_CREATION_RUNTIME_PG_MTLS_PASS actual Unix owner review/confirm/status, direct/reused/composed, independent automatic stages, Controller reopen, current authority, uncertain reconciliation, exact replay, stale dependency correction, unproven origin refusal")
}
