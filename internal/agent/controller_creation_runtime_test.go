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
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/evidence"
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
	var corrected controller.CreationOwnerReview
	request("POST", "/v1/creation-plans/correction-preview", controller.CreationCorrectionDraft{
		WorkflowID: "owner-blocked", ExpectedPlanRevision: 1, ExpectedStageRevision: 1,
		Dependencies: []controller.CreationDependencyChange{{StageID: "transfer", Before: dep(linkCommands[0]), After: dep(newA)}},
	}, 200, &corrected)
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
	// Native evidence is a separate read-only snapshot. Publish one
	// synthetic positive native observation over authenticated mTLS;
	// receipt/freshness/spec identity must qualify the exact current
	// selection, while a different endpoint remains unknown.
	must(a.sync.scheduledCycle(ctx))
	anchor := a.j.sourceAnchor.Load()
	if anchor == nil || *anchor == "" {
		t.Fatal("missing native evidence acquisition anchor")
	}
	sample := fixtureObservation()
	sample.Node, sample.Epoch, sample.Resource = newA.Node, newA.Epoch, newA.Resource.Key()
	sample.Fence = &newA.Fence
	rawSpec, err := json.Marshal(newA.Resource)
	must(err)
	sample.SpecSHA256 = protocol.Digest(rawSpec)
	sample.Backend, sample.Local, sample.Peer = newA.Resource.Link.Backend, newA.Resource.Link.Local, newA.Resource.Link.Peer
	sample.SourceAnchor = *anchor
	sample.StartedAt, sample.ObservedAt = time.Now().UTC(), time.Now().UTC()
	up := true
	sample.Reading.AdminUp, sample.Reading.OperState = &up, "UP"
	rawSample, err := json.Marshal(sample)
	must(err)
	pub := protocol.TelemetryPublication{TelemetryPosition: protocol.TelemetryPosition{Version: protocol.Version, Node: a.id, Epoch: newA.Epoch, Stream: "owner-pair-evidence", Sequence: 1, LastSequence: 1, PayloadSHA256: protocol.Digest(rawSample)}, Observation: rawSample}
	var ack protocol.TelemetryPosition
	must(a.sync.request(ctx, "POST", "/v1/telemetry", pub, &ack))
	if ack != pub.TelemetryPosition {
		t.Fatal("native evidence not exactly acknowledged")
	}
	// Decode the typed subset; raw observation is an engine-specific
	// interface and remains intact on the wire.
	type memberEvidence struct {
		controller.CreationPairMember
		RuntimeState  string                     `json:"runtime_state"`
		RuntimeReason string                     `json:"runtime_reason"`
		PeerState     string                     `json:"peer_state"`
		PayloadState  string                     `json:"payload_state"`
		Management    *evidence.ManagementHealth `json:"management"`
		Runtime       *struct {
			Expectation evidence.RuntimeExpectation
			Candidate   *struct {
				Reference controller.CounterObservationRef
			}
		} `json:"runtime"`
	}
	type evidenceReport struct {
		Members []memberEvidence `json:"members"`
	}
	var ev evidenceReport
	request("POST", "/v1/creation-plans/evidence", controller.CreationEvidenceQuery{WorkflowID: "owner-composed"}, 200, &ev)
	if len(ev.Members) != 4 || ev.Members[0].RecordState != "selection_changed" || ev.Members[0].Selection.OperationID != linkCommands[0].ID ||
		ev.Members[0].RuntimeState != "local_ready" || ev.Members[0].Runtime == nil || ev.Members[0].Runtime.Candidate == nil ||
		ev.Members[0].Runtime.Candidate.Reference.PayloadSHA256 != pub.PayloadSHA256 || ev.Members[0].Runtime.Expectation.SpecSHA256 != sample.SpecSHA256 {
		t.Fatal("exact current native evidence missing or historical selection rebound", ev.Members)
	}
	for i, m := range ev.Members {
		if m.Management == nil || m.PeerState != "unmeasured" || m.PayloadState != "unmeasured" || i > 0 && m.RuntimeState != "unknown" {
			t.Fatal("native local evidence promoted to peer/payload readiness", m)
		}
	}
	var explicit evidenceReport
	request("POST", "/v1/creation-plans/evidence", controller.CreationEvidenceQuery{Members: []controller.InspectSelection{dep(newA)}}, 200, &explicit)
	if len(explicit.Members) != 1 || explicit.Members[0].RecordState != "retained_match" || explicit.Members[0].RuntimeState != "local_ready" {
		t.Fatal("independent explicit resource could not use same evidence reader", explicit)
	}
	ages := controller.DefaultDiscoveryPolicy()
	ages.SourceMaxAge = time.Nanosecond
	request("POST", "/v1/creation-plans/evidence", controller.CreationEvidenceQuery{Members: []controller.InspectSelection{dep(newA)}, Policy: &ages}, 200, &explicit)
	if explicit.Members[0].RuntimeState != "unknown" {
		t.Fatal("stale native observation promoted to current readiness")
	}
	request("POST", "/v1/creation-plans/evidence", controller.CreationEvidenceQuery{WorkflowID: "owner-composed", Members: []controller.InspectSelection{dep(newA)}}, 422, nil)

	// Correct a settled rejected endpoint using only its affected
	// resource settings. The remaining transfer dependency follows the
	// exact replacement operation; the successful sibling is unchanged.
	bad := pair("owner-correctable", "ee444444444444444444444444444444", "10.144.0.1/30", "10.144.0.2/30", "10.143.0.2/30", "10.143.0.1/30")
	badReview := previewPair(controller.PairCreationDraft{WorkflowID: "owner-correctable", Pair: selectedPair,
		Connectivity: endpoints(bad), Transfer: endpoints(transfer("owner-correctable-transfer", "10.144.0.1", 19604))})
	acount, bcount := fa.count, fb.count
	confirm(badReview)
	cycle()
	failed := status("owner-correctable", "partial")
	okChild, badChild := failed.History.Stages[0].Children[0].Job, failed.History.Stages[0].Children[1].Job
	if okChild.State != "verified" || badChild.State != "rejected" || fa.count != acount+1 || fb.count != bcount {
		t.Fatal("partial fixture failed")
	}
	fixedResource := pair("owner-fixed", "ee444444444444444444444444444444", "10.144.0.1/30", "10.144.0.2/30", "10.144.0.2/30", "10.144.0.1/30")[1].Resource
	edit := controller.CreationCorrectionDraft{WorkflowID: "owner-correctable", ExpectedPlanRevision: 1, ExpectedStageRevision: 1,
		Operations: []controller.CreationOperationChange{{OperationID: badChild.Command.ID, Resource: &fixedResource}}}
	invalid := edit
	invalid.Operations = []controller.CreationOperationChange{{OperationID: okChild.Command.ID, Resource: &fixedResource}}
	request("POST", "/v1/creation-plans/correction-preview", invalid, 422, nil)
	invalid = edit
	invalid.ExpectedPlanRevision = 0
	request("POST", "/v1/creation-plans/correction-preview", invalid, 409, nil)
	var beforeRefresh controller.CreationOwnerReview
	request("POST", "/v1/creation-plans/correction-preview", edit, 200, &beforeRefresh)
	var refresh protocol.Command
	request("POST", "/v1/operations/preview", protocol.Command{ID: "retained-member-refresh", Node: okChild.Command.Node, Action: "ensure", Resource: okChild.Command.Resource}, 200, &refresh)
	request("POST", "/v1/operations/submit", refresh, 202, nil)
	var busy map[string]string
	request("POST", "/v1/creation-plans/correction-preview", edit, 409, &busy)
	if !controller.IsCreationRetainedMemberConflictDiagnostic(busy["error"]) {
		t.Fatal("pending refresh lacks actionable member conflict", busy)
	}
	cycle()
	refreshed, refreshErr := active.Job(ctx, refresh.ID)
	must(refreshErr)
	if refreshed.State != "verified" || refreshed.Receipt.EnsureContinuity != okChild.Command.Fingerprint() || fa.count != acount+1 {
		t.Fatal("independent refresh did not retain exact managed origin without native effect", refreshed)
	}
	request("POST", "/v1/creation-plans/confirm", beforeRefresh, 409, nil)
	noJob(beforeRefresh.Plan.Stages[0].Commands[1].ID)
	var retry, repeat controller.CreationOwnerReview
	request("POST", "/v1/creation-plans/correction-preview", edit, 200, &retry)
	request("POST", "/v1/creation-plans/correction-preview", edit, 200, &repeat)
	if len(retry.Plan.Stages[0].Dependencies) != 1 || retry.Plan.Stages[0].Dependencies[0] != dep(refresh) || retry.Plan.Stages[1].Dependencies[0] != dep(refresh) {
		t.Fatal("exact refresh not included in reviewed current and future dependencies", retry.Plan.Stages)
	}
	// A later equivalent refresh still invalidates the prior exact review,
	// but an ordinary fresh review must remain possible.
	refresh2 := refresh
	refresh2.ID = "retained-member-refresh-again"
	request("POST", "/v1/operations/submit", refresh2, 202, nil)
	cycle()
	secondRefreshJob, refreshErr := active.Job(ctx, refresh2.ID)
	must(refreshErr)
	if secondRefreshJob.State != "verified" || secondRefreshJob.Receipt.EnsureContinuity != okChild.Command.Fingerprint() || fa.count != acount+1 {
		t.Fatal("repeated refresh lost origin", secondRefreshJob)
	}
	request("POST", "/v1/creation-plans/confirm", retry, 409, nil)
	request("POST", "/v1/creation-plans/correction-preview", edit, 200, &retry)
	request("POST", "/v1/creation-plans/correction-preview", edit, 200, &repeat)
	if retry.Plan.Stages[0].Dependencies[0] != dep(refresh2) || retry.Plan.Stages[1].Dependencies[0] != dep(refresh2) {
		t.Fatal("new exact current selection missing")
	}

	if !reflect.DeepEqual(retry, repeat) || retry.Plan.Stages[0].Commands[0].Fingerprint() != okChild.Command.Fingerprint() ||
		retry.Plan.Stages[0].Commands[1].ID == badChild.Command.ID ||
		retry.Plan.Stages[1].Dependencies[1].OperationID != retry.Plan.Stages[0].Commands[1].ID ||
		!reflect.DeepEqual(retry.Plan.Stages[1].Commands, badReview.Plan.Stages[1].Commands) {
		t.Fatal("correction did not preserve verified and remaining intent")
	}
	// An unchanged retry may itself be rejected. A later refresh must
	// update its already-reviewed equivalent dependency, not force the
	// user to reconstruct the entire correction.
	unchangedEdit := edit
	unchangedEdit.Operations = []controller.CreationOperationChange{{OperationID: badChild.Command.ID}}
	var unchangedRetry controller.CreationOwnerReview
	request("POST", "/v1/creation-plans/correction-preview", unchangedEdit, 200, &unchangedRetry)
	confirm(unchangedRetry)
	cycle()
	partialAgain := status("owner-correctable", "partial")
	if partialAgain.History.Stages[1].Children[1].Job.State != "rejected" || fa.count != acount+1 || fb.count != bcount {
		t.Fatal("unchanged retry unexpectedly repeated successful effect")
	}
	refresh3 := refresh
	refresh3.ID = "retained-member-refresh-after-rejection"
	request("POST", "/v1/operations/submit", refresh3, 202, nil)
	cycle()
	edit.ExpectedPlanRevision, edit.ExpectedStageRevision = 2, 2
	edit.Operations = []controller.CreationOperationChange{{OperationID: partialAgain.History.Stages[1].Children[1].Job.Command.ID, Resource: &fixedResource}}
	request("POST", "/v1/creation-plans/correction-preview", edit, 200, &retry)
	if len(retry.Plan.Stages[0].Dependencies) != 1 || retry.Plan.Stages[0].Dependencies[0] != dep(refresh3) || retry.Plan.Stages[1].Dependencies[0] != dep(refresh3) {
		t.Fatal("repeated correction stranded previously reviewed equivalent dependency")
	}
	noJob(retry.Plan.Stages[0].Commands[1].ID)
	confirm(retry)
	cycle()
	waitState("owner-correctable", "pending")
	cycle()
	recovered := status("owner-correctable", "complete")
	if recovered.Progress.PlanRevision != 3 || recovered.Progress.StageRevision != 4 ||
		!recovered.History.Stages[2].Children[0].Job.Receipt.Equal(*okChild.Receipt) || fa.count != acount+1 || fb.count != bcount+1 {
		t.Fatal("correction repeated a successful effect or lost original receipt")
	}
	t.Log("R1_RETAINED_MEMBER_REFRESH_CONTINUATION_PASS exact reviewed refresh, stale review, pending effect, original receipt, no duplicate native effect")
	t.Log("OWNER_CREATION_CORRECTION_EVIDENCE_PASS exact remaining-stage correction, rejected child only, authenticated native local evidence and stale selection, separate peer/payload")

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
	if !reflect.DeepEqual(ids, []string{"owner-blocked", "owner-composed", "owner-correctable", "owner-direct", "owner-shared"}) {
		t.Fatal("pair pagination included unrelated or lost selected plans", ids)
	}
	var empty controller.BrowsePage[controller.CreationPairSummary]
	request("GET", "/v1/creation-plans?node=unrelated-node", nil, 200, &empty)
	if len(empty.Items) != 0 {
		t.Fatal("pair list ignored node selection")
	}
	// Reject overlapping reservations before confirmation or Job admission.
	bindA := frpServerResource("r1-bind-a", "0.0.0.0:21011", "127.0.0.1")
	bindB := frpServerResource("r1-bind-b", "127.0.0.1:21011", "127.0.0.1")
	bindDraft := controller.PairCreationDraft{WorkflowID: "r1-bind-preview", Pair: selectedPair,
		Transfer: []controller.PairEndpoint{{Node: a.id, Resource: bindA}, {Node: a.id, Resource: bindB}}}
	var bindErr map[string]string
	request("POST", "/v1/creation-plans/pair-preview", bindDraft, 422, &bindErr)
	if !strings.Contains(bindErr["error"], "21011") || !strings.Contains(bindErr["error"], a.id) {
		t.Fatal("selected bind conflict lacks actionable evidence", bindErr)
	}
	bindB.FRP.Server.Control = "127.0.0.1:21012"
	bindDraft.Transfer[1].Resource = bindB
	bindReview := previewPair(bindDraft)
	for _, stage := range bindReview.Plan.Stages {
		for _, command := range stage.Commands {
			noJob(command.ID)
		}
	}
	if _, err := active.ReadCreationPlan(ctx, bindDraft.WorkflowID); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatal("preview persisted an attempt", err)
	}
	t.Log("R1_SELECTED_BIND_PREVIEW_PASS")

	// Removing a verified member after a partial attempt makes its exact
	// continuation invalid, even with a previously issued correction review.
	terminal := pair("r1-terminal", "ee555555555555555555555555555555", "10.145.0.1/30", "10.145.0.2/30", "10.143.0.2/30", "10.143.0.1/30")
	terminalReview := previewPair(controller.PairCreationDraft{WorkflowID: "r1-terminal", Pair: selectedPair,
		Connectivity: endpoints(terminal), Transfer: endpoints(transfer("r1-terminal-transfer", "10.145.0.1", 19605))})
	confirm(terminalReview)
	cycle()
	terminalPartial := status("r1-terminal", "partial")
	good, rejected := terminalPartial.History.Stages[0].Children[0].Job, terminalPartial.History.Stages[0].Children[1].Job
	if good.State != "verified" || rejected.State != "rejected" {
		t.Fatal("terminal fixture not partial")
	}
	terminalFixed := pair("r1-terminal-fixed", "ee555555555555555555555555555555", "10.145.0.1/30", "10.145.0.2/30", "10.145.0.2/30", "10.145.0.1/30")[1].Resource
	terminalEdit := controller.CreationCorrectionDraft{WorkflowID: "r1-terminal", ExpectedPlanRevision: 1, ExpectedStageRevision: 1,
		Operations: []controller.CreationOperationChange{{OperationID: rejected.Command.ID, Resource: &terminalFixed}}}
	var staleReview controller.CreationOwnerReview
	request("POST", "/v1/creation-plans/correction-preview", terminalEdit, 200, &staleReview)
	var removal protocol.Command
	request("POST", "/v1/operations/preview", protocol.Command{ID: "r1-terminal-remove", Node: a.id, Action: "remove", Resource: good.Command.Resource}, 200, &removal)
	request("POST", "/v1/operations/submit", removal, 202, nil)
	cycle()
	removed, err := active.Job(ctx, removal.ID)
	must(err)
	if removed.State != "verified" || removed.Receipt == nil || removed.Receipt.Observed != "absent" {
		t.Fatal("fixture member removal not verified", removed)
	}
	terminalStatus := status("r1-terminal", "failed")
	finding := terminalStatus.Progress.Failure
	if finding == nil || finding.OperationID != good.Command.ID || finding.RemovalOperationID != removal.ID ||
		terminalStatus.History.Revision != 1 || !terminalStatus.History.Stages[0].Children[0].Job.Receipt.Equal(*good.Receipt) {
		t.Fatal("terminal disposition lost exact evidence", terminalStatus.Progress)
	}
	var terminalDetail controller.ConnectionSummary
	request("POST", "/v1/connections/detail", controller.ConnectionSelection{Kind: "workflow", ID: "r1-terminal"}, 200, &terminalDetail)
	if !terminalDetail.Retired || terminalDetail.Progress == nil || terminalDetail.Progress.State != "failed" {
		t.Fatal("terminal workflow remains active", terminalDetail)
	}
	request("POST", "/v1/creation-plans/correction-preview", terminalEdit, 409, nil)
	request("POST", "/v1/creation-plans/confirm", staleReview, 409, nil)
	confirm(terminalReview) // Exact replay remains a read, not a new effect.
	cycle()
	for _, stage := range terminalReview.Plan.Stages[1:] {
		for _, command := range stage.Commands {
			noJob(command.ID)
		}
	}
	noJob(staleReview.Plan.Stages[0].Commands[1].ID)
	status("owner-correctable", "complete")
	status("r1-terminal", "failed")
	t.Log("R1_TERMINAL_CREATION_DISPOSITION_PASS exact retained removal, stale correction blocked, no future admission")
	stopDriver()

	// Independently created FRP, no pair-creation workflow. Use a
	// lifecycle-aware synthetic adapter without disturbing the existing
	// STL/Backhaul instances. All management traffic remains real.
	life := &lifecycleFixture{states: map[string]engine.InstanceObservation{}, calls: map[string]int{}}
	a.registry["frp"] = life
	a.reopen(t, ctx)
	standalone := frpServerResource("catalog-standalone", "127.0.0.1:19700", "127.0.0.2")
	other := frpServerResource("catalog-unrelated", "127.0.0.1:19701", "127.0.0.2")
	create := func(id string, r protocol.Resource) protocol.Command {
		t.Helper()
		var c protocol.Command
		request("POST", "/v1/operations/preview", protocol.Command{ID: id, Node: a.id, Action: "ensure", Resource: r}, 200, &c)
		request("POST", "/v1/operations/submit", c, 202, nil)
		must(a.sync.cycle(ctx))
		j, e := active.Job(ctx, c.ID)
		must(e)
		if j.State != "verified" {
			t.Fatal("independent creation", j.State)
		}
		return c
	}
	initial := create("catalog-create-standalone", standalone)
	_ = create("catalog-create-unrelated", other)
	// A retained reservation on the selected node is an early advisory,
	// not a live socket verdict or a new admission prerequisite.
	managedDraft := controller.PairCreationDraft{WorkflowID: "r1-recorded-bind", Pair: selectedPair,
		Transfer: []controller.PairEndpoint{{Node: a.id, Resource: frpServerResource("r1-recorded-bind-new", "127.0.0.1:19700", "127.0.0.2")}}}
	managedReview := previewPair(managedDraft)
	wantFinding := controller.CreationBindFinding{Node: a.id, Stage: managedReview.Plan.Stages[0].ID, Resource: "frp:r1-recorded-bind-new", Claim: "tcp:127.0.0.1:19700"}
	if managedReview.BindObservationUnavailable || !reflect.DeepEqual(managedReview.BindFindings, []controller.CreationBindFinding{wantFinding}) {
		t.Fatal("missing exact recorded bind advisory", managedReview.BindFindings)
	}
	rawFinding, err := json.Marshal(managedReview.BindFindings)
	must(err)
	if strings.Contains(string(rawFinding), standalone.Key()) || strings.Contains(string(rawFinding), "fixture") {
		t.Fatal("advisory disclosed another resource or material")
	}
	noJob(managedReview.Plan.Stages[0].Commands[0].ID)
	managedDraft.Transfer[0].Resource = standalone
	sameSelection := previewPair(managedDraft)
	if sameSelection.BindObservationUnavailable || len(sameSelection.BindFindings) != 0 {
		t.Fatal("same-resource ensure incorrectly reported independent claim")
	}
	managedDraft.Transfer[0].Resource = frpServerResource("r1-recorded-bind-new", "127.0.0.1:19700", "127.0.0.2")
	originalSelection := dep(initial)
	// An explicit ID collision is not mistaken for the workflow
	// of the same name. A one-member group does not invent a peer.
	group := controller.ConnectionChange{ID: "owner-direct", CatalogEdit: controller.CatalogEdit{WriterGeneration: initial.WriterGeneration}, ConnectionDocument: controller.ConnectionDocument{Name: "Standalone FRP", Members: []controller.InspectSelection{originalSelection}}}
	sharedGroup := controller.ConnectionChange{ID: "owner-existing-shared", CatalogEdit: group.CatalogEdit, ConnectionDocument: controller.ConnectionDocument{Name: "Shared existing group", Members: []controller.InspectSelection{originalSelection, dep(linkCommands[1])}}}
	save := func(change controller.ConnectionChange) controller.ConnectionRecord {
		t.Helper()
		var out controller.ConnectionRecord
		request("POST", "/v1/connections/save", change, 200, &out)
		return out
	}
	first := save(group)
	if first.Revision != 1 || !reflect.DeepEqual(first, save(group)) || first.Members[0] != originalSelection {
		t.Fatal("group exact replay")
	}
	save(sharedGroup)
	badEdit := group
	badEdit.Name = "stale"
	request("POST", "/v1/connections/save", badEdit, 409, nil)
	badEdit = group
	badEdit.ID = "foreign-group"
	badEdit.Members = []controller.InspectSelection{dep(linkCommands[0])}
	request("POST", "/v1/connections/save", badEdit, 409, nil)
	// No effect or grouping inferred from the catalog itself.
	if life.calls["ensure:"+standalone.Key()] != 1 || life.calls["ensure:"+other.Key()] != 1 {
		t.Fatal("catalog changed native instance")
	}

	type connectionDetail struct {
		controller.ConnectionSummary
		Group           *controller.ConnectionRecord `json:"group"`
		CurrentRevision int64                        `json:"current_revision"`
		Evidence        struct {
			Members []memberEvidence `json:"members"`
		} `json:"evidence"`
	}
	detail := func(kind, id string, revision int64) connectionDetail {
		t.Helper()
		var out connectionDetail
		request("POST", "/v1/connections/detail", controller.ConnectionSelection{Kind: kind, ID: id, Revision: revision}, 200, &out)
		return out
	}
	d := detail("group", group.ID, 0)
	if d.Group == nil || len(d.Nodes) != 1 || d.Nodes[0] != a.id || d.Members != 1 || d.Evidence.Members[0].RecordState != "retained_match" {
		t.Fatal("standalone catalog detail", d)
	}
	wf := detail("workflow", "owner-composed", 0)
	if wf.Group != nil || wf.Progress == nil || wf.Progress.State != "complete" || len(wf.Evidence.Members) != 4 || wf.Evidence.Members[0].RuntimeState != "local_ready" {
		t.Fatal("unified workflow native detail")
	}
	// Filter before paging, including same-ID distinct kinds.
	cursor = ""
	var unified []string
	for {
		var page controller.BrowsePage[controller.ConnectionSummary]
		path := "/v1/connections?limit=1&node=" + a.id + "&q=owner-"
		if cursor != "" {
			path += "&cursor=" + url.QueryEscape(cursor)
		}
		request("GET", path, nil, 200, &page)
		for _, item := range page.Items {
			if item.ID == "r1-terminal" && (!item.Retired || item.Progress == nil || item.Progress.State != "failed") {
				t.Fatal("terminal record must be retained as history, not a live workflow", item)
			}
			unified = append(unified, item.ID+":"+item.Kind)
		}
		if page.NextCursor == "" {
			break
		}
		cursor = page.NextCursor
	}
	if !reflect.DeepEqual(unified, []string{"owner-blocked:workflow", "owner-composed:workflow", "owner-correctable:workflow", "owner-direct:group", "owner-direct:workflow", "owner-existing-shared:group", "owner-shared:workflow", "r1-terminal:workflow"}) {
		t.Fatal("unified pagination", unified)
	}
	var noGroups controller.BrowsePage[controller.ConnectionSummary]
	request("GET", "/v1/connections?node=unrelated-node", nil, 200, &noGroups)
	if len(noGroups.Items) != 0 {
		t.Fatal("unified node filter")
	}
	rec = httptest.NewRecorder()
	active.LocalWithOwnerCreation(5*time.Second, owner).ServeHTTP(rec, httptest.NewRequest("GET", "/v1/connections", nil))
	if rec.Code != 403 {
		t.Fatal("unverified catalog peer admitted", rec.Code)
	}

	// Use the exact current group member for a native inspection, then
	// shared lifecycle preview and ordinary submit. Neither membership
	// nor a list badge is an execution or current native-state proof.
	lifecycle := func(action string, sel controller.InspectSelection) protocol.Command {
		t.Helper()
		inspection := sel
		inspection.ID = "catalog-" + action + "-inspect"
		inspection.Lifecycle = true
		request("POST", "/v1/resources/inspect", inspection, 202, nil)
		must(a.sync.cycle(ctx))
		var c protocol.Command
		v := controller.InstanceLifecyclePreview{InspectionID: inspection.ID, OperationID: "catalog-" + action, Action: action}
		request("POST", "/v1/instance-lifecycle/preview", v, 200, &c)
		noJob(c.ID)
		request("POST", "/v1/operations/submit", c, 202, nil)
		request("POST", "/v1/operations/submit", c, 202, nil)
		must(a.sync.cycle(ctx))
		j, e := active.Job(ctx, c.ID)
		must(e)
		if j.State != "verified" {
			t.Fatal("native lifecycle not verified", action, j.State, j.Receipt)
		}
		return c
	}
	stop := lifecycle("stop", d.Evidence.Members[0].Current.Selection)
	d = detail("group", group.ID, 0)
	if d.Group.Revision != 1 || d.Group.Members[0] != originalSelection || d.Evidence.Members[0].RecordState != "selection_changed" || d.Evidence.Members[0].Current.Selection.OperationID != stop.ID || d.Evidence.Members[0].RuntimeReason != "intentionally_stopped" || !d.Evidence.Members[0].Current.Present {
		t.Fatal("stop rebound logical group", d)
	}
	if detail("group", sharedGroup.ID, 0).Evidence.Members[0].Current.DesiredLifecycle != "stopped" {
		t.Fatal("shared current selection not visible")
	}
	start := lifecycle("start", d.Evidence.Members[0].Current.Selection)
	detach := lifecycle("detach", dep(start))
	d = detail("group", group.ID, 0)
	if d.Evidence.Members[0].Current.Present || d.Evidence.Members[0].RuntimeReason != "detached" || d.Evidence.Members[0].Current.NativeLifecycle != "active" || d.Evidence.Members[0].Current.Selection.OperationID != detach.ID {
		t.Fatal("detach removed native configuration or lost association", d)
	}
	// Detach is not native absence; do not convert a lack of managed
	// reservation into a positive availability result.
	detachedReview := previewPair(managedDraft)
	if detachedReview.BindObservationUnavailable || len(detachedReview.BindFindings) != 0 {
		t.Fatal("superseded managed intent incorrectly reported as current reservation")
	}
	t.Log("R1_RECORDED_BIND_ADVISORY_PASS current retained claim only, same resource excluded, detached record not reported as current")

	adopt := lifecycle("adopt", d.Evidence.Members[0].Current.Selection)
	d = detail("group", group.ID, 0)
	if d.Evidence.Members[0].Current.Selection.OperationID != adopt.ID || !d.Evidence.Members[0].Current.Present || d.Group.Members[0] != originalSelection {
		t.Fatal("adopt silently rebound historical selection")
	}
	// Metadata update may retain a stale exact historical selection.
	group.ExpectedRevision = 1
	group.Name = "Renamed standalone"
	second := save(group)
	if second.Revision != 2 || second.Members[0] != originalSelection {
		t.Fatal("metadata edit rebound member")
	}
	// An explicit rebind is distinct, and existing Service bindings
	// accept the same current selection with no new service authority.
	group.ExpectedRevision = 2
	group.Members = []controller.InspectSelection{d.Evidence.Members[0].Current.Selection}
	third := save(group)
	if third.Revision != 3 || detail("group", group.ID, 0).Evidence.Members[0].RecordState != "retained_match" || detail("group", group.ID, 1).Group.Members[0] != originalSelection {
		t.Fatal("group revision history lost")
	}
	var bound controller.ServiceRecord
	request("POST", "/v1/services/save", controller.ServiceChange{ID: "catalog-standalone-service", CatalogEdit: group.CatalogEdit, Name: "Independent Service", Endpoints: []controller.ServiceEndpoint{{ID: "entry", Address: "example.test", Protocol: "tcp", Port: 443}}, Bindings: []controller.ServiceBindingSelection{{Selection: third.Members[0], Endpoints: []string{"entry"}}}, PathRunIDs: []string{}}, 409, nil)
	// Service and group revision domains are independent.
	request("POST", "/v1/services/save", controller.ServiceChange{ID: "catalog-standalone-service", CatalogEdit: controller.CatalogEdit{WriterGeneration: initial.WriterGeneration}, Name: "Independent Service", Endpoints: []controller.ServiceEndpoint{{ID: "entry", Address: "example.test", Protocol: "tcp", Port: 443}}, Bindings: []controller.ServiceBindingSelection{{Selection: third.Members[0], Endpoints: []string{"entry"}}}, PathRunIDs: []string{}}, 200, &bound)
	if bound.Revision != 1 || bound.Bindings[0].Selection != third.Members[0] {
		t.Fatal("service exact binding")
	}
	group.ExpectedRevision = 3
	group.Retired = true
	retired := save(group)
	if retired.Revision != 4 || !retired.Retired || !detail("group", group.ID, 0).Evidence.Members[0].Current.Present || detail("group", sharedGroup.ID, 0).Group.Revision != 1 {
		t.Fatal("logical retirement cascaded")
	}
	if life.calls["stop:"+standalone.Key()] != 1 || life.calls["start:"+standalone.Key()] != 1 || life.calls["ensure:"+standalone.Key()] != 1 || life.calls["remove:"+standalone.Key()] != 0 || life.calls["stop:"+other.Key()] != 0 || life.calls["start:"+other.Key()] != 0 {
		t.Fatal("duplicate or unrelated native lifecycle effects")
	}
	// A fresh Controller Store reads exact durable references. No native
	// effects are performed on reopen, and historical revisions survive.
	reopenCatalog, e := controller.Open(ctx, os.Getenv("NODRIX_TEST_PG_DSN"), "epoch-a")
	must(e)
	defer reopenCatalog.Close()
	stopOwner()
	client, stopOwner = openOwner(reopenCatalog)
	if d = detail("group", group.ID, 0); d.Group == nil || d.Group.Revision != 4 || !d.Group.Retired || d.Evidence.Members[0].RecordState != "retained_match" {
		t.Fatal("catalog reopen lost state")
	}
	// A native-default client must not be admitted before its selected
	// server. Reuse the real durable driver and authenticated Agents.
	active = reopenCatalog
	remoteLife := &lifecycleFixture{states: map[string]engine.InstanceObservation{}, calls: map[string]int{}}
	b.registry["frp"] = remoteLife
	b.reopen(t, ctx)
	frpServer := frpServerResource("ordered-frp", "127.0.0.1:19702", "127.0.0.2")
	frpClient := frpClientResource("ordered-frp", "", "127.0.0.1:8080")
	frpClient.FRP.Client.Server = "192.0.2.199:19702"
	ordered := previewPair(controller.PairCreationDraft{WorkflowID: "frp-ordered-pair", Pair: selectedPair, Transfer: []controller.PairEndpoint{{Node: b.id, Resource: frpClient}, {Node: a.id, Resource: frpServer}}})
	if len(ordered.Plan.Stages) != 2 || len(ordered.Plan.Stages[0].Commands) != 1 || len(ordered.Plan.Stages[1].Commands) != 1 {
		t.Fatal("paired native default did not order server first")
	}
	serverCommand, clientCommand := ordered.Plan.Stages[0].Commands[0], ordered.Plan.Stages[1].Commands[0]
	if serverCommand.Node != a.id || clientCommand.Node != b.id || clientCommand.Resource.FRP.Client.LoginFailExit != nil || !reflect.DeepEqual(ordered.Plan.Stages[1].Dependencies, []controller.InspectSelection{dep(serverCommand)}) {
		t.Fatal("ordered pair changed native intent or exact dependency")
	}
	confirm(ordered)
	confirm(ordered)
	noJob(clientCommand.ID)
	must(b.sync.cycle(ctx))
	noJob(clientCommand.ID)
	if remoteLife.calls["ensure:"+frpClient.Key()] != 0 {
		t.Fatal("client ran before server receipt")
	}
	must(a.sync.cycle(ctx))
	waitState("frp-ordered-pair", "ready")
	stopFRPDriver := startDriver(active)
	waitState("frp-ordered-pair", "pending")
	must(b.sync.cycle(ctx))
	waitState("frp-ordered-pair", "complete")
	stopFRPDriver()
	confirm(ordered)
	for _, c := range []protocol.Command{serverCommand, clientCommand} {
		j, e := active.Job(ctx, c.ID)
		must(e)
		if j.State != "verified" || j.Receipt == nil || !reflect.DeepEqual(c, j.Command) {
			t.Fatal("ordered pair lost exact verified job", c.ID)
		}
	}
	if life.calls["ensure:"+frpServer.Key()] != 1 || remoteLife.calls["ensure:"+frpClient.Key()] != 1 {
		t.Fatal("ordered pair replay duplicated effects")
	}
	t.Log("FRP_NATIVE_DEFAULT_ORDER_PG_MTLS_PASS")
	stopOwner()
	t.Log("CONNECTION_CATALOG_LIFECYCLE_PG_MTLS_PASS explicit standalone/shared groups, unified paginated workflow list, exact replay/revisions, stop/start/detach/adopt, no cascade, Service and Controller reopen")
	t.Log("OWNER_CREATION_PAIR_PG_MTLS_PASS native typed direct/composed/reused preview, exact dependency binding, stable selected pair across correction, separate service binding, changed record detection and paginated list")
	t.Log("OWNER_CREATION_RUNTIME_PG_MTLS_PASS actual Unix owner review/confirm/status, direct/reused/composed, independent automatic stages, Controller reopen, current authority, uncertain reconciliation, exact replay, stale dependency correction, unproven origin refusal")
}
