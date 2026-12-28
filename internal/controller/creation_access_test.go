package controller

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func testDelegatedCreationWorkflow(t *testing.T, ctx context.Context, s *Store, server *httptest.Server, client *http.Client, call func(string, string, any, int) json.RawMessage, newChange func(string, []AccessGrant) (AccessChange, string), foreignToken string) {
	t.Helper()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	// Every grant is precise and conjunction-based. In particular, no
	// separate operation_submit or whole-node permission is necessary.
	var grants []AccessGrant
	for _, node := range []string{"node-a", "node-b"} {
		for _, res := range []string{"address:workflow-1", "address:workflow-2", "address:workflow-3", "address:workflow-4", "address:revoked-1", "address:revoked-2", "address:race", "address:race-next"} {
			for _, op := range []string{"creation_preview", "creation_pair_preview", "creation_correction_preview", "creation_confirm", "creation_status"} {
				action := "ensure"
				if op == "creation_status" {
					action = ""
				}
				grants = append(grants, AccessGrant{op, node, res, action})
			}
		}
	}
	owner := "fixture-owner"
	change, token := newChange("durable-client", grants)
	_, err := s.SaveAccessClient(ctx, change, owner)
	must(err)
	edit := func(g []AccessGrant, expires *time.Time, rotate bool) {
		t.Helper()
		next := AccessChange{ID: change.ID, ExpectedRevision: change.Revision, Revision: diagnostic.NewRequestID(), Grants: g, ExpiresAt: expires}
		if rotate {
			token, err = NewAccessToken()
			must(err)
			next.CredentialSHA256 = protocol.Digest([]byte(token))
		}
		_, err = s.SaveAccessClient(ctx, next, owner)
		must(err)
		change = next
	}
	cmd := func(id, node, resource string) protocol.Command {
		return protocol.Command{ID: id, Node: node, Action: "ensure", Resource: protocol.Resource{Engine: "address", Instance: resource, Address: &protocol.LogicalAddress{IP: "192.0.2.101"}}}
	}
	plan := func(id string, cs ...protocol.Command) CreationPlanSubmission {
		d := CreationPlanSubmission{WorkflowID: id, Pair: &CreationPair{NodeA: "node-a", NodeB: "node-b"}}
		for i, c := range cs {
			stage := CreationPlannedStage{ID: c.ID, Commands: []protocol.Command{c}}
			if i > 0 {
				prior := cs[i-1]
				stage.Dependencies = []InspectSelection{{Node: prior.Node, Resource: prior.Resource.Key(), Source: "central", OperationID: prior.ID}}
			}
			d.Stages = append(d.Stages, stage)
		}
		return d
	}
	review := func(d CreationPlanSubmission) CreationOwnerReview {
		t.Helper()
		var r CreationOwnerReview
		must(json.Unmarshal(call(token, "creation_preview", d, 200), &r))
		return r
	}
	confirm := func(r CreationOwnerReview) {
		t.Helper()
		raw := call(token, "creation_confirm", r, 200)
		var p CreationPlanRecord
		must(json.Unmarshal(raw, &p))
		if p.AuthorityGeneration != r.Plan.AuthorityGeneration || p.Actor != "api-client:"+change.ID || p.Revision != r.Plan.Revision {
			t.Fatal("confirmation replaced exact selection")
		}
		if bytes.Contains(raw, []byte(token)) || bytes.Contains(raw, []byte(protocol.Digest([]byte(token)))) {
			t.Fatal("credential retained in plan")
		}
	}
	noJob := func(id string) {
		t.Helper()
		if _, e := s.Job(ctx, id); !errors.Is(e, pgx.ErrNoRows) {
			t.Fatal("unexpected admitted Job", id, e)
		}
	}
	settle := func(c protocol.Command) {
		t.Helper()
		poll, e := s.Poll(ctx, c.Node, protocol.PollRequest{Version: protocol.Version, Node: c.Node, Epoch: s.epoch, WriterGeneration: s.writerGeneration, ConfiguredAdapters: []string{"address"}, ResourceFeatures: protocol.ResourceFeatures()})
		must(e)
		var actual protocol.Command
		for _, x := range poll.Commands {
			if x.ID == c.ID {
				actual = x
			}
		}
		if actual.ID == "" {
			t.Fatal("expected dispatched job", c.ID)
		}
		r := protocol.NewReceipt(actual, "verified", "synthetic native effect")
		r.Observed = "present"
		must(s.AcceptReceipt(ctx, c.Node, r))
	}
	waitJob := func(id string) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for {
			j, e := s.Job(ctx, id)
			if e == nil && j.State == "queued" {
				return
			}
			if e != nil && !errors.Is(e, pgx.ErrNoRows) {
				t.Fatal(e)
			}
			if time.Now().After(deadline) {
				t.Fatal("durable worker did not admit", id, e)
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
	status := func(id string) CreationOwnerStatus {
		t.Helper()
		var v CreationOwnerStatus
		must(json.Unmarshal(call(token, "creation_status", accessID{id}, 200), &v))
		return v
	}
	blocked := func(id, stage string) {
		t.Helper()
		v := status(id)
		if v.Progress.State != "ready" || v.NextAdmission == nil || v.NextAdmission.State != "blocked" || v.NextAdmission.Stage != stage {
			t.Fatalf("expected blocked %s; got %+v %+v", stage, v.Progress, v.NextAdmission)
		}
	}
	// Use the actual shared TLS MCP catalog to prepare a plan, and HTTPS
	// to confirm it. A closed MCP session cannot cancel the durable task.
	cs := []protocol.Command{cmd("wf-one", "node-a", "workflow-1"), cmd("wf-two", "node-b", "workflow-2"), cmd("wf-three", "node-a", "workflow-3"), cmd("wf-four", "node-b", "workflow-4")}
	d := plan("durable-workflow", cs...)
	mcpClient := mcp.NewClient(&mcp.Implementation{Name: "durable-fixture", Version: "1"}, nil)
	mc := &http.Client{Transport: accessTestTransport{client.Transport, token}}
	session, e := mcpClient.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: server.URL + "/mcp", HTTPClient: mc, DisableStandaloneSSE: true, MaxRetries: -1}, nil)
	must(e)
	result, e := session.CallTool(ctx, &mcp.CallToolParams{Name: "creation_preview", Arguments: d})
	must(e)
	if result.IsError {
		t.Fatal("MCP review", result.Content)
	}
	raw, e := json.Marshal(result.StructuredContent)
	must(e)
	var envelope struct{ Result CreationOwnerReview }
	must(json.Unmarshal(raw, &envelope))
	r := envelope.Result
	if r.Plan.Origin != creationDelegatedOrigin || r.Plan.AuthorityGeneration <= 0 || len(r.Plan.Stages) != 4 {
		t.Fatal("review provenance", r.Plan)
	}
	noJob(cs[0].ID)
	// A pair-only participant cannot be used as an existence oracle.
	foreign := d
	foreign.WorkflowID = "foreign-pair"
	foreign.Pair = &CreationPair{NodeA: "node-a", NodeB: "node-c"}
	foreign.Stages = foreign.Stages[:1]
	call(token, "creation_preview", foreign, 403)
	call(foreignToken, "creation_confirm", r, 409)
	tampered := r
	tampered.Digest = protocol.Digest([]byte("tampered"))
	call(token, "creation_confirm", tampered, 409)
	confirm(r)
	confirm(r)
	must(session.Close())
	// Current token rotation preserves the authority generation and does
	// not require an open HTTP/MCP session. Old credentials cannot admit.
	oldToken := token
	edit(grants, nil, true)
	req, e := http.NewRequestWithContext(ctx, "GET", server.URL+"/v1/api", nil)
	must(e)
	req.Header.Set("Authorization", "Bearer "+oldToken)
	response, e := client.Do(req)
	must(e)
	response.Body.Close()
	if response.StatusCode != 401 {
		t.Fatal("rotated token authenticated", response.StatusCode)
	}
	confirmed := status(d.WorkflowID)
	if confirmed.Plan.AuthorityGeneration != r.Plan.AuthorityGeneration {
		t.Fatal("rotation changed continuity")
	}
	call(foreignToken, "creation_status", accessID{d.WorkflowID}, 200)
	limited, limitedToken := newChange("status-only-participant", []AccessGrant{{"creation_status", "node-a", "*", ""}})
	_, e = s.SaveAccessClient(ctx, limited, owner)
	must(e)
	call(limitedToken, "creation_status", accessID{d.WorkflowID}, 403)
	for _, tc := range []struct {
		name    string
		extra   []AccessGrant
		manage  bool
		detail  int
		history int
	}{
		{"list", nil, false, 403, 403},
		{"partial-status", []AccessGrant{{"creation_status", "node-a", "*", ""}}, false, 403, 403},
		{"full-status", []AccessGrant{{"creation_status", "node-a", "*", ""}, {"creation_status", "node-b", "*", ""}}, true, 403, 200},
		{"partial-detail", []AccessGrant{{"connection_detail", "node-a", "*", ""}}, false, 403, 403},
		{"full-detail", []AccessGrant{{"connection_detail", "node-a", "*", ""}, {"connection_detail", "node-b", "*", ""}}, true, 200, 403},
	} {
		gs := []AccessGrant{{"connections", "node-a", "*", ""}, {"connections", "node-b", "*", ""}}
		c, tok := newChange("workflow-matrix-"+tc.name, append(gs, tc.extra...))
		_, e = s.SaveAccessClient(ctx, c, owner)
		must(e)
		var page BrowsePage[ConnectionSummary]
		must(json.Unmarshal(call(tok, "connections", accessBrowse{Search: d.WorkflowID}, 200), &page))
		if len(page.Items) != 1 || page.Items[0].Kind != "workflow" || page.Items[0].ManageAllowed != tc.manage {
			t.Fatalf("%s: incorrect workflow destination projection: %+v", tc.name, page.Items)
		}
		call(tok, "connection_detail", ConnectionSelection{Kind: "workflow", ID: d.WorkflowID}, tc.detail)
		call(tok, "creation_status", accessID{d.WorkflowID}, tc.history)
	}
	foreignDraft := d
	foreignDraft.ExpectedPlanRevision = 1
	foreignDraft.ExpectedStageRevision = 1
	call(foreignToken, "creation_preview", foreignDraft, 403)
	// Worker startup needs no human owner or bearer; it uses the current
	// client row plus reviewed provenance. Restart it between stages.
	startWorker := func() func() {
		worker, cancel := context.WithCancel(ctx)
		done := make(chan struct{})
		go func() { defer close(done); s.RunCreationPlans(worker, nil, "", 2*time.Second) }()
		var once sync.Once
		stop := func() { once.Do(func() { cancel(); <-done }) }
		t.Cleanup(stop)
		return stop
	}
	stop := startWorker()
	settle(cs[0])
	waitJob(cs[1].ID)
	stop()
	// Scope loss affects just the unadmitted stage, while prior effects
	// remain intact. A generic internal driver cannot bypass the check.
	reduced := slices.DeleteFunc(append([]AccessGrant{}, grants...), func(g AccessGrant) bool {
		return g.Operation == "creation_confirm" && g.Resource == cs[2].Resource.Key()
	})
	edit(reduced, nil, false)
	settle(cs[1])
	_, e = s.AdvanceCreationPlan(ctx, d.WorkflowID, r.Plan.Actor, func(context.Context, CreationPlannedStage) error { return nil })
	if !errors.Is(e, ErrDenied) {
		t.Fatal("generic driver bypassed current grants", e)
	}
	noJob(cs[2].ID)
	blocked(d.WorkflowID, "access.authorize")
	stop = startWorker()
	// The existing worker checks actual active grants, so restoring a
	// scope in the same active lifetime does not require another review.
	edit(grants, nil, false)
	waitJob(cs[2].ID)
	stop()
	// Expiry happens after an admitted stage; its receipt is still
	// accepted. Renewing the same credential requires new remaining review.
	expiry := time.Now().Add(350 * time.Millisecond)
	edit(grants, &expiry, false)
	for time.Now().Before(expiry.Add(25 * time.Millisecond)) {
		time.Sleep(15 * time.Millisecond)
	}
	settle(cs[2])
	_, e = s.AdvanceCreationPlan(ctx, d.WorkflowID, r.Plan.Actor, func(context.Context, CreationPlannedStage) error { return nil })
	if !errors.Is(e, ErrDenied) {
		t.Fatal("expired authority advanced", e)
	}
	noJob(cs[3].ID)
	edit(grants, nil, false)
	blocked(d.WorkflowID, "creation.access.renew_review")
	// Exact old confirmation cannot be mistaken for a new review.
	call(token, "creation_confirm", r, 409)
	var renewal CreationOwnerReview
	must(json.Unmarshal(call(token, "creation_correction_preview", CreationCorrectionDraft{WorkflowID: d.WorkflowID, ExpectedPlanRevision: 1, ExpectedStageRevision: 3}, 200), &renewal))
	if renewal.Plan.AuthorityGeneration == r.Plan.AuthorityGeneration || len(renewal.Plan.Stages) != 1 || renewal.Plan.Stages[0].Commands[0].Fingerprint() != r.Plan.Stages[3].Commands[0].Fingerprint() {
		t.Fatal("fresh review changed untouched remaining intent", renewal.Plan)
	}
	confirm(renewal)
	settle(cs[3])
	v := status(d.WorkflowID)
	if v.Progress.State != "complete" || v.History.Revision != 4 || v.Plan.Revision != 2 {
		t.Fatal("renewal did not reconcile", v.Progress)
	}
	for _, c := range cs {
		job, e := s.Job(ctx, c.ID)
		must(e)
		if job.State != "verified" {
			t.Fatal("prior effect lost", c.ID)
		}
	}
	// Revoke/issue the same stable principal: a new active lifetime,
	// even when both grants and client ID are identical.
	revoked := []protocol.Command{cmd("revoke-one", "node-a", "revoked-1"), cmd("revoke-two", "node-b", "revoked-2")}
	rd := plan("revoked-workflow", revoked...)
	rr := review(rd)
	confirm(rr)
	revocation := AccessRevocation{ID: change.ID, ExpectedRevision: change.Revision, Revision: diagnostic.NewRequestID()}
	_, e = s.RevokeAccessClient(ctx, revocation, owner)
	must(e)
	change.Revision = revocation.Revision
	settle(revoked[0])
	_, e = s.AdvanceCreationPlan(ctx, rd.WorkflowID, rr.Plan.Actor, func(context.Context, CreationPlannedStage) error { return nil })
	if !errors.Is(e, ErrDenied) {
		t.Fatal("revoked authority advanced", e)
	}
	noJob(revoked[1].ID)
	edit(grants, nil, true)
	blocked(rd.WorkflowID, "creation.access.renew_review")
	call(token, "creation_confirm", rr, 409)
	var renewed CreationOwnerReview
	must(json.Unmarshal(call(token, "creation_correction_preview", CreationCorrectionDraft{WorkflowID: rd.WorkflowID, ExpectedPlanRevision: 1, ExpectedStageRevision: 1}, 200), &renewed))
	confirm(renewed)
	settle(revoked[1])
	if status(rd.WorkflowID).Progress.State != "complete" {
		t.Fatal("revocation renewal not complete")
	}
	// Row-level serialization: an uncommitted owner grant edit holds
	// the existing client row. A simultaneous next-stage admission must
	// observe the committed grant loss, not the request's old snapshot.
	race := []protocol.Command{cmd("race-one", "node-a", "race"), cmd("race-two", "node-b", "race-next")}
	raced := plan("raced-workflow", race...)
	raceReview := review(raced)
	confirm(raceReview)
	settle(race[0])
	tx, e := s.db.Begin(ctx)
	must(e)
	defer tx.Rollback(ctx)
	cut := slices.DeleteFunc(append([]AccessGrant{}, grants...), func(g AccessGrant) bool {
		return g.Operation == "creation_confirm" && g.Resource == race[1].Resource.Key()
	})
	cutRaw, e := json.Marshal(cut)
	must(e)
	revision := diagnostic.NewRequestID()
	_, e = tx.Exec(ctx, "UPDATE api_clients SET grants=$2,revision=$3 WHERE id=$1", change.ID, cutRaw, revision)
	must(e)
	attempt := make(chan error, 1)
	go func() {
		_, e := s.AdvanceCreationPlan(ctx, raced.WorkflowID, raceReview.Plan.Actor, func(context.Context, CreationPlannedStage) error { return nil })
		attempt <- e
	}()
	select {
	case e := <-attempt:
		t.Fatal("admission passed locked authority", e)
	case <-time.After(100 * time.Millisecond):
	}
	must(tx.Commit(ctx))
	change.Revision = revision
	select {
	case e := <-attempt:
		if !errors.Is(e, ErrDenied) {
			t.Fatal("did not observe committed grant loss", e)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	noJob(race[1].ID)
	edit(grants, nil, false)
	stop = startWorker()
	waitJob(race[1].ID)
	stop()
	settle(race[1])
	if status(raced.WorkflowID).Progress.State != "complete" {
		t.Fatal("race recovery")
	}
	t.Log("DELEGATED_CREATION_DURABLE_PG_MCP_PASS exact TLS MCP review, HTTPS confirm/replay, session close, token rotation, process-independent worker, current scope loss/restoration, expiry/revoke and fresh remaining review, concurrent row-locked grant edit, prior receipts; synthetic native effects")
}

// The public result and delivery below are synthetic. Exercise real
// scoped HTTPS and MCP calls, the durable Controller and its existing
// grant semantics without executing native link creation on either node.
func testDelegatedQuickPairing(t *testing.T, ctx context.Context, s *Store, server *httptest.Server, client *http.Client, call func(string, string, any, int) json.RawMessage, newChange func(string, []AccessGrant) (AccessChange, string)) {
	t.Helper()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(diagnostic.Describe(err))
		}
	}
	const id = "lnk_9876543210abcdef9876543210abcdef"
	const workflow = "scoped-quick-pairing"
	const owner = "fixture-owner"
	const senderNode = "scoped-quick-a"
	const recipientNode = "scoped-quick-b"
	for _, node := range []string{senderNode, recipientNode} {
		secret := "synthetic-enrollment-" + node
		cert := protocol.Digest([]byte(node))
		must(s.Register(ctx, protocol.NodeRegistration{Node: node, CertificateSHA256: cert, JoinSHA256: protocol.Digest([]byte(secret)), ExpiresAt: time.Now().Add(time.Hour).UTC().Format(time.RFC3339)}))
		_, err := s.Join(ctx, cert, protocol.Join{Version: protocol.Version, Node: node, Epoch: s.epoch, WriterGeneration: s.writerGeneration, Secret: secret})
		must(err)
	}

	selection := protocol.STLQuickPairing{
		Handoff: protocol.HandoffSelection{ID: "scoped-quick-handoff", Sender: senderNode, Recipient: recipientNode, Mode: "ipsec", LinkID: id},
		IPsec:   &protocol.STLIPsecCreate{STLIPsecEndpoint: protocol.STLIPsecEndpoint{LinkID: id, Encapsulation: "nat-t", UnderlayLocal: "192.0.2.31", UnderlayPeer: "192.0.2.32", Local: "10.216.0.1/30", Peer: "10.216.0.2/30"}},
	}
	draft := PairCreationDraft{WorkflowID: workflow, Pair: CreationPair{NodeA: senderNode, NodeB: recipientNode}, QuickPairings: []protocol.STLQuickPairing{selection}}
	resource := selection.Handoff.Resource()
	var grants []AccessGrant
	for _, node := range []string{senderNode, recipientNode} {
		for _, op := range []string{"creation_pair_preview", "creation_confirm", "creation_status"} {
			action := "ensure"
			if op == "creation_status" {
				action = ""
			}
			grants = append(grants, AccessGrant{op, node, resource, action})
		}
	}
	// A grant on an unrelated resource at the second participant does
	// not authorize the selected pairing, even though both nodes occur.
	incomplete := slices.DeleteFunc(append([]AccessGrant{}, grants...), func(g AccessGrant) bool { return g.Node == recipientNode && g.Operation == "creation_pair_preview" })
	incomplete = append(incomplete, AccessGrant{"creation_pair_preview", recipientNode, "address:one", "ensure"})
	limited, limitedToken := newChange("quick-pair-limited", incomplete)
	_, err := s.SaveAccessClient(ctx, limited, owner)
	must(err)
	call(limitedToken, "creation_pair_preview", draft, 403)
	connectMCP := func(token string) *mcp.ClientSession {
		t.Helper()
		mc := mcp.NewClient(&mcp.Implementation{Name: "protected-pairing-fixture", Version: "1"}, nil)
		hc := &http.Client{Transport: accessTestTransport{client.Transport, token}}
		session, e := mc.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: server.URL + "/mcp", HTTPClient: hc, DisableStandaloneSSE: true, MaxRetries: -1}, nil)
		must(e)
		return session
	}
	mcpCall := func(session *mcp.ClientSession, name string, args any, want bool) json.RawMessage {
		t.Helper()
		res, e := session.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: args})
		must(e)
		if res.IsError == want {
			t.Fatalf("unexpected MCP %s outcome: %v", name, res.Content)
		}
		if !want {
			return nil
		}
		raw, e := json.Marshal(res.StructuredContent)
		must(e)
		var envelope struct{ Result json.RawMessage }
		must(json.Unmarshal(raw, &envelope))
		if len(envelope.Result) == 0 {
			t.Fatal("missing structured MCP result")
		}
		return envelope.Result
	}
	limitedSession := connectMCP(limitedToken)
	mcpCall(limitedSession, "creation_pair_preview", draft, false)
	must(limitedSession.Close())
	change, token := newChange("quick-pair-scoped", grants)
	_, err = s.SaveAccessClient(ctx, change, owner)
	must(err)
	edit := func(g []AccessGrant) {
		t.Helper()
		next := AccessChange{ID: change.ID, ExpectedRevision: change.Revision, Revision: diagnostic.NewRequestID(), Grants: g}
		_, e := s.SaveAccessClient(ctx, next, owner)
		must(e)
		change = next
	}
	noJob := func(id string) {
		t.Helper()
		if _, e := s.Job(ctx, id); !errors.Is(e, pgx.ErrNoRows) {
			t.Fatal("unexpected admitted effect", id, e)
		}
	}
	var review CreationOwnerReview
	session := connectMCP(token)
	defer session.Close()
	must(json.Unmarshal(mcpCall(session, "creation_pair_preview", draft, true), &review))
	if len(review.Plan.Stages) != 2 || review.Plan.Origin != creationDelegatedOrigin {
		t.Fatal("wrong reviewed scope")
	}
	create, ref := review.Plan.Stages[0].Commands[0], review.Plan.Stages[1].Commands[0]
	if create.Validate() != nil || ref.ValidateReviewedPairing() != nil || ref.Validate() == nil {
		t.Fatal("incorrect reviewed reference")
	}
	noJob(create.ID)
	noJob(ref.ID)
	if _, e := s.HandoffStatus(ctx, selection.Handoff.ID); !errors.Is(e, pgx.ErrNoRows) {
		t.Fatal("preview persisted transfer", e)
	}
	withoutConfirm := slices.DeleteFunc(append([]AccessGrant{}, grants...), func(g AccessGrant) bool { return g.Node == recipientNode && g.Operation == "creation_confirm" })
	edit(withoutConfirm)
	call(token, "creation_confirm", review, 403)
	mcpCall(session, "creation_confirm", review, false)
	noJob(create.ID)
	edit(grants)
	mcpCall(session, "creation_confirm", review, true)
	call(token, "creation_confirm", review, 200)
	noJob(ref.ID)
	// Older Agents retain ordinary compatibility, but do not receive an
	// incomplete protected reservation under an older wire contract.
	poll := func(node string, features []string) protocol.PollResult {
		t.Helper()
		out, e := s.Poll(ctx, node, protocol.PollRequest{Version: protocol.Version, Node: node, Epoch: s.epoch, WriterGeneration: s.writerGeneration, ConfiguredAdapters: []string{"stl", "address"}, ResourceFeatures: features})
		must(e)
		return out
	}
	ordinary := protocol.Command{ID: "scoped-quick-ordinary", Node: create.Node, Action: "ensure", Resource: protocol.Resource{Engine: "address", Instance: "scoped-quick-ordinary", Address: &protocol.LogicalAddress{IP: "192.0.2.210"}}}
	must(s.Enqueue(ctx, ordinary, owner))
	legacy := poll(create.Node, nil)
	if len(legacy.Commands) != 1 || legacy.Commands[0].ID != ordinary.ID || legacy.Commands[0].Version != protocol.Version {
		t.Fatal("legacy Agent did not receive exactly its ordinary operation")
	}
	legacyReceipt := protocol.NewReceipt(legacy.Commands[0], "verified", "synthetic ordinary result")
	legacyReceipt.Observed = "present"
	must(s.AcceptReceipt(ctx, create.Node, legacyReceipt))
	actual := poll(create.Node, protocol.ResourceFeatures())
	if len(actual.Commands) != 1 || actual.Commands[0].Fingerprint() != create.Fingerprint() {
		t.Fatal("exact creator not dispatched")
	}
	public, err := selection.Reservation(create.Node)
	must(err)
	public.Link.IPsec = &protocol.STLIPsecLink{ProviderIncarnation: "i1:11111111111111111111111111111111"}
	r := protocol.NewReceipt(create, "verified", "synthetic native result")
	r.Observed, r.QuickPairingResource = "present", &public
	must(s.AcceptReceipt(ctx, create.Node, r))
	status := func() CreationOwnerStatus {
		t.Helper()
		var v CreationOwnerStatus
		must(json.Unmarshal(call(token, "creation_status", accessID{workflow}, 200), &v))
		return v
	}
	v := status()
	if v.NextAdmission == nil || v.NextAdmission.State != "waiting_handoff" {
		t.Fatal("incorrect waiting state", v.NextAdmission)
	}
	// Controller test uses an opaque synthetic envelope and exact ACK;
	// cryptographic transport and actual Journal tests are separate.
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	must(err)
	_, err = s.PollHandoff(ctx, ref.Node, protocol.HandoffPoll{Version: protocol.Version, Node: ref.Node, Epoch: s.epoch, WriterGeneration: s.writerGeneration, PublicKey: key.PublicKey().Bytes()})
	must(err)
	h, err := s.HandoffStatus(ctx, selection.Handoff.ID)
	must(err)
	envelope := protocol.HandoffEnvelope{Binding: protocol.HandoffBinding{Intent: h.Intent, RecipientKeySHA256: protocol.Digest(key.PublicKey().Bytes())}, Ciphertext: bytes.Repeat([]byte{0x42}, 64)}
	must(s.PublishHandoff(ctx, create.Node, envelope))
	delivery := protocol.HandoffReceipt{Binding: envelope.Binding, EnvelopeSHA256: envelope.Fingerprint()}
	edit(withoutConfirm)
	must(s.AcceptHandoff(ctx, ref.Node, delivery))
	allow := func(context.Context, CreationPlannedStage) error { return nil }
	if _, e := s.AdvanceCreationPlan(ctx, workflow, review.Plan.Actor, allow); !errors.Is(e, ErrDenied) {
		t.Fatal("current participant grant bypassed", e)
	}
	noJob(ref.ID)
	v = status()
	if v.NextAdmission == nil || v.NextAdmission.State != "blocked" {
		t.Fatal("scope loss not projected", v.NextAdmission)
	}
	withoutRead := slices.DeleteFunc(append([]AccessGrant{}, grants...), func(g AccessGrant) bool { return g.Node == recipientNode && g.Operation == "creation_status" })
	edit(withoutRead)
	call(token, "creation_status", accessID{workflow}, 403)
	mcpCall(session, "creation_status", accessID{workflow}, false)
	// Restoring the existing scope in the same authority lifetime
	// continues exactly the original review without a new confirmation.
	edit(grants)
	progress, err := s.AdvanceCreationPlan(ctx, workflow, review.Plan.Actor, allow)
	must(err)
	if progress.State != "admitted" {
		t.Fatal("existing review did not continue", progress)
	}
	if len(poll(ref.Node, nil).Commands) != 0 {
		t.Fatal("legacy Agent received resolved protected import")
	}
	actual = poll(ref.Node, protocol.ResourceFeatures())
	if len(actual.Commands) != 1 {
		t.Fatal("expected one recipient effect")
	}
	resolved := actual.Commands[0]
	if resolved.ID != ref.ID || resolved.Validate() != nil || resolved.QuickPairing.Delivery == nil || *resolved.QuickPairing.Delivery != delivery ||
		resolved.QuickPairing.Sender == nil || !samePairingResource(*resolved.QuickPairing.Sender, public) {
		t.Fatal("resolved import changed exact selection")
	}
	recipient, err := selection.Reservation(ref.Node)
	must(err)
	recipient.Link.IPsec = &protocol.STLIPsecLink{ProviderIncarnation: "i1:22222222222222222222222222222222"}
	r = protocol.NewReceipt(resolved, "verified", "synthetic recipient result")
	r.Observed, r.QuickPairingResource = "present", &recipient
	must(s.AcceptReceipt(ctx, ref.Node, r))
	if status().Progress.State != "complete" {
		t.Fatal("reviewed workflow did not complete")
	}
	job, err := s.Job(ctx, create.ID)
	must(err)
	if job.State != "verified" || job.Receipt == nil || job.Receipt.QuickPairingResource == nil || !samePairingResource(*job.Receipt.QuickPairingResource, public) {
		t.Fatal("creator result lost")
	}
	var mcpStatus CreationOwnerStatus
	must(json.Unmarshal(mcpCall(session, "creation_status", accessID{workflow}, true), &mcpStatus))
	if mcpStatus.Progress.State != "complete" {
		t.Fatal("MCP did not project settled pairing")
	}
	t.Log("SCOPED_QUICK_PAIRING_MCP_PASS")
	t.Log("SCOPED_QUICK_PAIRING_HTTPS_PASS")
}

func testDelegatedConnections(t *testing.T, ctx context.Context, s *Store, call func(string, string, any, int) json.RawMessage, newChange func(string, []AccessGrant) (AccessChange, string), ownerToken string, a, b InspectSelection) {
	t.Helper()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	group := func(id string, members ...InspectSelection) ConnectionChange {
		return ConnectionChange{ID: id, CatalogEdit: CatalogEdit{WriterGeneration: s.writerGeneration}, ConnectionDocument: ConnectionDocument{Name: "scoped connection fixture", Members: append([]InspectSelection{}, members...)}}
	}
	// A foreign record sorts between two authorized records. It must
	// neither consume the visible lookahead nor become a cursor.
	for _, v := range []ConnectionChange{group("catalog-conn-a", a), group("catalog-conn-b", a, b), group("catalog-conn-c", a)} {
		call(ownerToken, "connection_save", v, 200)
	}
	direct := group("catalog-conn-direct")
	direct.Pair = &CreationPair{NodeA: a.Node, NodeB: b.Node}
	call(ownerToken, "connection_save", direct, 200)
	var grants []AccessGrant
	for _, op := range []string{"connections", "connection_detail", "connection_save"} {
		grants = append(grants, AccessGrant{op, a.Node, a.Resource, ""})
	}
	client, token := newChange("connection-catalog-client", grants)
	_, err := s.SaveAccessClient(ctx, client, "fixture-owner")
	must(err)
	var page BrowsePage[ConnectionSummary]
	must(json.Unmarshal(call(token, "connections", accessBrowse{Search: "catalog-conn", Limit: 1}, 200), &page))
	if len(page.Items) != 1 || page.Items[0].ID != "catalog-conn-a" || page.NextCursor == "" {
		t.Fatal("scoped first page", page)
	}
	cursor := page.NextCursor
	page = BrowsePage[ConnectionSummary]{}
	must(json.Unmarshal(call(token, "connections", accessBrowse{Search: "catalog-conn", Limit: 1, Cursor: cursor}, 200), &page))
	if len(page.Items) != 1 || page.Items[0].ID != "catalog-conn-c" || page.NextCursor != "" {
		t.Fatal("foreign row consumed lookahead", page)
	}
	call(ownerToken, "connections", accessBrowse{Search: "catalog-conn", Limit: 1, Cursor: cursor}, 400)
	call(token, "connection_detail", ConnectionSelection{Kind: "group", ID: "catalog-conn-b"}, 403)
	call(token, "connection_detail", ConnectionSelection{Kind: "group", ID: "catalog-conn-a"}, 200)
	// Listing and detail are independently granted over every member, not
	// just the first node or the list grant.
	for _, tc := range []struct {
		id      string
		detail  []AccessGrant
		allowed bool
	}{
		{"list-only", nil, false},
		{"partial-detail", []AccessGrant{{Operation: "connection_detail", Node: a.Node, Resource: a.Resource}}, false},
		{"wrong-resource", []AccessGrant{{Operation: "connection_detail", Node: a.Node, Resource: a.Resource}, {Operation: "connection_detail", Node: b.Node, Resource: "connection:catalog-conn-b"}}, false},
		{"full-detail", []AccessGrant{{Operation: "connection_detail", Node: a.Node, Resource: a.Resource}, {Operation: "connection_detail", Node: b.Node, Resource: b.Resource}}, true},
	} {
		grants := []AccessGrant{{Operation: "connections", Node: a.Node, Resource: a.Resource}, {Operation: "connections", Node: b.Node, Resource: b.Resource}}
		grants = append(grants, tc.detail...)
		c, tok := newChange("conn-matrix-"+tc.id, grants)
		_, err = s.SaveAccessClient(ctx, c, "fixture-owner")
		must(err)
		var result BrowsePage[ConnectionSummary]
		must(json.Unmarshal(call(tok, "connections", accessBrowse{Search: "catalog-conn-b"}, 200), &result))
		if len(result.Items) != 1 || result.Items[0].ID != "catalog-conn-b" || result.Items[0].ManageAllowed != tc.allowed {
			t.Fatalf("%s: incorrect list/detail grant projection: %+v", tc.id, result.Items)
		}
		status := 403
		if tc.allowed {
			status = 200
		}
		call(tok, "connection_detail", ConnectionSelection{Kind: "group", ID: "catalog-conn-b"}, status)
	}
	strip := group("catalog-conn-b", a)
	strip.ExpectedRevision = 1
	call(token, "connection_save", strip, 403)
	// A direct association has no native member. Its logical resource
	// grants are sufficient; there is no required synthetic native Job.
	grantDirect := []AccessGrant{}
	for _, op := range []string{"connections", "connection_detail", "connection_save"} {
		for _, node := range []string{a.Node, b.Node} {
			grantDirect = append(grantDirect, AccessGrant{op, node, "connection:" + direct.ID, ""})
		}
	}
	dc, dt := newChange("direct-catalog-client", grantDirect)
	_, err = s.SaveAccessClient(ctx, dc, "fixture-owner")
	must(err)
	call(dt, "connection_detail", ConnectionSelection{Kind: "group", ID: direct.ID}, 200)
	direct.ExpectedRevision = 1
	direct.Name = "direct renamed"
	var saved ConnectionRecord
	must(json.Unmarshal(call(dt, "connection_save", direct, 200), &saved))
	if saved.Revision != 2 || saved.Pair == nil || len(saved.Members) != 0 {
		t.Fatal("direct metadata update", saved)
	}
	page = BrowsePage[ConnectionSummary]{}
	must(json.Unmarshal(call(dt, "connections", accessBrowse{Search: "catalog-conn", Limit: 1}, 200), &page))
	if len(page.Items) != 1 || page.Items[0].ID != direct.ID || page.NextCursor != "" {
		t.Fatal("direct scope", page)
	}
	t.Log("DELEGATED_CONNECTION_CATALOG_PG_PASS exact scoped group detail, old/new mutation scope, authorized pagination/lookahead, direct logical association without native members")
}
