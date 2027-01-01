package controller

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/agent"
	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/localapi"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/AChWorks/nodrix/internal/recovery"
	"github.com/alexedwards/argon2id"
	"github.com/jackc/pgx/v5"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestHumanAuthorityBindingCodec(t *testing.T) {
	for _, b := range []HumanAuthorityBinding{
		{Account: "human-a", Channel: "web", AccountGeneration: 1},
		{Account: "human-a", Channel: "api", AccountGeneration: 1, ChannelGeneration: 2, Connection: "connection-a", ConnectionGeneration: 3},
		{Account: "human-a", Channel: "mcp", AccountGeneration: 1, ChannelGeneration: 2, Connection: "connection-b", ConnectionGeneration: 3},
	} {
		if !b.valid() {
			t.Fatal("valid authority binding rejected")
		}
	}
	for _, b := range []HumanAuthorityBinding{
		{Account: "a", Channel: "web", AccountGeneration: 1, Connection: "c"},
		{Account: "a", Channel: "api", AccountGeneration: 1, Connection: "c"},
		{Account: "a", Channel: "other", AccountGeneration: 1},
		{Account: "a", Channel: "web"},
	} {
		if b.valid() {
			t.Fatal("invalid authority binding accepted")
		}
	}
}

func TestNativeHumanAccess(t *testing.T) {
	dsn := os.Getenv("NODRIX_TEST_HUMAN_ACCESS_DSN")
	if dsn == "" {
		t.Skip("requires dedicated private PostgreSQL human access fixture")
	}
	cfg, e := pgx.ParseConfig(dsn)
	if e != nil || cfg.Database != "nodrix_stage_b_test_human_access" || !filepath.IsAbs(cfg.Host) || cfg.Password != "" {
		t.Fatal("select private empty human access fixture")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	must := func(e error) {
		t.Helper()
		if e != nil {
			t.Fatal(diagnostic.Describe(e))
		}
	}
	conn, e := pgx.ConnectConfig(ctx, cfg)
	must(e)
	var count int
	must(conn.QueryRow(ctx, "SELECT count(*) FROM pg_catalog.pg_tables WHERE schemaname='public'").Scan(&count))
	must(conn.Close(ctx))
	if count != 0 {
		t.Fatal("fixture not empty")
	}
	s, e := Open(ctx, dsn, "human-access-fixture")
	must(e)
	defer s.Close()
	// Actual authenticated Unix owner administration.
	sock := filepath.Join(t.TempDir(), "owner.sock")
	server, l, e := localapi.Listen(sock, s.Local(10*time.Second), func(uid uint32) bool { return uid == uint32(os.Geteuid()) })
	must(e)
	done := make(chan struct{})
	go func() { defer close(done); _ = server.Serve(l) }()
	defer func() { server.Close(); l.Close(); <-done }()
	tr := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", sock)
	}}
	defer tr.CloseIdleConnections()
	local := &http.Client{Transport: tr}
	base := "http://nodrix/v1/access"
	request := func(client *http.Client, method, url, token string, input any, expected int) []byte {
		t.Helper()
		var body io.Reader
		if input != nil {
			raw, e := json.Marshal(input)
			must(e)
			body = bytes.NewReader(raw)
		}
		req, e := http.NewRequestWithContext(ctx, method, url, body)
		must(e)
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		if input != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, e := client.Do(req)
		must(e)
		defer resp.Body.Close()
		raw, e := io.ReadAll(resp.Body)
		must(e)
		if resp.StatusCode != expected {
			t.Fatalf("%s %s got %d want %d: %s", method, req.URL.Path, resp.StatusCode, expected, raw)
		}
		return raw
	}
	direct := httptest.NewRecorder()
	s.Local(time.Second).ServeHTTP(direct, httptest.NewRequest("GET", "/v1/access/accounts", nil))
	if direct.Code != 403 {
		t.Fatal("unverified local account administration")
	}
	for _, node := range []string{"node-a", "node-b", "node-c"} {
		cert := protocol.Digest([]byte(node))
		secret := strings.Repeat("fixture-join-", 4)
		must(s.Register(ctx, protocol.NodeRegistration{Node: node, CertificateSHA256: cert, JoinSHA256: protocol.Digest([]byte(secret)), ExpiresAt: time.Now().Add(time.Hour).UTC().Format(time.RFC3339)}))
		_, e = s.Join(ctx, cert, protocol.Join{Version: protocol.Version, Node: node, Epoch: s.epoch, Secret: secret})
		must(e)
	}
	hash, e := argon2id.CreateHash("fixture-local-password", argon2id.DefaultParams)
	must(e)
	grants := []AccessGrant{{"node", "node-a", "*", ""}, {"nodes", "node-a", "*", ""}, {"operation_preview", "node-a", "address:ordinary", "ensure"}, {"operation_submit", "node-a", "address:ordinary", "ensure"}}
	for _, n := range []string{"node-a", "node-b"} {
		for _, op := range []string{"creation_preview", "creation_pair_preview", "creation_correction_preview", "creation_confirm", "creation_status"} {
			action := "ensure"
			if op == "creation_status" {
				action = ""
			}
			grants = append(grants, AccessGrant{op, n, "*", action})
		}
	}
	account := HumanAccount{ID: "operator-a", Revision: diagnostic.NewRequestID(), Grants: grants, Enabled: true, APIEnabled: true, MCPEnabled: true}
	adminChange := HumanAccountAdminChange{HumanAccountChange: HumanAccountChange{HumanAccount: account}, PreparedPasswordHash: hash}
	raw := request(local, "POST", base+"/accounts/save", "", adminChange, 200)
	if bytes.Contains(raw, []byte(hash)) || bytes.Contains(raw, []byte("password_hash")) {
		t.Fatal("password material exposed")
	}
	must(json.Unmarshal(raw, &account))
	request(local, "POST", base+"/accounts/save", "", adminChange, 200)
	if account.UpdatedBy != fmt.Sprintf("local-uid:%d", os.Geteuid()) {
		t.Fatal("account administration provenance")
	}
	// Two independently revocable connections; grants exist only on the account.
	newConn := func(id, channel string) (LinkedConnectionChange, string) {
		token, e := NewAccessToken()
		must(e)
		return LinkedConnectionChange{ID: id, Account: account.ID, Channel: channel, Revision: diagnostic.NewRequestID(), CredentialSHA256: protocol.Digest([]byte(token))}, token
	}
	api, apiToken := newConn("api-a", "api")
	mc, mcToken := newConn("mcp-a", "mcp")
	for _, v := range []LinkedConnectionChange{api, mc} {
		raw = request(local, "POST", base+"/connections/save", "", v, 200)
		if bytes.Contains(raw, []byte(v.CredentialSHA256)) {
			t.Fatal("linked credential digest exposed")
		}
		request(local, "POST", base+"/connections/save", "", v, 200)
	}
	var version int
	must(s.db.QueryRow(ctx, "SELECT schema_version FROM controller_identity WHERE singleton").Scan(&version))
	if version != ControllerSchemaCurrent {
		t.Fatal("human authority schema activation", version)
	}
	var copies int
	must(s.db.QueryRow(ctx, "SELECT count(*) FROM api_clients WHERE human_account_id=$1 AND grants<>'[]'::jsonb", account.ID).Scan(&copies))
	if copies != 0 {
		t.Fatal("copied grants")
	}
	if _, e = s.AccessClient(ctx, api.ID); !errors.Is(e, pgx.ErrNoRows) {
		t.Fatal("linked connection exposed as independent grant", e)
	}
	if _, e = s.SaveAccessClient(ctx, AccessChange{ID: api.ID, Revision: diagnostic.NewRequestID(), CredentialSHA256: api.CredentialSHA256, Grants: grants}, "fixture-owner"); !errors.Is(e, ErrConflict) {
		t.Fatal("independent account identity collision", e)
	}
	var page LinkedConnectionPage
	must(json.Unmarshal(request(local, "GET", base+"/accounts/"+account.ID+"/connections?limit=1", "", nil, 200), &page))
	if len(page.Connections) != 1 || page.NextCursor == "" {
		t.Fatal("linked pagination", page)
	}
	raw = request(local, "GET", base+"/accounts", "", nil, 200)
	if bytes.Contains(raw, []byte(hash)) {
		t.Fatal("password exposed in listing")
	}
	// Separate human and independent machine accounts remain independent.
	foreign := HumanAccountChange{HumanAccount: HumanAccount{ID: "operator-b", Revision: diagnostic.NewRequestID(), Enabled: true, APIEnabled: true, MCPEnabled: true, Grants: grants}, PasswordHash: hash}
	_, e = s.SaveHumanAccount(ctx, foreign, "fixture-owner")
	must(e)
	other, e := s.AuthenticateHuman(ctx, "operator-b", "fixture-local-password")
	must(e)
	standaloneToken, e := NewAccessToken()
	must(e)
	_, e = s.SaveAccessClient(ctx, AccessChange{ID: "standalone", Revision: diagnostic.NewRequestID(), CredentialSHA256: protocol.Digest([]byte(standaloneToken)), Grants: []AccessGrant{{"node", "node-a", "*", ""}}}, "fixture-owner")
	must(e)
	web, e := s.NewHumanAccess(nil)
	must(e)
	session, e := s.AuthenticateHuman(ctx, account.ID, "fixture-local-password")
	must(e)
	if _, e = s.AuthenticateHuman(ctx, account.ID, "wrong"); !errors.Is(e, ErrDenied) {
		t.Fatal("incorrect password admitted", e)
	}
	if _, e = s.SaveOwnLinkedConnection(ctx, other, api); !errors.Is(e, ErrDenied) {
		t.Fatal("foreign human changed connection", e)
	}
	handler, e := s.AccessHTTP(10*time.Second, 1<<20, nil)
	must(e)
	tls := httptest.NewTLSServer(handler)
	defer tls.Close()
	httpCall := func(token, op string, input any, expected int) json.RawMessage {
		t.Helper()
		raw := request(tls.Client(), "POST", tls.URL+"/v1/api/"+op, token, input, expected)
		if expected == 401 {
			return nil
		}
		var out struct{ Result json.RawMessage }
		must(json.Unmarshal(raw, &out))
		return out.Result
	}
	webCall := func(w HumanAccessSession, op string, input any, expected int) json.RawMessage {
		t.Helper()
		raw, e := json.Marshal(input)
		must(e)
		code, out := web.Invoke(ctx, w, op, raw)
		if code != expected {
			t.Fatalf("Web adapter %s got %d want %d %+v", op, code, expected, out.Error)
		}
		result, e := json.Marshal(out.Result)
		must(e)
		return result
	}
	mcpClient := mcp.NewClient(&mcp.Implementation{Name: "human-fixture", Version: "1"}, nil)
	connect := func(token string) (*mcp.ClientSession, error) {
		client := &http.Client{Transport: accessTestTransport{tls.Client().Transport, token}}
		return mcpClient.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: tls.URL + "/mcp", HTTPClient: client, DisableStandaloneSSE: true, MaxRetries: -1}, nil)
	}
	msession, e := connect(mcToken)
	must(e)
	defer msession.Close()
	mcpCall := func(session *mcp.ClientSession, op string, input any, allowed bool) json.RawMessage {
		t.Helper()
		v, e := session.CallTool(ctx, &mcp.CallToolParams{Name: op, Arguments: input})
		must(e)
		if v.IsError == allowed {
			t.Fatalf("MCP %s unexpected error status %v", op, v.IsError)
		}
		raw, e := json.Marshal(v.StructuredContent)
		must(e)
		var out struct{ Result json.RawMessage }
		must(json.Unmarshal(raw, &out))
		return out.Result
	}
	if wrong, e := connect(apiToken); e == nil {
		wrong.Close()
		t.Fatal("API credential admitted on MCP")
	}
	httpCall(mcToken, "node", accessNode{"node-a"}, 401)
	if a, m := s.LastAccessCalls(); a != nil || m != nil {
		t.Fatal("wrong channel or discovery recorded as a successful operation")
	}
	httpCall(apiToken, "node", accessNode{"node-a"}, 200)
	lastAPI, _ := s.LastAccessCalls()
	httpCall(apiToken, "node", accessNode{"node-b"}, 403)
	mcpCall(msession, "node", accessNode{"node-a"}, true)
	_, lastMCP := s.LastAccessCalls()
	mcpCall(msession, "node", accessNode{"node-b"}, false)
	webCall(session, "node", accessNode{"node-a"}, 200)
	webCall(session, "node", accessNode{"node-b"}, 403)
	httpCall(apiToken, "accounts_save", map[string]any{}, 404)
	if a, m := s.LastAccessCalls(); a == nil || m == nil || a != lastAPI || m != lastMCP || a.Connection != api.ID || m.Connection != mc.ID || a.Actor != "human:"+account.ID || m.Actor != a.Actor {
		t.Fatal("denied, unknown or web requests replaced verified channel evidence")
	}
	editGrants := func(next []AccessGrant) {
		t.Helper()
		v := account
		v.Revision = diagnostic.NewRequestID()
		v.Grants = next
		out, e := s.SaveHumanAccount(ctx, HumanAccountChange{HumanAccount: v, ExpectedRevision: account.Revision}, "fixture-owner")
		must(e)
		account = out
	}
	editGrants(append(append([]AccessGrant{}, grants...), AccessGrant{"node", "node-b", "*", ""}))
	httpCall(apiToken, "node", accessNode{"node-b"}, 200)
	mcpCall(msession, "node", accessNode{"node-b"}, true)
	webCall(session, "node", accessNode{"node-b"}, 200)
	// Ordinary admission rechecks the exact live authority within native SQL.
	c := protocol.Command{ID: "human-ordinary", Node: "node-a", Action: "ensure", Resource: protocol.Resource{Engine: "address", Instance: "ordinary", Address: &protocol.LogicalAddress{IP: "192.0.2.77"}}}
	var prepared protocol.Command
	must(json.Unmarshal(httpCall(apiToken, "operation_preview", c, 200), &prepared))
	stale, e := s.authenticateLinked(ctx, api.CredentialSHA256, "api")
	must(e)
	cut := []AccessGrant{}
	for _, g := range account.Grants {
		if g.Operation != "operation_submit" {
			cut = append(cut, g)
		}
	}
	editGrants(cut)
	if e = s.SubmitPrepared(context.WithValue(ctx, humanRequestKey{}, stale), prepared, stale.actor()); !errors.Is(e, ErrConflict) {
		t.Fatal("stale admission not rolled back", e)
	}
	if _, e = s.Job(ctx, c.ID); !errors.Is(e, pgx.ErrNoRows) {
		t.Fatal("unauthorized Job committed", e)
	}
	httpCall(apiToken, "operation_submit", prepared, 403)
	editGrants(grants)
	httpCall(apiToken, "operation_submit", prepared, 200)
	job, e := s.Job(ctx, c.ID)
	must(e)
	if job.Command.Actor != "human:"+account.ID {
		t.Fatal("wrong human actor", job.Command.Actor)
	}
	t.Log("HUMAN_SHARED_GRANTS_CHANNELS_AND_TRANSACTION_PASS")
	// Durable linked workflow: same stable user, exact review provenance,
	// revocation or channel loss stops only future admissions.
	d := CreationPlanSubmission{WorkflowID: "human-workflow", Pair: &CreationPair{NodeA: "node-a", NodeB: "node-b"}}
	for i, id := range []string{"human-step-one", "human-step-two", "human-step-three", "human-step-four", "human-step-five"} {
		node := "node-a"
		if i%2 == 1 {
			node = "node-b"
		}
		cmd := protocol.Command{ID: id, Node: node, Action: "ensure", Resource: protocol.Resource{Engine: "address", Instance: id, Address: &protocol.LogicalAddress{IP: fmt.Sprintf("192.0.2.%d", 100+i)}}}
		d.Stages = append(d.Stages, CreationPlannedStage{ID: id, Commands: []protocol.Command{cmd}})
	}
	var review CreationOwnerReview
	must(json.Unmarshal(mcpCall(msession, "creation_preview", d, true), &review))
	if review.Plan.HumanAuthority == nil || review.Plan.HumanAuthority.Connection != mc.ID || review.Plan.Actor != "human:"+account.ID {
		t.Fatal("missing exact linked provenance")
	}
	httpCall(apiToken, "creation_confirm", review, 409)
	mcpCall(msession, "creation_confirm", review, true)
	msession.Close()
	toggle := func(apiOn, mcpOn bool) {
		t.Helper()
		v, e := s.SetOwnHumanChannels(ctx, session, HumanChannelChange{ExpectedRevision: account.Revision, Revision: diagnostic.NewRequestID(), APIEnabled: apiOn, MCPEnabled: mcpOn})
		must(e)
		account = v
	}
	// Actual SQLite operation history, with a deliberately synthetic address
	// adapter. Reuse the native Journal and writer handover rather than
	// fabricating Agent claims for restoration.
	journals := map[string]*agent.Journal{}
	paths := map[string]string{}
	adapters := map[string]*humanFixtureAdapter{}
	for _, node := range []string{"node-a", "node-b"} {
		paths[node] = filepath.Join(t.TempDir(), "journal.db")
		adapters[node] = &humanFixtureAdapter{present: map[string]bool{}}
		j, e := agent.Open(ctx, paths[node], node, s.epoch, engine.Registry{"address": adapters[node]})
		must(e)
		journals[node] = j
	}
	defer func() {
		for _, j := range journals {
			j.Close()
		}
	}()
	settle := func(id, node string) {
		t.Helper()
		poll, e := s.Poll(ctx, node, protocol.PollRequest{Version: protocol.Version, Node: node, Epoch: s.epoch, WriterGeneration: s.writerGeneration, ConfiguredAdapters: []string{"address"}, ResourceFeatures: protocol.ResourceFeatures()})
		must(e)
		for _, c := range poll.Commands {
			if c.ID == id {
				r, e := journals[node].Execute(ctx, c, "remote", nil)
				must(e)
				if r.State != "verified" {
					t.Fatal("fixture effect did not verify", r.State, r.Detail)
				}
				must(s.AcceptReceipt(ctx, node, r))
				return
			}
		}
		t.Fatal("missing admitted child", id)
	}
	advance := func(want bool) {
		t.Helper()
		v, e := s.advanceCreationPlan(ctx, d.WorkflowID, "human:"+account.ID, 0, creationHumanAccountOrigin, nil)
		if want {
			must(e)
			if v.State != "admitted" {
				t.Fatal("expected new stage", v)
			}
		} else if !errors.Is(e, ErrDenied) {
			t.Fatal("expected paused admission", v, e)
		}
	}
	noJob := func(id string) {
		t.Helper()
		if _, e := s.Job(ctx, id); !errors.Is(e, pgx.ErrNoRows) {
			t.Fatal("unexpected Job", id, e)
		}
	}
	settle(c.ID, c.Node)
	toggle(true, false)
	settle("human-step-one", "node-a")
	advance(false)
	noJob("human-step-two")
	if v, e := s.ReadLinkedConnection(ctx, mc.ID, account.ID, "mcp"); e != nil || v.EffectiveState != "channel_disabled" {
		t.Fatal("channel projection", v, e)
	}
	httpCall(apiToken, "node", accessNode{"node-a"}, 200)
	httpCall(standaloneToken, "node", accessNode{"node-a"}, 200)
	toggle(true, true)
	advance(false)
	noJob("human-step-two")
	var correction CreationCorrectionDraft
	correction = CreationCorrectionDraft{WorkflowID: d.WorkflowID, ExpectedPlanRevision: 1, ExpectedStageRevision: 1}
	webCall(other, "creation_correction_preview", correction, 403)
	must(json.Unmarshal(httpCall(apiToken, "creation_correction_preview", correction, 200), &review))
	if review.Plan.HumanAuthority.Channel != "api" || len(review.Plan.Stages) != 4 {
		t.Fatal("incorrect current remaining intent")
	}
	httpCall(apiToken, "creation_confirm", review, 200)
	// Active credential rotation leaves the already confirmed workflow live.
	fresh, e := NewAccessToken()
	must(e)
	api.ExpectedRevision, api.Revision, api.CredentialSHA256 = api.Revision, diagnostic.NewRequestID(), protocol.Digest([]byte(fresh))
	_, e = s.SaveOwnLinkedConnection(ctx, session, api)
	must(e)
	httpCall(apiToken, "node", accessNode{"node-a"}, 401)
	apiToken = fresh
	settle("human-step-two", "node-b")
	advance(true)
	// Explicit revoke while stage 3 is in flight. It still settles; no stage 4.
	api.ExpectedRevision, api.Revision, api.Revoke, api.CredentialSHA256 = api.Revision, diagnostic.NewRequestID(), true, ""
	_, e = s.SaveOwnLinkedConnection(ctx, session, api)
	must(e)
	httpCall(apiToken, "node", accessNode{"node-a"}, 401)
	settle("human-step-three", "node-a")
	advance(false)
	noJob("human-step-four")
	correction.ExpectedPlanRevision, correction.ExpectedStageRevision = 2, 3
	review = CreationOwnerReview{}
	must(json.Unmarshal(webCall(session, "creation_correction_preview", correction, 200), &review))
	if review.Plan.HumanAuthority.Channel != "web" || !review.Plan.HumanAuthority.valid() || len(review.Plan.Stages) != 2 {
		t.Fatal("Web remaining review", review.Plan.HumanAuthority)
	}
	webCall(session, "creation_confirm", review, 200)
	// Closing a browser session/password rotation alone is not a workflow
	// revocation. Use a real password change and reject the old session.
	nextHash, e := argon2id.CreateHash("fixture-new-password", argon2id.DefaultParams)
	must(e)
	updated := account
	updated.Revision = diagnostic.NewRequestID()
	account, e = s.SaveHumanAccount(ctx, HumanAccountChange{HumanAccount: updated, ExpectedRevision: account.Revision, PasswordHash: nextHash}, "fixture-owner")
	must(e)
	webCall(session, "node", accessNode{"node-a"}, 403)
	settle("human-step-four", "node-b")
	advance(true)
	settle("human-step-five", "node-a")
	for _, stage := range d.Stages {
		j, e := s.Job(ctx, stage.Commands[0].ID)
		must(e)
		if j.State != "verified" || j.Command.Actor != "human:"+account.ID {
			t.Fatal("lost prior effect", j.State)
		}
	}
	session, e = s.AuthenticateHuman(ctx, account.ID, "fixture-new-password")
	must(e)
	var status CreationOwnerStatus
	must(json.Unmarshal(webCall(session, "creation_status", accessID{d.WorkflowID}, 200), &status))
	if status.Progress.State != "complete" || status.History.Revision != 5 || status.Plan.Revision != 3 {
		t.Fatal("workflow final frontier", status.Progress)
	}
	t.Log("HUMAN_LINKED_ROTATE_DISABLE_REVIEW_CONTINUATION_PASS")
	// Expiry and account disable end only the affected authority lifetime.
	// Re-enabling alone cannot revive the old retained review.
	d = CreationPlanSubmission{WorkflowID: "human-restoration", Pair: &CreationPair{NodeA: "node-a", NodeB: "node-b"}}
	for i, id := range []string{"human-restore-one", "human-restore-two", "human-restore-three", "human-restore-four"} {
		node := "node-a"
		if i%2 == 1 {
			node = "node-b"
		}
		cmd := protocol.Command{ID: id, Node: node, Action: "ensure", Resource: protocol.Resource{Engine: "address", Instance: id, Address: &protocol.LogicalAddress{IP: fmt.Sprintf("192.0.2.%d", 120+i)}}}
		d.Stages = append(d.Stages, CreationPlannedStage{ID: id, Commands: []protocol.Command{cmd}})
	}
	ms, e := connect(mcToken)
	must(e)
	defer ms.Close()
	review = CreationOwnerReview{}
	must(json.Unmarshal(mcpCall(ms, "creation_preview", d, true), &review))
	mcpCall(ms, "creation_confirm", review, true)
	ms.Close()
	expired := time.Now().Add(-time.Minute)
	mc.ExpectedRevision, mc.Revision, mc.CredentialSHA256, mc.ExpiresAt = mc.Revision, diagnostic.NewRequestID(), "", &expired
	_, e = s.SaveOwnLinkedConnection(ctx, session, mc)
	must(e)
	if _, e = s.authenticateLinked(ctx, protocol.Digest([]byte(mcToken)), "mcp"); !errors.Is(e, ErrDenied) {
		t.Fatal("expired connection authenticated")
	}
	settle("human-restore-one", "node-a")
	advance(false)
	noJob("human-restore-two")
	mc.ExpectedRevision, mc.Revision, mc.ExpiresAt = mc.Revision, diagnostic.NewRequestID(), nil
	_, e = s.SaveOwnLinkedConnection(ctx, session, mc)
	must(e)
	advance(false)
	noJob("human-restore-two")
	correction = CreationCorrectionDraft{WorkflowID: d.WorkflowID, ExpectedPlanRevision: 1, ExpectedStageRevision: 1}
	review = CreationOwnerReview{}
	must(json.Unmarshal(webCall(session, "creation_correction_preview", correction, 200), &review))
	webCall(session, "creation_confirm", review, 200)
	// A disabled user loses every linked channel and session, without
	// affecting already admitted effects or another account.
	changeAccount := func(enabled bool) {
		v := account
		v.Revision = diagnostic.NewRequestID()
		v.Enabled = enabled
		account, e = s.SaveHumanAccount(ctx, HumanAccountChange{HumanAccount: v, ExpectedRevision: account.Revision}, "fixture-owner")
		must(e)
	}
	changeAccount(false)
	webCall(session, "node", accessNode{"node-a"}, 403)
	webCall(other, "node", accessNode{"node-a"}, 200)
	if _, e = s.authenticateLinked(ctx, protocol.Digest([]byte(mcToken)), "mcp"); !errors.Is(e, ErrDenied) {
		t.Fatal("disabled account authenticated")
	}
	settle("human-restore-two", "node-b")
	advance(false)
	noJob("human-restore-three")
	changeAccount(true)
	advance(false)
	noJob("human-restore-three")
	webCall(session, "node", accessNode{"node-a"}, 403)
	session, e = s.AuthenticateHuman(ctx, account.ID, "fixture-new-password")
	must(e)
	ms2, e := connect(mcToken)
	must(e)
	defer ms2.Close()
	correction.ExpectedPlanRevision, correction.ExpectedStageRevision = 2, 2
	review = CreationOwnerReview{}
	must(json.Unmarshal(mcpCall(ms2, "creation_correction_preview", correction, true), &review))
	mcpCall(ms2, "creation_confirm", review, true)
	ms2.Close()
	settle("human-restore-three", "node-a")
	// Discovery must select the new origin for the ordinary scheduler.
	batch, e := s.creationRuntimeCandidates(ctx, "")
	must(e)
	found := false
	for _, c := range batch {
		if c.ID == d.WorkflowID && c.Origin == creationHumanAccountOrigin {
			found = true
		}
	}
	if !found {
		t.Fatal("human review absent from ordinary scheduler")
	}
	noJob("human-restore-four")
	t.Log("HUMAN_EXPIRY_ACCOUNT_DISABLE_REVIEW_PASS")
	if os.Getenv("NODRIX_TEST_HUMAN_SAME_RESTORE_DSN") != "" || os.Getenv("NODRIX_TEST_HUMAN_NEW_RESTORE_DSN") != "" {
		for node, j := range journals {
			j.Close()
			delete(journals, node)
		}
		qualifyHumanAuthorityRestore(t, ctx, cfg, s, account, mc, mcToken, session, d.WorkflowID, paths, adapters)
	}
}

type humanFixtureAdapter struct {
	present map[string]bool
	effects int
}

func (a *humanFixtureAdapter) Inspect(_ context.Context, r protocol.Resource) (engine.Observation, error) {
	return engine.Observation{Present: a.present[r.Key()], Exact: true, Owned: a.present[r.Key()]}, nil
}
func (a *humanFixtureAdapter) Ensure(_ context.Context, r protocol.Resource) error {
	a.present[r.Key()] = true
	a.effects++
	return nil
}
func (a *humanFixtureAdapter) Remove(_ context.Context, r protocol.Resource) error {
	delete(a.present, r.Key())
	return nil
}
func (a *humanFixtureAdapter) Claims(r protocol.Resource) []string {
	return (engine.LogicalAddress{}).Claims(r)
}

func qualifyHumanAuthorityRestore(t *testing.T, ctx context.Context, cfg *pgx.ConnConfig, source *Store, account HumanAccount, mc LinkedConnectionChange, token string, oldSession HumanAccessSession, workflow string, paths map[string]string, adapters map[string]*humanFixtureAdapter) {
	t.Helper()
	must := func(e error) {
		t.Helper()
		if e != nil {
			t.Fatal(diagnostic.Describe(e))
		}
	}
	dir := t.TempDir()
	material := catalogFixtureMaterial(t, source.epoch)
	archive := filepath.Join(dir, "human-controller.zip")
	manifest, e := source.CreateRecoveryBundle(ctx, archive, material, BackupOptions{HistoryScope: recovery.WithoutTelemetryHistory})
	must(e)
	if manifest.Snapshot.SchemaVersion != ControllerSchemaCurrent {
		t.Fatal("unexpected source schema", manifest.Snapshot.SchemaVersion)
	}
	original, e := source.ReadCreationPlan(ctx, workflow)
	must(e)
	if original.Progress.State != "ready" {
		t.Fatal("source frontier not ready", original.Progress)
	}
	for _, kind := range []string{"same", "new"} {
		t.Run(kind+"-writer", func(t *testing.T) {
			must := func(e error) {
				t.Helper()
				if e != nil {
					t.Fatal(diagnostic.Describe(e))
				}
			}
			dsn := os.Getenv("NODRIX_TEST_HUMAN_" + strings.ToUpper(kind) + "_RESTORE_DSN")
			target, e := pgx.ParseConfig(dsn)
			if e != nil || target.Database != "nodrix_stage_b_test_human_"+kind || target.Database == cfg.Database || target.Host != cfg.Host || target.Port != cfg.Port || target.User != cfg.User || target.Password != "" {
				t.Fatal("select independent private restore database")
			}
			preview, e := PreviewRecoveryTarget(ctx, archive, target)
			must(e)
			if preview.Target == nil || preview.Target.NonSystemRelations != 0 {
				t.Fatal("restore target not empty")
			}
			recPath := filepath.Join(dir, kind+"-restore")
			res, e := RestoreRecoveryDatabaseRecorded(ctx, archive, RestoreDatabaseInput{Expected: preview, Target: target, ScratchParent: dir}, recPath)
			must(e)
			if res.State != RestoreIdentityVerified {
				t.Fatal("native restore not verified", res.State)
			}
			writer := source.writerGeneration
			if kind == "new" {
				next := catalogFixtureMaterial(t, source.epoch)
				block, _ := pem.Decode(next.Certificate)
				if block == nil {
					t.Fatal("fixture certificate")
				}
				leaf, e := x509.ParseCertificate(block.Bytes)
				must(e)
				writer = protocol.WriterKey(leaf)
				record, e := ReadRestoreOperation(recPath)
				must(e)
				transition, e := PrepareRestoredWriter(ctx, recPath, target, WriterTransitionInput{Expected: record, SourceCertificatePEM: material.Certificate, SelectedCertificate: leaf})
				must(e)
				if transition.State != "prepared" || transition.Generation != writer {
					t.Fatal("replacement writer not verified")
				}
			}
			restored, e := OpenWithWriterKey(ctx, dsn, source.epoch, writer)
			must(e)
			defer restored.Close()
			a, e := restored.ReadHumanAccount(ctx, account.ID)
			must(e)
			if !reflect.DeepEqual(a, account) {
				t.Fatal("account or grants changed in restoration")
			}
			if _, e = restored.humanSessionPrincipal(ctx, oldSession); !errors.Is(e, ErrDenied) {
				t.Fatal("old in-process session accepted on restored Store")
			}
			session, e := restored.AuthenticateHuman(ctx, account.ID, "fixture-new-password")
			must(e)
			web, e := restored.NewHumanAccess(nil)
			must(e)
			raw, e := json.Marshal(accessNode{"node-a"})
			must(e)
			if code, _ := web.Invoke(ctx, session, "node", raw); code != 200 {
				t.Fatal("restored user permissions unavailable", code)
			}
			previous, e := restored.ReadCreationPlan(ctx, workflow)
			must(e)
			if !reflect.DeepEqual(original.Plan, previous.Plan) || !reflect.DeepEqual(original.History, previous.History) && kind == "same" {
				t.Fatal("retained reviewed intent or history differs")
			}
			var version int
			must(restored.db.QueryRow(ctx, "SELECT schema_version FROM controller_identity WHERE singleton").Scan(&version))
			if kind == "same" {
				if version != ControllerSchemaCurrent || previous.Progress.State != "ready" {
					t.Fatal("same writer identity", version, previous.Progress)
				}
				_, e = restored.authenticateLinked(ctx, protocol.Digest([]byte(token)), "mcp")
				must(e)
				// The actual ordinary scheduler advances the retained linked plan.
				runCtx, stop := context.WithCancel(ctx)
				done := make(chan struct{})
				go func() { defer close(done); restored.RunCreationPlans(runCtx, nil, "", time.Second) }()
				defer func() { stop(); <-done }()
				deadline := time.Now().Add(5 * time.Second)
				for {
					j, e := restored.Job(ctx, "human-restore-four")
					if e == nil && j.State == "queued" {
						break
					}
					if time.Now().After(deadline) {
						t.Fatal("same writer scheduler did not continue", e)
					}
					time.Sleep(25 * time.Millisecond)
				}
				t.Log("HUMAN_SAME_WRITER_NATIVE_RESTORE_PASS")
			} else {
				if version != ControllerSchemaRecovered || previous.Progress.State != "historical" {
					t.Fatal("distinct writer identity", version, previous.Progress)
				}
				if _, e = restored.authenticateLinked(ctx, protocol.Digest([]byte(token)), "mcp"); !errors.Is(e, ErrDenied) {
					t.Fatal("retired linked credential authenticated")
				}
				if j, e := restored.Job(ctx, "human-restore-four"); !errors.Is(e, pgx.ErrNoRows) {
					t.Fatal("historical stage automatically replayed", j.State, e)
				}
				// Independently select and bind the actual source SQLite journals,
				// then admit their exact retained history through the normal path.
				for _, node := range []string{"node-a", "node-b"} {
					dest := filepath.Join(dir, node+"-writer")
					bind, manifest, e := agent.BindAndBackupWriterGeneration(ctx, paths[node], node, source.epoch, dest, source.writerGeneration, writer)
					must(e)
					if bind.Generation != writer {
						t.Fatal("new writer binding unavailable")
					}
					h, e := agent.StageWriterHandover(ctx, dest, dest+"-verified", manifest)
					must(e)
					result, e := restored.AdmitWriterHandover(ctx, h, WriterHandoverSelection{CertificateSHA256: protocol.Digest([]byte(node))})
					must(e)
					if result.State != "admitted" {
						t.Fatal("native handover not admitted", result.State)
					}
				}
				current, e := restored.ReadLinkedConnection(ctx, mc.ID, account.ID, "mcp")
				must(e)
				if current.State != "retired_writer" {
					t.Fatal("linked connection retirement", current.State)
				}
				// Revocation of a retired credential retains its historical
				// writer, including on exact retry, and never revives authority.
				revoke := LinkedConnectionChange{ID: mc.ID, Account: account.ID, Channel: "mcp", ExpectedRevision: current.Revision, Revision: diagnostic.NewRequestID(), Revoke: true}
				revoked, e := restored.SaveOwnLinkedConnection(ctx, session, revoke)
				must(e)
				replay, e := restored.SaveOwnLinkedConnection(ctx, session, revoke)
				must(e)
				if !reflect.DeepEqual(revoked, replay) || replay.State != "retired_writer" || replay.Revision != revoke.Revision {
					t.Fatal("retired revocation did not retain exact state")
				}
				if _, e := restored.authenticateLinked(ctx, protocol.Digest([]byte(token)), "mcp"); !errors.Is(e, ErrDenied) {
					t.Fatal("retired revoked credential authenticated")
				}
				fresh, e := NewAccessToken()
				must(e)
				next := LinkedConnectionChange{ID: mc.ID, Account: account.ID, Channel: "mcp", ExpectedRevision: revoked.Revision, Revision: diagnostic.NewRequestID(), CredentialSHA256: protocol.Digest([]byte(fresh))}
				_, e = restored.SaveOwnLinkedConnection(ctx, session, next)
				must(e)
				principal, e := restored.authenticateLinked(ctx, next.CredentialSHA256, "mcp")
				must(e)
				// The new live credential cannot confirm the retired review. Re-review
				// remaining intent as the same account, using current writer authority.
				_, oldFP, e := original.Plan.encoded()
				must(e)
				if _, e = restored.confirmDelegatedCreation(ctx, principal, CreationOwnerReview{Plan: original.Plan, Digest: oldFP}); !errors.Is(e, ErrConflict) {
					t.Fatal("old review unexpectedly accepted", e)
				}
				correction := CreationCorrectionDraft{WorkflowID: workflow, ExpectedPlanRevision: original.Plan.Revision, ExpectedStageRevision: original.History.Revision}
				review, e := restored.previewDelegatedCorrection(ctx, principal, correction)
				must(e)
				if len(review.Plan.Stages) != 1 || review.Plan.WriterGeneration != writer {
					t.Fatal("wrong remaining stage")
				}
				_, e = restored.confirmDelegatedCreation(ctx, principal, review)
				must(e)
				node := "node-b"
				j, e := agent.Open(ctx, paths[node], node, source.epoch, engine.Registry{"address": adapters[node]})
				must(e)
				defer j.Close()
				poll, e := restored.Poll(ctx, node, protocol.PollRequest{Version: protocol.Version, Node: node, Epoch: source.epoch, WriterGeneration: writer, ConfiguredAdapters: []string{"address"}, ResourceFeatures: protocol.ResourceFeatures()})
				must(e)
				found := false
				before := adapters[node].effects
				for _, c := range poll.Commands {
					if c.ID == "human-restore-four" {
						r, e := j.Execute(ctx, c, "remote", nil)
						must(e)
						if r.State != "verified" {
							t.Fatal("replacement writer native journal result", r.State)
						}
						must(restored.AcceptReceipt(ctx, node, r))
						found = true
					}
				}
				if !found || adapters[node].effects != before+1 {
					t.Fatal("replacement writer missing or repeated effect")
				}
				final, e := restored.ReadCreationPlan(ctx, workflow)
				must(e)
				if final.Progress.State != "complete" || final.History.Revision != 4 {
					t.Fatal("replacement writer frontier", final.Progress)
				}
				for i, stage := range original.History.Stages {
					got := final.History.Stages[i]
					for k, child := range stage.Children {
						if !reflect.DeepEqual(child.Job.Receipt, got.Children[k].Job.Receipt) {
							t.Fatal("historical receipt rewritten", i, k)
						}
					}
				}
				t.Log("HUMAN_DISTINCT_WRITER_NATIVE_RESTORE_PASS")
			}
			still, e := source.ReadCreationPlan(ctx, workflow)
			must(e)
			if !reflect.DeepEqual(original, still) {
				t.Fatal("restored operation changed source Controller")
			}
		})
	}
}
