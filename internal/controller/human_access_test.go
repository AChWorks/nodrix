package controller

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/localapi"
	"github.com/AChWorks/nodrix/internal/protocol"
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
	if account.UpdatedBy != "local-uid:"+strings.TrimPrefix(account.UpdatedBy, "local-uid:") || !strings.HasPrefix(account.UpdatedBy, "local-uid:") {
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
	if version != 15 {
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
	httpCall(apiToken, "node", accessNode{"node-a"}, 200)
	httpCall(apiToken, "node", accessNode{"node-b"}, 403)
	mcpCall(msession, "node", accessNode{"node-a"}, true)
	mcpCall(msession, "node", accessNode{"node-b"}, false)
	webCall(session, "node", accessNode{"node-a"}, 200)
	webCall(session, "node", accessNode{"node-b"}, 403)
	httpCall(apiToken, "accounts_save", map[string]any{}, 404)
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
		cmd := protocol.Command{ID: id, Node: node, Action: "ensure", Resource: protocol.Resource{Engine: "address", Instance: id, Address: &protocol.LogicalAddress{IP: "192.0.2.99"}}}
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
	settle := func(id, node string) {
		t.Helper()
		poll, e := s.Poll(ctx, node, protocol.PollRequest{Version: protocol.Version, Node: node, Epoch: s.epoch, WriterGeneration: s.writerGeneration, ConfiguredAdapters: []string{"address"}, ResourceFeatures: protocol.ResourceFeatures()})
		must(e)
		for _, c := range poll.Commands {
			if c.ID == id {
				r := protocol.NewReceipt(c, "verified", "synthetic native effect")
				r.Observed = "present"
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
	must(json.Unmarshal(webCall(session, "creation_correction_preview", correction, 200), &review))
	if review.Plan.HumanAuthority.Channel != "web" || len(review.Plan.Stages) != 2 {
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
}
