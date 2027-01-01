package controller

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/localapi"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestAccessCatalogAndScope(t *testing.T) {
	s := &Store{}
	reg, err := s.accessOperations(nil)
	if err != nil {
		t.Fatal(err)
	}
	for kind, fields := range map[string][]string{
		"nodes": {"node", "contact", "role", "group"}, "services": {"node"}, "jobs": {"node", "state", "engine", "since", "until"},
		"resources": {"node", "engine"}, "connections": {"node", "state"}, "probe_definitions": {"node"},
		"path_runs": {"node", "source", "destination", "direction", "workload", "dependency", "since", "until"},
	} {
		props := reg[kind].InputSchema.Properties
		want := append(fields, "limit", "cursor", "q")
		if len(props) != len(want) {
			t.Fatalf("%s exposes %d fields, want %d", kind, len(props), len(want))
		}
		for _, k := range want {
			if props[k] == nil {
				t.Fatalf("%s missing %s", kind, k)
			}
		}
	}
	if len(reg) < 25 {
		t.Fatal("incomplete operation catalog", len(reg))
	}
	if _, err = s.AccessHTTP(time.Second, 65536, nil); err != nil {
		t.Fatal(err)
	}
	p := accessPrincipal{ID: "fixture", Revision: diagnostic.NewRequestID(), Grants: []AccessGrant{
		{Operation: "operation_submit", Node: "node-a", Resource: "address:one", Action: "ensure"},
		{Operation: "operation_submit", Node: "node-b", Resource: "address:two", Action: "ensure"},
		{Operation: "operation_submit", Node: "node-a", Resource: "route:route-a", Action: "ensure"},
	}}
	if !p.allows("operation_submit", "node-a", "address:one", "ensure") || p.allows("operation_submit", "node-a", "address:two", "ensure") || p.allows("operation_submit", "node-a", "address:one", "remove") || p.allows("operation_preview", "node-a", "address:one", "ensure") {
		t.Fatal("incorrect independent grant conjunction")
	}
	metric := uint32(10)
	r := protocol.Resource{Engine: "route", Instance: "route-a", Route: &protocol.RouteBinding{AttachmentRef: &protocol.AttachmentRef{Engine: "stl", Instance: "lnk_00000000000000000000000000000001"}, Source: "192.0.2.1", Destination: "192.0.2.2", Metric: &metric}}
	c := protocol.Command{Node: "node-a", Action: "ensure", Resource: r}
	if !errors.Is(p.command("operation_submit", c, true), ErrDenied) {
		t.Fatal("attachment authorization missing")
	}
	p.Grants = append(p.Grants, AccessGrant{"operation_submit", "node-a", r.Route.Attachment().Key(), "ensure"})
	if err = p.command("operation_submit", c, true); err != nil {
		t.Fatal(err)
	}
	p.Grants = []AccessGrant{{"*", "*", "*", "*"}}
	if err = p.command("operation_submit", c, true); err != nil {
		t.Fatal(err)
	}
	for _, raw := range []string{"null", "[]", "{} {}", "{\"unexpected\":true}"} {
		if _, err = reg["overview"].invoke(context.Background(), p, []byte(raw)); err == nil {
			t.Fatal("invalid typed input admitted", raw)
		}
	}
	if code, out := accessResultError("fixture", context.Canceled, true); code != 503 || out.Outcome != "submission_unknown" {
		t.Fatal("canceled mutation was misrepresented")
	}
}
func TestAccessTokenAndExactChangeValidation(t *testing.T) {
	a, err := NewAccessToken()
	if err != nil {
		t.Fatal(err)
	}
	b, err := NewAccessToken()
	if err != nil || a == b {
		t.Fatal("credential generation")
	}
	hash, err := accessDigest(a)
	if err != nil || hash != protocol.Digest([]byte(a)) {
		t.Fatal("credential codec")
	}
	if _, err = accessDigest(hash); !errors.Is(err, ErrDenied) {
		t.Fatal("digest accepted as credential")
	}
	c := AccessChange{ID: "client", Revision: diagnostic.NewRequestID(), CredentialSHA256: hash, Grants: []AccessGrant{}}
	if err = ValidateAccessChange(c); err != nil {
		t.Fatal("explicit empty grants must be allowed", err)
	}
	c.Grants = nil
	if err = ValidateAccessChange(c); err == nil {
		t.Fatal("implicit grant omission")
	}
}

type accessTestTransport struct {
	base  http.RoundTripper
	token string
}

func (t accessTestTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	copy := r.Clone(r.Context())
	copy.Header.Set("Authorization", "Bearer "+t.token)
	return t.base.RoundTrip(copy)
}

func TestNativeDelegatedAccess(t *testing.T) {
	dsn := os.Getenv("NODRIX_TEST_ACCESS_DSN")
	if dsn == "" {
		t.Skip("requires dedicated PostgreSQL access fixture")
	}
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil || cfg.Database != "nodrix_stage_b_test_access" || !filepath.IsAbs(cfg.Host) || cfg.Password != "" {
		t.Fatal("select empty private access database")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	conn, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		t.Fatal("fixture DB unavailable")
	}
	defer conn.Close(ctx)
	var count int
	if err = conn.QueryRow(ctx, "SELECT count(*) FROM pg_catalog.pg_tables WHERE schemaname='public'").Scan(&count); err != nil || count != 0 {
		t.Fatal("fixture not empty")
	}
	s, err := Open(ctx, dsn, "access-fixture")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(diagnostic.Describe(err))
		}
	}
	secret := strings.Repeat("fixture-join-", 4)
	for _, n := range []string{"node-a", "node-b", "node-c"} {
		cert := protocol.Digest([]byte(n))
		must(s.Register(ctx, protocol.NodeRegistration{Node: n, CertificateSHA256: cert, JoinSHA256: protocol.Digest([]byte(secret)), ExpiresAt: time.Now().Add(time.Hour).UTC().Format(time.RFC3339)}))
		_, err = s.Join(ctx, cert, protocol.Join{Version: protocol.Version, Node: n, Epoch: s.epoch, Secret: secret})
		must(err)
	}
	draft := func(id, node, resource, action string) protocol.Command {
		return protocol.Command{ID: id, Node: node, Action: action, Resource: protocol.Resource{Engine: "address", Instance: resource, Address: &protocol.LogicalAddress{IP: "192.0.2.1"}}}
	}
	for _, n := range []string{"node-a", "node-b", "node-c"} {
		for _, r := range []string{"one", "two"} {
			must(s.Enqueue(ctx, draft(n+"-"+r, n, r, "ensure"), "fixture-owner"))
		}
	}
	// Exercise the real owner Unix socket, never synthesize peer credentials.
	sock := filepath.Join(t.TempDir(), "owner.sock")
	admin, l, err := localapi.Listen(sock, s.Local(10*time.Second), func(uid uint32) bool { return uid == uint32(os.Geteuid()) })
	must(err)
	adminDone := make(chan struct{})
	go func() { defer close(adminDone); _ = admin.Serve(l) }()
	defer func() { admin.Close(); l.Close(); <-adminDone }()
	localTransport := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", sock)
	}}
	defer localTransport.CloseIdleConnections()
	local := &http.Client{Transport: localTransport}
	request := func(client *http.Client, method, endpoint, token string, input any, expect int) []byte {
		t.Helper()
		var body io.Reader
		if input != nil {
			raw, e := json.Marshal(input)
			must(e)
			body = bytes.NewReader(raw)
		}
		req, e := http.NewRequestWithContext(ctx, method, endpoint, body)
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
		if resp.StatusCode != expect {
			t.Fatalf("%s %s status=%d expected=%d body=%s", method, req.URL.Path, resp.StatusCode, expect, raw)
		}
		return raw
	}
	// A direct handler has no verified Unix identity.
	w := httptest.NewRecorder()
	s.Local(time.Second).ServeHTTP(w, httptest.NewRequest("GET", "/v1/access/clients", nil))
	if w.Code != 403 {
		t.Fatal("direct owner handler acquired authority")
	}
	base := "http://nodrix/v1/access"
	newChange := func(id string, grants []AccessGrant) (AccessChange, string) {
		token, e := NewAccessToken()
		must(e)
		return AccessChange{ID: id, Revision: diagnostic.NewRequestID(), Grants: grants, CredentialSHA256: protocol.Digest([]byte(token))}, token
	}
	catalogA, catalogB, unconfigured := t.TempDir(), t.TempDir(), t.TempDir()
	first, err := createCatalogBackup(ctx, catalogA, catalogFixture(t))
	must(err)
	second, err := createCatalogBackup(ctx, catalogA, catalogFixture(t, true))
	must(err)
	foreign, err := createCatalogBackup(ctx, catalogB, catalogFixture(t))
	must(err)
	ca, cb := protocol.Digest([]byte(catalogA)), protocol.Digest([]byte(catalogB))
	var removeCatalog atomic.Bool
	source := func() []string {
		if removeCatalog.Load() {
			return []string{catalogB}
		}
		return []string{catalogA, catalogB, catalogA}
	}
	grants := []AccessGrant{
		{"nodes", "node-a", "*", ""}, {"nodes", "node-c", "*", ""},
		{"resources", "node-a", "address:one", ""}, {"resources", "node-b", "address:two", ""},
		{"jobs", "node-a", "address:one", ""}, {"jobs", "node-b", "address:two", ""},
		{"job", "node-a", "address:one", ""}, {"job", "node-a", "address:delegated", ""},
		{"operation_preview", "node-a", "address:delegated", "ensure"}, {"operation_submit", "node-a", "address:delegated", "ensure"},
		{"operation_preview", "node-a", "route:route-a", "ensure"},
		{"path_submit", "node-a", "*", ""},
		{"diagnosis", "node-a", "stl:lnk_11111111111111111111111111111111", ""},
		{"recovery_catalogs", "*", recoveryCatalogResource(ca), ""},
		{"recovery_catalog", "*", recoveryCatalogResource(ca), ""},
		{"recovery_backup", "*", recoveryCatalogResource(ca), ""},
	}
	a, tokenA := newChange("client-a", grants)
	b, tokenB := newChange("client-b", []AccessGrant{{"*", "*", "*", "*"}})
	for _, v := range []AccessChange{a, b} {
		raw := request(local, "POST", base+"/save", "", v, 200)
		if bytes.Contains(raw, []byte(v.CredentialSHA256)) {
			t.Fatal("credential digest exposed")
		}
	}
	request(local, "POST", base+"/save", "", a, 200) // exact retry
	changed := a
	changed.Grants = []AccessGrant{{"*", "*", "*", "*"}}
	request(local, "POST", base+"/save", "", changed, 409)
	list := request(local, "GET", base+"/clients?limit=1", "", nil, 200)
	if !bytes.Contains(list, []byte("client-a")) || bytes.Contains(list, []byte("client-b")) || !bytes.Contains(list, []byte("next_cursor")) {
		t.Fatal("owner metadata pagination", string(list))
	}
	if bytes.Contains(list, []byte(tokenA)) || bytes.Contains(list, []byte(a.CredentialSHA256)) {
		t.Fatal("credential disclosure")
	}
	h, err := s.AccessHTTP(10*time.Second, 65536, source)
	must(err)
	tlsServer := httptest.NewTLSServer(h)
	defer tlsServer.Close()
	client := tlsServer.Client()
	api := tlsServer.URL + "/v1/api"
	call := func(token, op string, v any, expect int) json.RawMessage {
		t.Helper()
		raw := request(client, "POST", api+"/"+op, token, v, expect)
		var out struct {
			RequestID, Outcome string
			Result             json.RawMessage `json:"result"`
			Error              *accessFailure  `json:"error"`
		}
		// request_id has an underscore; decode explicitly.
		var envelope struct {
			RequestID string          `json:"request_id"`
			Outcome   string          `json:"outcome"`
			Result    json.RawMessage `json:"result"`
			Error     *accessFailure  `json:"error"`
		}
		must(json.Unmarshal(raw, &envelope))
		out.RequestID, out.Outcome, out.Result, out.Error = envelope.RequestID, envelope.Outcome, envelope.Result, envelope.Error
		if !diagnostic.ValidRequestID(out.RequestID) || expect == 200 && (out.Error != nil || len(out.Result) == 0) || expect != 200 && (out.Error == nil || len(out.Result) != 0) {
			t.Fatal("bad shared response envelope", string(raw))
		}
		return out.Result
	}
	untrusted := client.Transport.(*http.Transport).Clone()
	untrusted.TLSClientConfig.RootCAs = x509.NewCertPool()
	defer untrusted.CloseIdleConnections()
	var trustErr x509.UnknownAuthorityError
	if resp, e := (&http.Client{Transport: untrusted}).Get(api); !errors.As(e, &trustErr) {
		if resp != nil {
			resp.Body.Close()
		}
		t.Fatal("expected TLS trust rejection", e)
	}
	request(client, "GET", api, "", nil, 401)
	request(client, "GET", api, a.CredentialSHA256, nil, 401)
	request(client, "GET", api, tokenB, nil, 200)
	request(client, "GET", tlsServer.URL+"/v1/access/clients", tokenB, nil, 404)
	request(client, "POST", tlsServer.URL+"/v1/poll", tokenB, map[string]any{}, 404)
	var catalogs []RecoveryCatalogSelection
	if api, mcp := s.LastAccessCalls(); api != nil || mcp != nil {
		t.Fatal("discovery or rejected requests recorded as a successful invocation")
	}
	listed := call(tokenA, "recovery_catalogs", accessEmpty{}, 200)
	if api, mcp := s.LastAccessCalls(); api == nil || api.Actor != "api-client:client-a" || api.Operation != "recovery_catalogs" || api.At.IsZero() || mcp != nil {
		t.Fatal("missing or incorrect API observation")
	}
	must(json.Unmarshal(listed, &catalogs))
	if len(catalogs) != 1 || catalogs[0].ID != ca || bytes.Contains(listed, []byte(catalogA)) || bytes.Contains(listed, []byte(cb)) {
		t.Fatal("catalog scope or filesystem disclosure")
	}
	var recoveryPage RecoveryMetadataPage
	must(json.Unmarshal(call(tokenA, "recovery_catalog", recoveryBrowse{Catalog: ca, Limit: 1}, 200), &recoveryPage))
	if len(recoveryPage.Items) != 1 || recoveryPage.NextCursor == "" {
		t.Fatal("recovery page")
	}
	recoveryCursor := recoveryPage.NextCursor
	recoveryPage = RecoveryMetadataPage{}
	must(json.Unmarshal(call(tokenA, "recovery_catalog", recoveryBrowse{Catalog: ca, Limit: 1, Cursor: recoveryCursor}, 200), &recoveryPage))
	if len(recoveryPage.Items) != 1 || recoveryPage.NextCursor != "" {
		t.Fatal("recovery lookahead")
	}
	call(tokenB, "recovery_catalog", recoveryBrowse{Catalog: ca, Cursor: recoveryCursor}, 400)
	call(tokenA, "recovery_catalog", recoveryBrowse{Catalog: cb}, 403)
	call(tokenA, "recovery_backup", recoverySelection{Catalog: cb, ID: foreign.ID}, 403)
	call(tokenB, "recovery_catalog", recoveryBrowse{Catalog: protocol.Digest([]byte(unconfigured))}, 400)
	call(tokenB, "recovery_backup", recoverySelection{Catalog: ca, ID: "../backup.zip"}, 400)
	detail := call(tokenA, "recovery_backup", recoverySelection{Catalog: ca, ID: first.ID}, 200)
	if !bytes.Contains(detail, []byte(first.ID)) || bytes.Contains(detail, []byte("private-fixture")) || bytes.Contains(detail, []byte(catalogA)) {
		t.Fatal("backup metadata scope")
	}
	// Native archive removal only inside the private fixture distinguishes
	// historical successful publication from currently missing bytes.
	must(os.Remove(filepath.Join(backupDirectory(catalogA, second.ID), backupArchive)))
	detail = call(tokenA, "recovery_backup", recoverySelection{Catalog: ca, ID: second.ID}, 200)
	if !bytes.Contains(detail, []byte(`"artifact_state":"missing"`)) || !bytes.Contains(detail, []byte(`"state":"completed"`)) {
		t.Fatal("missing archive confused with history")
	}
	removeCatalog.Store(true)
	call(tokenA, "recovery_catalog", recoveryBrowse{Catalog: ca}, 400)
	removeCatalog.Store(false)
	var exact BrowsePage[protocol.NodeInventory]
	must(json.Unmarshal(call(tokenA, "nodes", map[string]string{"node": "node-c"}, 200), &exact))
	if len(exact.Items) != 1 || exact.Items[0].Node != "node-c" {
		t.Fatal("exact node filter", exact)
	}
	call(tokenA, "nodes", map[string]string{"node": "node-b"}, 403)
	call(tokenA, "nodes", map[string]string{"engine": "frp"}, 400)
	call(tokenA, "nodes", map[string]string{"engine": ""}, 400)
	var nodes BrowsePage[protocol.NodeInventory]
	must(json.Unmarshal(call(tokenA, "nodes", BrowseQuery{Limit: 1}, 200), &nodes))
	if len(nodes.Items) != 1 || nodes.Items[0].Node != "node-a" || nodes.NextCursor == "" {
		t.Fatal("node scope or lookahead", nodes)
	}
	cursor := nodes.NextCursor
	nodes = BrowsePage[protocol.NodeInventory]{}
	must(json.Unmarshal(call(tokenA, "nodes", BrowseQuery{Limit: 1, Cursor: cursor}, 200), &nodes))
	if len(nodes.Items) != 1 || nodes.Items[0].Node != "node-c" || nodes.NextCursor != "" {
		t.Fatal("node pagination included foreign row", nodes)
	}
	call(tokenB, "nodes", BrowseQuery{Limit: 1, Cursor: cursor}, 400)
	var resources BrowsePage[ResourceInventory]
	must(json.Unmarshal(call(tokenA, "resources", BrowseQuery{}, 200), &resources))
	if len(resources.Items) != 2 || resources.Items[0].Node != "node-a" || resources.Items[0].Resource != "address:one" || resources.Items[1].Node != "node-b" || resources.Items[1].Resource != "address:two" {
		t.Fatal("scope cross-product leak", resources)
	}
	var jobs BrowsePage[OperationSummary]
	must(json.Unmarshal(call(tokenA, "jobs", BrowseQuery{}, 200), &jobs))
	if len(jobs.Items) != 2 {
		t.Fatal("job scope leak", jobs)
	}
	var eng BrowsePage[OperationSummary]
	must(json.Unmarshal(call(tokenA, "jobs", BrowseQuery{Engine: "address", Limit: 1}, 200), &eng))
	if len(eng.Items) != 1 || eng.NextCursor == "" {
		t.Fatal("engine pagination", eng)
	}
	call(tokenA, "jobs", BrowseQuery{Engine: "frp", Cursor: eng.NextCursor}, 400)
	must(json.Unmarshal(call(tokenA, "jobs", BrowseQuery{Engine: "frp"}, 200), &eng))
	if len(eng.Items) != 0 {
		t.Fatal("unrelated jobs", eng)
	}
	call(tokenA, "job", accessID{"node-b-two"}, 403)
	call(tokenA, "job", accessID{"nonexistent"}, 403)
	call(tokenA, "job", accessID{"node-a-one"}, 200)
	call(tokenA, "overview", accessEmpty{}, 403)
	call(tokenB, "overview", accessEmpty{}, 200)
	call(tokenA, "operation_preview", draft("denied", "node-a", "delegated", "remove"), 403)
	call(tokenA, "operation_preview", draft("denied", "node-b", "delegated", "ensure"), 403)
	metric := uint32(10)
	route := protocol.Command{ID: "missing-attachment", Node: "node-a", Action: "ensure", Resource: protocol.Resource{Engine: "route", Instance: "route-a", Route: &protocol.RouteBinding{AttachmentRef: &protocol.AttachmentRef{Engine: "stl", Instance: "lnk_00000000000000000000000000000001"}, Source: "192.0.2.1", Destination: "192.0.2.2", Metric: &metric}}}
	call(tokenA, "operation_preview", route, 403)
	path := protocol.PathRun{ID: "denied-path", PlanID: "fixture", Revision: 1, WindowSeconds: 10, Directions: []protocol.PathDirection{{Direction: "a_to_b", Sender: protocol.PathEndpoint{Node: "node-a", Address: "192.0.2.1"}, Receiver: protocol.PathEndpoint{Node: "node-b", Address: "192.0.2.2"}, Port: 12345, Protocol: "tcp", DurationSeconds: 1, Streams: 1}}}
	call(tokenA, "path_submit", path, 403)
	var prepared protocol.Command
	must(json.Unmarshal(call(tokenA, "operation_preview", draft("delegated-op", "node-a", "delegated", "ensure"), 200), &prepared))
	if prepared.Actor != "api-client:client-a" {
		t.Fatal("missing attributed principal")
	}
	call(tokenB, "operation_submit", prepared, 409)
	call(tokenA, "operation_submit", prepared, 200)
	call(tokenA, "operation_submit", prepared, 200)
	j, err := s.Job(ctx, prepared.ID)
	must(err)
	if j.Command.Actor != "api-client:client-a" || j.Command.Fingerprint() != prepared.Fingerprint() {
		t.Fatal("typed submission changed actor or identity")
	}
	// Doctor may read only historical operations within the caller's
	// existing diagnosis scope. A foreign ID and absent ID are identical;
	// preserve exact authorized history and native owner diagnostics.
	link := protocol.Resource{Engine: "stl", Instance: "lnk_11111111111111111111111111111111", Link: &protocol.Link{
		Backend: "gre", UnderlayLocal: "192.0.2.1", UnderlayPeer: "192.0.2.2", Local: "10.0.0.1/30", Peer: "10.0.0.2/30",
	}}
	must(s.Enqueue(ctx, protocol.Command{ID: "doctor-setup", Node: "node-a", Resource: link, Action: "ensure"}, "fixture-owner"))
	poll, err := s.Poll(ctx, "node-a", protocol.PollRequest{Version: protocol.Version, Node: "node-a", Epoch: s.epoch, WriterGeneration: s.writerGeneration, ConfiguredAdapters: []string{"stl", "address"}})
	must(err)
	var setup protocol.Command
	for _, c := range poll.Commands {
		if c.ID == "doctor-setup" {
			setup = c
		}
	}
	if setup.ID == "" {
		t.Fatal("missing synthetic setup command")
	}
	receipt := protocol.NewReceipt(setup, "verified", "fixture readback")
	receipt.Observed = "present"
	must(s.AcceptReceipt(ctx, "node-a", receipt))
	checkConnectionListTrafficBatch(t, ctx, s, InspectSelection{Node: "node-a", Resource: link.Key(), Source: "central", OperationID: setup.ID, Fence: setup.Fence, Epoch: s.epoch, WriterGeneration: s.writerGeneration}, link)
	must(s.Enqueue(ctx, protocol.Command{ID: "doctor-measure", Node: "node-a", Resource: link, Action: "measure"}, "fixture-owner"))
	doctor := DoctorQuery{Selection: InspectSelection{Node: "node-a", Resource: link.Key(), Source: "central", OperationID: setup.ID, Fence: setup.Fence, Epoch: s.epoch, WriterGeneration: s.writerGeneration}}
	history := func(token, id, state string) {
		t.Helper()
		q := doctor
		q.DiagnosisOperationID = id
		var report DoctorReport
		must(json.Unmarshal(call(token, "diagnosis", q, 200), &report))
		if report.NativeDiagnosis == nil || report.NativeDiagnosis.State != state || report.NativeDiagnosis.Attempt != nil {
			t.Fatalf("diagnosis history scope: wanted %s, got %+v", state, report.NativeDiagnosis)
		}
	}
	history(tokenA, "doctor-measure", "queued")
	history(tokenA, "doctor-setup", "scope_unqualified")
	history(tokenA, "node-b-two", "not_retained")
	history(tokenA, "missing-doctor-history", "not_retained")
	history(tokenB, "node-b-two", "scope_unqualified")
	// A list grant alone cannot read a retained timeline. Verify the
	// same connection identity through both authenticated transports.
	rule := sampledFixtureRule()
	rule.Connection = &PathIncidentScope{Kind: "workflow", ID: "absent-path", Revision: 3}
	decision, e := s.EvaluateProbeHealthPolicy(ctx, ProbeHealthPolicy{ID: "timeline", Revision: "v1", Rule: rule})
	must(e)
	timeline := accessQuery{Query: "policy=timeline&revision=v1&domain=" + decision.DomainKey + "&limit=5"}
	call(tokenA, "incident_transitions", timeline, 403)
	var historyView IncidentTimeline
	must(json.Unmarshal(call(tokenB, "incident_transitions", timeline, 200), &historyView))
	if historyView.Domain.Definition.ProbeHealth == nil || historyView.Domain.Definition.ProbeHealth.Connection == nil || *historyView.Domain.Definition.ProbeHealth.Connection != *rule.Connection {
		t.Fatal("missing incident path")
	}
	// Read back the typed policy through the recovery consumer. A
	// deserialized connection scope must compare by value.
	tx, _, err := beginBrowse(ctx, s)
	must(err)
	defer tx.Rollback(ctx)
	binding := RecoveryHealthBinding{Policy: ProbeHealthPolicy{ID: "timeline", Revision: "v1", Rule: rule}}
	proof, err := s.readRecoveryHealthProof(ctx, tx, binding, decision.Member)
	must(err)
	if proof.Reason != "current_health_unqualified" {
		t.Fatal("unchanged path misclassified", proof.Reason)
	}
	changedPath := *rule.Connection
	changedPath.Revision++
	binding.Policy.Rule.Connection = &changedPath
	proof, err = s.readRecoveryHealthProof(ctx, tx, binding, decision.Member)
	must(err)
	if proof.Reason != "policy_revision_scope_changed" {
		t.Fatal("changed path accepted", proof.Reason)
	}
	binding.Policy.Rule.Connection = nil
	proof, err = s.readRecoveryHealthProof(ctx, tx, binding, decision.Member)
	must(err)
	if proof.Reason != "policy_revision_scope_changed" {
		t.Fatal("removed path accepted", proof.Reason)
	}
	must(tx.Rollback(ctx))
	// Actual SDK client over TLS, including discovery and structured result.
	mcpClient := mcp.NewClient(&mcp.Implementation{Name: "fixture-client", Version: "1"}, nil)
	timelineClient := &http.Client{Transport: accessTestTransport{client.Transport, tokenB}}
	timelineSession, err := mcpClient.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: tlsServer.URL + "/mcp", HTTPClient: timelineClient, DisableStandaloneSSE: true, MaxRetries: -1}, nil)
	must(err)
	defer timelineSession.Close()
	mr, err := timelineSession.CallTool(ctx, &mcp.CallToolParams{Name: "incident_transitions", Arguments: timeline})
	must(err)
	if api, mcp := s.LastAccessCalls(); api == nil || mcp == nil || mcp.Operation != "incident_transitions" || mcp.Actor != "api-client:client-b" || mcp.At.IsZero() {
		t.Fatal("missing or incorrect MCP observation")
	}
	content, err := json.Marshal(mr.StructuredContent)
	must(err)
	if mr.IsError || !bytes.Contains(content, []byte(decision.DomainKey)) || !bytes.Contains(content, []byte("absent-path")) {
		t.Fatal("MCP incident evidence mismatch")
	}
	mc := &http.Client{Transport: accessTestTransport{client.Transport, tokenA}}
	session, err := mcpClient.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: tlsServer.URL + "/mcp", HTTPClient: mc, DisableStandaloneSSE: true, MaxRetries: -1}, nil)
	must(err)
	defer session.Close()
	tools, err := session.ListTools(ctx, nil)
	must(err)
	if len(tools.Tools) < 25 {
		t.Fatal("MCP discovery catalog", len(tools.Tools))
	}
	// The HTTPS cursor must work with the same identity and query via MCP.
	next, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "nodes", Arguments: BrowseQuery{Limit: 1, Cursor: cursor}})
	must(err)
	nextBody, err := json.Marshal(next.StructuredContent)
	must(err)
	if next.IsError || !bytes.Contains(nextBody, []byte("node-c")) || bytes.Contains(nextBody, []byte("node-a")) {
		t.Fatal("MCP scoped continuation")
	}
	denied, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "nodes", Arguments: BrowseQuery{Node: "node-b"}})
	must(err)
	if !denied.IsError {
		t.Fatal("MCP accepted an unauthorized node filter")
	}
	result, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "job", Arguments: accessID{prepared.ID}})
	must(err)
	if result.IsError {
		t.Fatal("authorized MCP job read failed")
	}
	structured, err := json.Marshal(result.StructuredContent)
	must(err)
	if !bytes.Contains(structured, []byte("api-client:client-a")) || !bytes.Contains(structured, []byte("delegated-op")) {
		t.Fatal("MCP structured parity")
	}
	result, err = session.CallTool(ctx, &mcp.CallToolParams{Name: "job", Arguments: accessID{"node-b-two"}})
	must(err)
	if !result.IsError {
		t.Fatal("MCP did not apply scope")
	}
	doctor.DiagnosisOperationID = "node-b-two"
	result, err = session.CallTool(ctx, &mcp.CallToolParams{Name: "diagnosis", Arguments: doctor})
	must(err)
	structured, err = json.Marshal(result.StructuredContent)
	must(err)
	if result.IsError || !bytes.Contains(structured, []byte(`"State":"not_retained"`)) {
		t.Fatal("MCP foreign diagnosis history disclosed", string(structured))
	}
	t.Log("DELEGATED_DOCTOR_HISTORY_PASS exact authorized history, owner mismatch, absent/foreign indistinguishable and MCP parity")
	result, err = session.CallTool(ctx, &mcp.CallToolParams{Name: "recovery_backup", Arguments: recoverySelection{Catalog: ca, ID: first.ID}})
	must(err)
	if result.IsError {
		t.Fatal("MCP recovery read failed")
	}
	structured, err = json.Marshal(result.StructuredContent)
	must(err)
	if !bytes.Contains(structured, []byte(first.ID)) || bytes.Contains(structured, []byte(catalogA)) {
		t.Fatal("MCP metadata parity")
	}
	result, err = session.CallTool(ctx, &mcp.CallToolParams{Name: "recovery_backup", Arguments: recoverySelection{Catalog: cb, ID: foreign.ID}})
	must(err)
	if !result.IsError {
		t.Fatal("MCP recovery scope denial")
	}
	t.Log("DELEGATED_RECOVERY_METADATA_PASS current catalog selection, scoped discovery and paging, exact backup state, removed selection, path exclusion and MCP parity")
	// Legacy wire protocol without an MCP session: every call is still
	// authenticated. No externally supplied actor or request metadata.
	for _, version := range []string{"2025-11-25", "2026-07-28"} {
		payload := map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": map[string]any{"name": "job", "arguments": accessID{prepared.ID}}}
		if version == "2026-07-28" {
			payload["params"].(map[string]any)["_meta"] = map[string]any{"io.modelcontextprotocol/protocolVersion": version, "io.modelcontextprotocol/clientInfo": map[string]string{"name": "fixture", "version": "1"}, "io.modelcontextprotocol/clientCapabilities": map[string]any{}}
		}
		raw, e := json.Marshal(payload)
		must(e)
		req, e := http.NewRequestWithContext(ctx, "POST", tlsServer.URL+"/mcp", bytes.NewReader(raw))
		must(e)
		req.Header.Set("Authorization", "Bearer "+tokenA)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		req.Header.Set("MCP-Protocol-Version", version)
		req.Header.Set("Mcp-Method", "tools/call")
		req.Header.Set("Mcp-Name", "job")
		resp, e := client.Do(req)
		must(e)
		body, e := io.ReadAll(resp.Body)
		resp.Body.Close()
		must(e)
		if resp.StatusCode != 200 || !bytes.Contains(body, []byte("api-client:client-a")) {
			t.Fatal("MCP wire parity", version, resp.StatusCode, string(body))
		}
	}
	// Controller catalog uses existing exact owner and delegated scope,
	// current writer, optimistic revisions and durable PostgreSQL records.
	meta := NodeMetadataChange{CatalogEdit: CatalogEdit{WriterGeneration: s.writerGeneration}, Node: "node-a", Labels: map[string]string{"location": "north", "display": "sample"}, Groups: []string{"relay", "edge", "relay"}}
	var m protocol.NodeMetadata
	must(json.Unmarshal(call(tokenB, "node_metadata_save", meta, 200), &m))
	if m.Revision != 1 || len(m.Groups) != 2 || m.Groups[0] != "edge" {
		t.Fatal("metadata normalization", m)
	}
	call(tokenB, "node_metadata_save", meta, 200)
	changedMeta := meta
	changedMeta.Labels = map[string]string{"location": "other"}
	call(tokenB, "node_metadata_save", changedMeta, 409)
	changedMeta.CatalogEdit.ExpectedRevision = 1
	call(tokenB, "node_metadata_save", changedMeta, 200)
	call(tokenB, "node_metadata_save", meta, 409)
	metaB := meta
	metaB.Node = "node-b"
	call(tokenB, "node_metadata_save", metaB, 200)
	var nodePage BrowsePage[protocol.NodeInventory]
	must(json.Unmarshal(call(tokenB, "nodes", BrowseQuery{Group: "edge", Limit: 1}, 200), &nodePage))
	if len(nodePage.Items) != 1 || nodePage.Items[0].Node != "node-a" || nodePage.Items[0].Metadata.Revision != 2 || nodePage.NextCursor == "" {
		t.Fatal("group inventory", nodePage)
	}
	call(tokenB, "nodes", BrowseQuery{Group: "relay", Cursor: nodePage.NextCursor}, 400)
	nodePage = BrowsePage[protocol.NodeInventory]{}
	must(json.Unmarshal(call(tokenB, "nodes", BrowseQuery{Search: "other"}, 200), &nodePage))
	if len(nodePage.Items) != 1 || nodePage.Items[0].Node != "node-a" {
		t.Fatal("label search", nodePage)
	}
	var exactNode protocol.NodeInventory
	must(json.Unmarshal(call(tokenB, "node", accessNode{"node-a"}, 200), &exactNode))
	if exactNode.Metadata == nil || exactNode.Metadata.Labels["location"] != "other" || exactNode.Metadata.UpdatedBy != "api-client:client-b" {
		t.Fatal("exact metadata", exactNode)
	}
	// Retain a second exact native record through the ordinary job and
	// receipt path. This is synthetic effect evidence, not host IO.
	poll, err = s.Poll(ctx, "node-b", protocol.PollRequest{Version: protocol.Version, Node: "node-b", Epoch: s.epoch, WriterGeneration: s.writerGeneration, ConfiguredAdapters: []string{"address"}})
	must(err)
	var foreignSetup protocol.Command
	for _, c := range poll.Commands {
		if c.ID == "node-b-two" {
			foreignSetup = c
		}
	}
	if foreignSetup.ID == "" {
		t.Fatal("fixture foreign command not dispatched")
	}
	fr := protocol.NewReceipt(foreignSetup, "verified", "synthetic catalog fixture")
	fr.Observed = "present"
	must(s.AcceptReceipt(ctx, "node-b", fr))
	sel := doctor.Selection
	svc := ServiceChange{CatalogEdit: CatalogEdit{WriterGeneration: s.writerGeneration}, ID: "svc-a", Name: "logical service", Endpoints: []ServiceEndpoint{{ID: "entry", Address: "example.invalid", Protocol: "tcp", Port: 443}}, Bindings: []ServiceBindingSelection{{Selection: sel, Endpoints: []string{"entry"}}}, PathRunIDs: []string{}}
	var sr ServiceRecord
	must(json.Unmarshal(call(tokenB, "service_save", svc, 200), &sr))
	if sr.Revision != 1 || sr.Bindings[0].Selection.OperationID != setup.ID || !protocol.ValidDigest(sr.Bindings[0].SpecSHA256) {
		t.Fatal("service revision", sr)
	}
	call(tokenB, "service_save", svc, 200)
	editSvc := svc
	editSvc.CatalogEdit.ExpectedRevision = 1
	editSvc.Name = "renamed service"
	call(tokenB, "service_save", editSvc, 200)
	call(tokenB, "service_save", svc, 409)
	var sv ServiceView
	must(json.Unmarshal(call(tokenB, "service", ServiceSelection{ID: "svc-a", Revision: 1}, 200), &sv))
	if sv.Record.Name != "logical service" || sv.CurrentRevision != 2 || sv.Record.Endpoints[0].ID != "entry" || sv.Bindings[0].State != "retained_match" {
		t.Fatal("immutable service revision", sv)
	}
	foreignSel := InspectSelection{Node: "node-b", Resource: foreignSetup.Resource.Key(), Source: "central", OperationID: foreignSetup.ID, Fence: foreignSetup.Fence, Epoch: s.epoch, WriterGeneration: s.writerGeneration}
	cross := svc
	cross.ID = "svc-cross"
	cross.Bindings = append(append([]ServiceBindingSelection{}, svc.Bindings...), ServiceBindingSelection{Selection: foreignSel, Endpoints: []string{}})
	call(tokenB, "service_save", cross, 200)
	// A path association retains the real run identity and complete scope.
	must(s.EnqueuePathRun(ctx, path, "fixture-owner"))
	withPath := svc
	withPath.ID = "svc-path"
	withPath.PathRunIDs = []string{path.ID}
	call(tokenB, "service_save", withPath, 200)
	// Compare the result rows, excluding the per-request timestamp and ID.
	for _, tc := range []struct {
		name  string
		query BrowseQuery
		count int
	}{
		{"nodes", BrowseQuery{Node: "node-a", Group: "edge", Search: "node-a"}, 1},
		{"nodes", BrowseQuery{Node: "node-c", Group: "edge"}, 0},
		{"nodes", BrowseQuery{Role: "agent", Contact: "revoked"}, 0},
		{"resources", BrowseQuery{Node: "node-a", Engine: "address", Limit: 1}, 1},
		{"jobs", BrowseQuery{Node: "node-a", Engine: "address", Limit: 1}, 1},
		{"jobs", BrowseQuery{Engine: "frp"}, 0},
		{"jobs", BrowseQuery{State: "queued", Since: "2099-01-01T00:00:00Z"}, 0},
		{"services", BrowseQuery{Node: "never"}, 0},
		{"connections", BrowseQuery{Node: "never", State: "active"}, 0},
		{"probe_definitions", BrowseQuery{Node: "never"}, 0},
		{"path_runs", BrowseQuery{Node: "node-b", Source: "node-a", Destination: "node-b", Direction: "a_to_b", Workload: "tcp", Until: "2099-01-01T00:00:00Z"}, 1},
		{"path_runs", BrowseQuery{Since: "2099-01-01T00:00:00Z"}, 0},
	} {
		var httpPage BrowsePage[any]
		must(json.Unmarshal(call(tokenB, tc.name, tc.query, 200), &httpPage))
		got, e := timelineSession.CallTool(ctx, &mcp.CallToolParams{Name: tc.name, Arguments: tc.query})
		must(e)
		encoded, e := json.Marshal(got.StructuredContent)
		must(e)
		var envelope struct {
			Result BrowsePage[any] `json:"result"`
		}
		must(json.Unmarshal(encoded, &envelope))
		if got.IsError || len(httpPage.Items) != tc.count || !reflect.DeepEqual(httpPage.Items, envelope.Result.Items) {
			t.Fatalf("%s filters %+v: HTTP %d MCP %d expected %d", tc.name, tc.query, len(httpPage.Items), len(envelope.Result.Items), tc.count)
		}
	}
	var catalogGrants []AccessGrant
	for _, id := range []string{"svc-a", "svc-cross", "svc-path"} {
		for _, op := range []string{"services", "service", "service_save"} {
			catalogGrants = append(catalogGrants, AccessGrant{op, "*", "service:" + id, ""})
		}
	}
	for _, op := range []string{"services", "service", "service_save"} {
		catalogGrants = append(catalogGrants, AccessGrant{op, "node-a", link.Key(), ""})
	}
	catalogGrants = append(catalogGrants, AccessGrant{"nodes", "node-a", "*", ""}, AccessGrant{"node_metadata_save", "node-a", "*", ""})
	catalogClient, catalogToken := newChange("catalog-client", catalogGrants)
	request(local, "POST", base+"/save", "", catalogClient, 200)
	call(catalogToken, "node_metadata_save", metaB, 403)
	nodePage = BrowsePage[protocol.NodeInventory]{}
	must(json.Unmarshal(call(catalogToken, "nodes", BrowseQuery{Group: "edge"}, 200), &nodePage))
	if len(nodePage.Items) != 1 || nodePage.Items[0].Node != "node-a" {
		t.Fatal("group scoped listing leaked", nodePage)
	}
	var servicePage BrowsePage[ServiceSummary]
	must(json.Unmarshal(call(catalogToken, "services", BrowseQuery{Limit: 1}, 200), &servicePage))
	if len(servicePage.Items) != 1 || servicePage.Items[0].ID != "svc-a" || servicePage.NextCursor != "" {
		t.Fatal("service scope/paging leaked", servicePage)
	}
	call(catalogToken, "service", ServiceSelection{ID: "svc-cross"}, 403)
	call(catalogToken, "service", ServiceSelection{ID: "svc-path"}, 403)
	strip := cross
	strip.ExpectedRevision = 1
	strip.Bindings = svc.Bindings
	call(catalogToken, "service_save", strip, 403)
	call(catalogToken, "service", ServiceSelection{ID: "svc-a"}, 200)
	// Historical service associations cannot authorize or trigger effects.
	before, err := s.Job(ctx, setup.ID)
	must(err)
	if before.State != "verified" {
		t.Fatal("service edit affected native job")
	}
	testDelegatedConnections(t, ctx, s, call, newChange, tokenB, doctor.Selection, foreignSel)
	{
		// Reuse the authenticated API/MCP fixture with two verified native records.
		peer := link
		peer.Link = &protocol.Link{Backend: "gre", UnderlayLocal: "192.0.2.2", UnderlayPeer: "192.0.2.1", Local: "10.0.0.2/30", Peer: "10.0.0.1/30"}
		must(s.Enqueue(ctx, protocol.Command{ID: "health-peer", Node: "node-b", Resource: peer, Action: "ensure"}, "fixture-owner"))
		poll, e := s.Poll(ctx, "node-b", protocol.PollRequest{Version: protocol.Version, Node: "node-b", Epoch: s.epoch, WriterGeneration: s.writerGeneration, ConfiguredAdapters: []string{"stl", "address"}})
		must(e)
		var b InspectSelection
		for _, c := range poll.Commands {
			if c.ID != "health-peer" {
				continue
			}
			r := protocol.NewReceipt(c, "verified", "fixture readback")
			r.Observed = "present"
			must(s.AcceptReceipt(ctx, c.Node, r))
			b = InspectSelection{Node: c.Node, Resource: peer.Key(), Source: "central", OperationID: c.ID, Fence: c.Fence, Epoch: s.epoch, WriterGeneration: s.writerGeneration}
		}
		if b.Node == "" {
			t.Fatal("no peer")
		}
		sel := ConnectionSelection{Kind: "group", ID: "health-group"}
		members := []InspectSelection{doctor.Selection, b}
		call(tokenB, "connection_save", ConnectionChange{ID: sel.ID, CatalogEdit: CatalogEdit{WriterGeneration: s.writerGeneration}, ConnectionDocument: ConnectionDocument{Name: "probe fixture", Members: members}}, 200)
		d := protocol.ProbeDefinition{Interval: "30s", Paused: true, Spec: protocol.NativeProbeSpec{ID: "private", Kind: "http", Layer: "application", Address: "10.0.0.2", Port: 8080, PathRef: &protocol.ProbeObjectRef{ID: sel.ID, Revision: "1"}}}
		for _, m := range members {
			d.Spec.Dependencies = append(d.Spec.Dependencies, protocol.ProbeDependency{Node: m.Node, Epoch: m.Epoch, Resource: m.Resource, Fence: m.Fence, SpecSHA256: protocol.Digest([]byte(m.Node))})
		}
		catalog := protocol.ProbeCatalog{Version: protocol.Version, Node: "node-a", Epoch: s.epoch, WriterGeneration: s.writerGeneration, Known: true, Definitions: []protocol.ProbeConfiguration{{ID: "private", State: "local", Local: &d, Effective: &d}}}
		must(catalog.Validate())
		_, e = s.db.Exec(ctx, "UPDATE nodes SET probe_catalog=$1,probe_catalog_at=clock_timestamp() WHERE id='node-a'", catalog)
		must(e)
		grants := []AccessGrant{{"connection_detail", "*", "*", ""}, {"connections", "*", "*", ""}, {"probe_health", "node-a", "*", ""}}
		for _, name := range []string{"partial", "exact"} {
			if name == "exact" {
				grants = append(grants, AccessGrant{"probe_health", b.Node, b.Resource, ""})
			}
			change, tok := newChange("health-"+name, grants)
			_, e = s.SaveAccessClient(ctx, change, "fixture-owner")
			must(e)
			var detail ConnectionDetail
			must(json.Unmarshal(call(tok, "connection_detail", sel, 200), &detail))
			var page BrowsePage[ConnectionSummary]
			must(json.Unmarshal(call(tok, "connections", BrowseQuery{Search: sel.ID}, 200), &page))
			if len(page.Items) != 1 {
				t.Fatal("list")
			}
			for _, row := range []ConnectionSummary{detail.ConnectionSummary, page.Items[0]} {
				if name == "partial" {
					if row.Health != nil || len(row.Checks) > 0 {
						t.Fatal("foreign dependency disclosed")
					}
				} else if row.Health == nil || row.Health.Application != "paused" || len(row.Checks) != 1 || row.Checks[0].Editable {
					t.Fatal("missing authorized projection", row.Checks)
				}
			}
			mc := &http.Client{Transport: accessTestTransport{client.Transport, tok}}
			ss, e := mcp.NewClient(&mcp.Implementation{Name: "health-fixture", Version: "1"}, nil).Connect(ctx, &mcp.StreamableClientTransport{Endpoint: tlsServer.URL + "/mcp", HTTPClient: mc, DisableStandaloneSSE: true, MaxRetries: -1}, nil)
			must(e)
			res, e := ss.CallTool(ctx, &mcp.CallToolParams{Name: "connection_detail", Arguments: sel})
			ss.Close()
			must(e)
			payload, e := json.Marshal(res.StructuredContent)
			must(e)
			var envelope struct{ Result ConnectionDetail }
			must(json.Unmarshal(payload, &envelope))
			viaMCP := envelope.Result
			if res.IsError || viaMCP.ID != sel.ID || len(viaMCP.Checks) != len(detail.Checks) || (name == "exact" && viaMCP.Checks[0] != detail.Checks[0]) {
				t.Fatal("MCP scope mismatch")
			}
		}
	}
	checkExternalAccess(t, ctx, s, tlsServer.URL, client, call, newChange, tokenB)
	// Native authority state changes independently; service references
	// retain history and report drift rather than silently rebinding.
	must(s.Enqueue(ctx, protocol.Command{ID: "catalog-link-remove", Node: "node-a", Resource: link, Action: "remove", Fence: setup.Fence}, "fixture-owner"))
	// The earlier measurement is still queued; dispatch it using its
	// capability, cancel explicitly, then process the synthetic removal.
	_, err = s.CancelMeasurement(ctx, "doctor-measure")
	must(err)
	poll, err = s.Poll(ctx, "node-a", protocol.PollRequest{Version: protocol.Version, Node: "node-a", Epoch: s.epoch, WriterGeneration: s.writerGeneration, ConfiguredAdapters: []string{"stl", "address"}, LinkDiagnosis: true})
	must(err)
	for _, c := range poll.Commands {
		if c.ID == "doctor-measure" {
			must(s.AcceptReceipt(ctx, "node-a", protocol.NewReceipt(c, "rejected", "synthetic canceled measurement")))
		}
	}
	poll, err = s.Poll(ctx, "node-a", protocol.PollRequest{Version: protocol.Version, Node: "node-a", Epoch: s.epoch, WriterGeneration: s.writerGeneration, ConfiguredAdapters: []string{"stl", "address"}, LinkDiagnosis: true})
	must(err)
	for _, c := range poll.Commands {
		if c.ID == "catalog-link-remove" {
			r := protocol.NewReceipt(c, "verified", "synthetic absence")
			r.Observed = "absent"
			must(s.AcceptReceipt(ctx, "node-a", r))
		}
	}
	sv = ServiceView{}
	must(json.Unmarshal(call(tokenB, "service", ServiceSelection{ID: "svc-a"}, 200), &sv))
	if len(sv.Bindings) != 1 || sv.Bindings[0].State != "selection_changed" {
		t.Fatal("service silently rebound", sv)
	}
	// A newly grouped member must still match its current exact selection.
	call(tokenB, "connection_save", ConnectionChange{ID: "catalog-conn-stale", CatalogEdit: CatalogEdit{WriterGeneration: s.writerGeneration}, ConnectionDocument: ConnectionDocument{Name: "stale selection", Members: []InspectSelection{sel}}}, 409)
	editSvc.ExpectedRevision = 2
	editSvc.Name = "retained old reference"
	call(tokenB, "service_save", editSvc, 200)
	// Same MCP operation catalog and current grants, not a second authority.
	catHTTP := &http.Client{Transport: accessTestTransport{client.Transport, catalogToken}}
	catSession, err := mcpClient.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: tlsServer.URL + "/mcp", HTTPClient: catHTTP, DisableStandaloneSSE: true, MaxRetries: -1}, nil)
	must(err)
	defer catSession.Close()
	result, err = catSession.CallTool(ctx, &mcp.CallToolParams{Name: "service", Arguments: ServiceSelection{ID: "svc-a"}})
	must(err)
	if result.IsError {
		t.Fatal("scoped MCP service read")
	}
	result, err = catSession.CallTool(ctx, &mcp.CallToolParams{Name: "service", Arguments: ServiceSelection{ID: "svc-cross"}})
	must(err)
	if !result.IsError {
		t.Fatal("MCP foreign dependency scope")
	}
	// Competing edits are serialized at the durable record boundary,
	// not by a browser/client-local lock.
	contest := func(a, b func() error) {
		start := make(chan struct{})
		results := make(chan error, 2)
		for _, edit := range []func() error{a, b} {
			go func(f func() error) { <-start; results <- f() }(edit)
		}
		close(start)
		first, second := <-results, <-results
		if !((first == nil && errors.Is(second, ErrConflict)) || (second == nil && errors.Is(first, ErrConflict))) {
			t.Fatal("competing catalog edits did not converge to one revision", first, second)
		}
	}
	m1, m2 := changedMeta, changedMeta
	m1.ExpectedRevision, m2.ExpectedRevision = 2, 2
	m1.Labels, m2.Labels = map[string]string{"location": "concurrent-a"}, map[string]string{"location": "concurrent-b"}
	contest(func() error { _, e := s.SaveNodeMetadata(ctx, m1, "fixture-owner"); return e }, func() error { _, e := s.SaveNodeMetadata(ctx, m2, "fixture-owner"); return e })
	concurrentNode, e := s.Inventory(ctx, "node-a")
	if e != nil || concurrentNode.Metadata == nil || concurrentNode.Metadata.Revision != 3 {
		t.Fatal("metadata race revision", e)
	}
	s1, s2 := editSvc, editSvc
	s1.ExpectedRevision, s2.ExpectedRevision = 3, 3
	s1.Name, s2.Name = "concurrent service A", "concurrent service B"
	contest(func() error { _, e := s.SaveService(ctx, s1, "fixture-owner"); return e }, func() error { _, e := s.SaveService(ctx, s2, "fixture-owner"); return e })
	concurrentService, e := s.ReadService(ctx, svc.ID, 0)
	if e != nil || concurrentService.CurrentRevision != 4 {
		t.Fatal("service race revision", e)
	}
	t.Log("CATALOG_CONCURRENT_WRITE_PASS per-record PostgreSQL serialization and exact CAS")
	t.Log("CONTROLLER_CATALOG_PASS exact metadata CAS, group search/paging and scope; immutable service revisions, stable endpoints, old/new scope, path associations, drift and HTTP/MCP parity")
	// Native lifecycle management: real durable Controller/HTTPS/MCP
	// admission, with deliberately synthetic Agent-side native receipts.
	instance := protocol.Resource{Engine: "backhaul", Instance: "lifecycle-fixture", Backhaul: &protocol.Backhaul{Role: "client", Transport: "tcp", Tunnel: "127.0.0.1:19001", Credential: "fixture"}}
	node := "node-c"
	readPoll := func(features []string) protocol.PollResult {
		t.Helper()
		v, e := s.Poll(ctx, node, protocol.PollRequest{Version: protocol.Version, Node: node, Epoch: s.epoch, WriterGeneration: s.writerGeneration, ConfiguredAdapters: []string{"backhaul", "address"}, ResourceFeatures: features})
		must(e)
		return v
	}
	dispatched := func(id string) protocol.Command {
		t.Helper()
		for _, c := range readPoll(protocol.ResourceFeatures()).Commands {
			if c.ID == id {
				return c
			}
		}
		t.Fatalf("missing dispatch %s", id)
		return protocol.Command{}
	}
	must(s.Enqueue(ctx, protocol.Command{ID: "lifecycle-create", Node: node, Resource: instance, Action: "ensure"}, "fixture-owner"))
	created := dispatched("lifecycle-create")
	cr := protocol.NewReceipt(created, "verified", "synthetic native instance")
	cr.Observed = "present"
	must(s.AcceptReceipt(ctx, node, cr))
	scope := []AccessGrant{{"inspect", node, instance.Key(), ""}, {"job", node, instance.Key(), ""}, {"operation_preview", node, instance.Key(), "stop"}, {"instance_lifecycle_preview", node, instance.Key(), "stop"}, {"operation_submit", node, instance.Key(), "stop"}}
	lifeClient, lifeToken := newChange("lifecycle-client", scope)
	request(local, "POST", base+"/save", "", lifeClient, 200)
	selection := InspectSelection{ID: "lifecycle-inspect", Node: node, Resource: instance.Key(), Source: "central", OperationID: created.ID, Epoch: s.epoch, WriterGeneration: s.writerGeneration, Lifecycle: true}
	call(lifeToken, "inspect", selection, 200)
	// An older peer must not leapfrog the typed inspection with a later
	// same-instance ordinary command, or receive a projected v1 command.
	must(s.Enqueue(ctx, protocol.Command{ID: "lifecycle-after-inspect", Node: node, Resource: instance, Action: "inspect"}, "fixture-owner"))
	for _, c := range readPoll(nil).Commands {
		if c.Resource.Key() == instance.Key() {
			t.Fatal("old peer received or leapfrogged lifecycle command", c)
		}
	}
	inspection := dispatched(selection.ID)
	if inspection.Version != protocol.CommandInstanceLifecycleVersion || inspection.InstanceLifecycle == nil {
		t.Fatal(inspection)
	}
	makeInspection := func(c protocol.Command, want, native, rev string) protocol.Receipt {
		r := protocol.NewReceipt(c, "verified", "synthetic exact lifecycle observation")
		r.Observed = "present"
		r.DesiredLifecycle = want
		r.NativeLifecycle = native
		r.LifecycleRevision = protocol.Digest([]byte(rev))
		r.NativeInstanceIdentity = protocol.Digest([]byte("instance-lifetime"))
		r.NativeInstanceRevision = protocol.Digest([]byte(rev + "-native"))
		return r
	}
	ir := makeInspection(inspection, protocol.InstanceActive, protocol.InstanceActive, "first")
	must(s.AcceptReceipt(ctx, node, ir))
	after := dispatched("lifecycle-after-inspect")
	ar := protocol.NewReceipt(after, "verified", "synthetic ordinary inspection")
	ar.Observed = "present"
	must(s.AcceptReceipt(ctx, node, ar))
	lifeHTTP := &http.Client{Transport: accessTestTransport{client.Transport, lifeToken}}
	lifeSession, e := mcpClient.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: tlsServer.URL + "/mcp", HTTPClient: lifeHTTP, DisableStandaloneSSE: true, MaxRetries: -1}, nil)
	must(e)
	defer lifeSession.Close()
	c, e := protocol.InstanceActionFromInspection(inspection, ir, "lifecycle-stop", "stop")
	must(e)
	bad := c
	bad.ID = "lifecycle-forbidden"
	bad.Action = "restart"
	call(lifeToken, "operation_preview", bad, 403)
	result, e = lifeSession.CallTool(ctx, &mcp.CallToolParams{Name: "operation_preview", Arguments: bad})
	must(e)
	if !result.IsError {
		t.Fatal("MCP lifecycle action scope bypass")
	}
	call(lifeToken, "instance_lifecycle_preview", InstanceLifecyclePreview{InspectionID: inspection.ID, OperationID: "lifecycle-forbidden-preview", Action: "restart"}, 403)
	call(lifeToken, "instance_lifecycle_preview", InstanceLifecyclePreview{InspectionID: inspection.ID, OperationID: "lifecycle-forbidden-remove", Action: "remove"}, 403)
	var guided protocol.Command
	must(json.Unmarshal(call(lifeToken, "instance_lifecycle_preview", InstanceLifecyclePreview{InspectionID: inspection.ID, OperationID: c.ID, Action: "stop"}, 200), &guided))
	must(json.Unmarshal(call(lifeToken, "operation_preview", c, 200), &c))
	if guided.Fingerprint() != c.Fingerprint() {
		t.Fatal("guided lifecycle preview differs from ordinary command")
	}
	call(lifeToken, "operation_submit", c, 200)
	call(lifeToken, "operation_submit", c, 200)
	c = dispatched(c.ID)
	rr := makeInspection(c, protocol.InstanceStopped, protocol.InstanceStopped, "second")
	rr.LifecycleRevision = c.InstanceLifecycle.Revision
	must(s.AcceptReceipt(ctx, node, rr))
	page, e := s.ListResources(ctx, BrowseQuery{Node: node, Engine: "backhaul"})
	must(e)
	if len(page.Items) != 1 || page.Items[0].CentralDesired == nil || !page.Items[0].CentralDesired.Present || page.Items[0].CentralDesired.DesiredLifecycle != protocol.InstanceStopped {
		t.Fatal("paused config not retained", page)
	}
	selection.ID = "lifecycle-inspect-stopped"
	selection.OperationID = c.ID
	dq := DoctorQuery{Selection: selection}
	var dr DoctorReport
	must(json.Unmarshal(call(tokenB, "diagnosis", dq, 200), &dr))
	if dr.DesiredLifecycle != protocol.InstanceStopped || dr.RecoveryPlan.State != "review_intentional_stop" {
		t.Fatal("Doctor treated intentional stop as an outage", dr)
	}
	call(tokenB, "inspect", selection, 200)
	inspection = dispatched(selection.ID)
	ir = makeInspection(inspection, protocol.InstanceStopped, protocol.InstanceStopped, "third")
	must(s.AcceptReceipt(ctx, node, ir))
	c, e = protocol.InstanceActionFromInspection(inspection, ir, "lifecycle-detach", "detach")
	must(e)
	call(lifeToken, "operation_preview", c, 403)
	must(json.Unmarshal(call(tokenB, "operation_preview", c, 200), &c))
	call(tokenB, "operation_submit", c, 200)
	c = dispatched(c.ID)
	rr = makeInspection(c, protocol.InstanceDetached, protocol.InstanceStopped, "third")
	rr.LifecycleRevision = c.InstanceLifecycle.Revision
	must(s.AcceptReceipt(ctx, node, rr))
	page, e = s.ListResources(ctx, BrowseQuery{Node: node, Engine: "backhaul"})
	must(e)
	if len(page.Items) != 1 || page.Items[0].CentralDesired.Present || page.Items[0].CentralDesired.DesiredLifecycle != protocol.InstanceDetached || page.Items[0].CentralDesired.NativeLifecycle != protocol.InstanceStopped {
		t.Fatal("detach projected as absence", page)
	}
	var schema int
	must(conn.QueryRow(ctx, "SELECT schema_version FROM controller_identity WHERE singleton").Scan(&schema))
	if schema != ControllerSchemaCurrent {
		t.Fatal("lifecycle schema activation", schema)
	}
	t.Log("INSTANCE_LIFECYCLE_CONTROLLER_PASS exact HTTPS/MCP scopes, legacy dispatch ordering, stop/detach desired/native separation, Doctor and durable schema marker; synthetic native receipts")
	// Grant edits take effect on the existing MCP client immediately.
	edit := a
	edit.ExpectedRevision = a.Revision
	edit.Revision = diagnostic.NewRequestID()
	edit.CredentialSHA256 = ""
	edit.Grants = []AccessGrant{{"nodes", "node-b", "*", ""}}
	request(local, "POST", base+"/save", "", edit, 200)
	call(tokenA, "job", accessID{prepared.ID}, 403)
	result, err = session.CallTool(ctx, &mcp.CallToolParams{Name: "job", Arguments: accessID{prepared.ID}})
	must(err)
	if !result.IsError {
		t.Fatal("stale MCP grant")
	}
	call(tokenA, "nodes", BrowseQuery{Limit: 1, Cursor: cursor}, 400)
	// Rotation invalidates the previous bearer. Exact old change cannot
	// replace new state, even if the old response was lost.
	rotated, tokenNew := newChange(a.ID, grants)
	rotated.ExpectedRevision = edit.Revision
	request(local, "POST", base+"/save", "", rotated, 200)
	request(client, "GET", api, tokenA, nil, 401)
	request(local, "POST", base+"/save", "", a, 409)
	call(tokenNew, "job", accessID{prepared.ID}, 200)
	// A request that has verified authentication but not admitted its
	// operation must recheck current credential at the call boundary.
	verified := accessVerifiedRequest{ctx, protocol.Digest([]byte(tokenNew)), a.ID, "api"}
	revoke := AccessRevocation{ID: a.ID, ExpectedRevision: rotated.Revision, Revision: diagnostic.NewRequestID()}
	request(local, "POST", base+"/revoke", "", revoke, 200)
	request(local, "POST", base+"/revoke", "", revoke, 200)
	request(client, "GET", api, tokenNew, nil, 401)
	var invoked atomic.Bool
	op := accessOperation{Name: "fixture", Mutating: true, invoke: func(context.Context, accessPrincipal, json.RawMessage) (any, error) {
		invoked.Store(true)
		return accessEmpty{}, nil
	}}
	if code, _ := s.callAccess(verified, op, []byte("{}")); code != 403 || invoked.Load() {
		t.Fatal("revoked verified request was admitted")
	}
	expired, expiredToken := newChange("expired", []AccessGrant{{"*", "*", "*", "*"}})
	past := time.Now().Add(-time.Minute)
	expired.ExpiresAt = &past
	request(local, "POST", base+"/save", "", expired, 200)
	request(client, "GET", api, expiredToken, nil, 401)
	// No unexpected grants from a retained token with explicit empty scope.
	empty, emptyToken := newChange("empty", []AccessGrant{})
	request(local, "POST", base+"/save", "", empty, 200)
	call(emptyToken, "overview", accessEmpty{}, 403)
	// Prove existing request-budget behavior; no independent response cap.
	huge := strings.Repeat("x", 70000)
	request(client, "POST", api+"/nodes", tokenB, map[string]string{"q": huge}, 413)
	testDelegatedCreationWorkflow(t, ctx, s, tlsServer, client, call, newChange, tokenB)
	testDelegatedQuickPairing(t, ctx, s, tlsServer, client, call, newChange)
	checkCreationBatchAccess(t, ctx, s, tlsServer.URL, client, call, newChange)
	// Synthetic writer fence change in this disposable database: old
	// active client rows cannot authenticate across the generation boundary.
	generation := protocol.Digest([]byte("fixture-new-writer"))
	_, err = conn.Exec(ctx, "UPDATE controller_identity SET writer_generation=$1 WHERE singleton", generation)
	must(err)
	request(client, "GET", api, tokenB, nil, 401)
	t.Log("DELEGATED_ACCESS_PASS: actual PG, owner Unix admission, HTTPS/API/MCP, grant conjunction and pagination, actor-bound preview/submit/replay, rotation/revocation/expiry, existing request budget and writer-fence denial")
}
