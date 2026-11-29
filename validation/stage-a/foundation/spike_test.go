// Stage A disposable consumer of actual AChrix public module APIs.
// Fixture authentication only; no production issuer or product code.
package foundation

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/AChWorks/achrix"
	"github.com/AChWorks/achrix/audit"
	"github.com/AChWorks/achrix/bridge"
	"github.com/AChWorks/achrix/identity"
	"github.com/AChWorks/achrix/installation"
	"github.com/jackc/pgx/v5"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func must(t *testing.T, e error) {
	t.Helper()
	if e != nil {
		t.Fatal(e)
	}
}
func require(t *testing.T, b bool, msg string) {
	t.Helper()
	if !b {
		t.Fatal(msg)
	}
}
func sha(s string) string { b := sha256.Sum256([]byte(s)); return hex.EncodeToString(b[:]) }

type bearer struct {
	base  http.RoundTripper
	token string
}

func (b bearer) RoundTrip(r *http.Request) (*http.Response, error) {
	q := r.Clone(r.Context())
	q.Header.Set("Authorization", "Bearer "+b.token)
	return b.base.RoundTrip(q)
}

// The consumer owns its declared application capabilities.
type domainModule struct{}

func (domainModule) Descriptor() achrix.Descriptor {
	return achrix.Descriptor{ID: "nodrix.lab", Version: "fixture", Provides: []achrix.Capability{{ID: "nodrix.node.inspect", Version: 1}, {ID: "nodrix.node.change", Version: 1}}}
}
func (domainModule) Start(context.Context) error { return nil }
func (domainModule) Ready(context.Context) error { return nil }
func (domainModule) Stop(context.Context) error  { return nil }

type nodeInput struct {
	Resource string `json:"resource"`
}
type nodeOutput struct {
	Allowed bool `json:"allowed"`
}

func TestFoundationConsumer(t *testing.T) {
	dsn := os.Getenv("NODRIX_LAB_DSN")
	if dsn == "" {
		t.Skip("task-owned PostgreSQL DSN required")
	}
	mode := os.Getenv("NODRIX_LAB_MODE")
	pwd := os.Getenv("NODRIX_LAB_PASSWORD")
	require(t, mode == "fresh" || mode == "restore" || mode == "unsupported", "explicit fixture mode required")
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	// Validate the private task socket before connecting, not just the database
	// name after connection. This is a laboratory safety boundary, not product policy.
	root := os.Getenv("NODRIX_LAB_ROOT")
	require(t, filepath.IsAbs(root), "task root must be absolute")
	_, e := os.Stat(filepath.Join(root, "SCOPE"))
	must(t, e)
	config, e := pgx.ParseConfig(dsn)
	must(t, e)
	relative, e := filepath.Rel(root, config.Host)
	must(t, e)
	parts := strings.Split(relative, string(os.PathSeparator))
	require(t, len(parts) == 2 && strings.HasPrefix(parts[0], "pg-") && strings.Contains(parts[0], "-run.") && parts[1] == "s" && len(config.Fallbacks) == 0, "not a private fixture socket")
	info, e := os.Stat(config.Host)
	must(t, e)
	require(t, info.IsDir() && info.Mode().Perm() == 0700, "fixture socket directory not private")
	require(t, strings.HasPrefix(config.Database, "nodrix_stage_a_"), "not a fixture database")
	c, e := pgx.ConnectConfig(ctx, config)
	must(t, e)
	defer c.Close(context.Background())
	var dbname, ver string
	must(t, c.QueryRow(ctx, "SELECT current_database(),current_setting('server_version')").Scan(&dbname, &ver))
	require(t, strings.HasPrefix(dbname, "nodrix_stage_a_"), "not task database")
	t.Log("PostgreSQL", ver, "fixture", mode)
	if mode == "unsupported" {
		// The public migration API returns ErrUnavailable for environment
		// failures; the protected diagnostic preserves the configuration cause.
		var aCause, iCause error
		e = audit.MigrateWithDiagnostics(ctx, dsn, log, func(_ context.Context, op, phase string, err error) {
			if op == "migrate" && phase == "check_environment" {
				aCause = err
			}
		})
		require(t, errors.Is(e, audit.ErrUnavailable) && errors.Is(aCause, audit.ErrConfiguration), "actual unsupported database not rejected with protected cause")
		e = identity.MigrateWithDiagnostics(ctx, dsn, log, func(_ context.Context, op, phase string, err error) {
			if op == "migrate" && phase == "check_environment" {
				iCause = err
			}
		})
		require(t, errors.Is(e, identity.ErrUnavailable) && errors.Is(iCause, identity.ErrConfiguration), "actual unsupported database not rejected by identity with protected cause")
		var n int
		must(t, c.QueryRow(ctx, "SELECT count(*) FROM pg_namespace WHERE nspname IN ('audit','identity')").Scan(&n))
		require(t, n == 0, "incompatible server mutated")
		t.Log("live PostgreSQL major rejected before owned schema changes")
		return
	}
	require(t, len(pwd) >= 24, "synthetic password missing")
	if mode == "fresh" {
		start := time.Now()
		must(t, audit.Migrate(ctx, dsn))
		must(t, identity.Migrate(ctx, dsn))
		t.Log("actual explicit migration elapsed", time.Since(start))
	}
	am, e := audit.NewPostgres(dsn, audit.Config{MaxConns: 2, MaxOperations: 32}, log)
	must(t, e)
	im, e := identity.NewPostgres(dsn, identity.Config{MaxConns: 2, MaxOperations: 32}, log)
	must(t, e)
	var owner, delegate achrix.Principal
	policy := achrix.PolicyFunc(func(_ context.Context, p achrix.Principal, cap, res string) error {
		if p == "bootstrap" || owner != "" && p == owner {
			return nil
		}
		if p == identity.PublicPrincipal && cap == identity.Authentication {
			return nil
		}
		if delegate != "" && p == delegate && cap == "nodrix.node.inspect" && res == "node-a" {
			return nil
		}
		return achrix.ErrDenied
	})
	app, e := achrix.New(achrix.Config{StartupTimeout: 15 * time.Second, ShutdownTimeout: 15 * time.Second, Logger: log}, policy, im, am, domainModule{})
	must(t, e)
	start := time.Now()
	must(t, app.Start(ctx))
	t.Log("actual Core/Identity/Audit startup elapsed", time.Since(start))
	defer func() {
		shutdown, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		must(t, app.Shutdown(shutdown))
	}()
	as, e := audit.NewService(app, am)
	must(t, e)
	is, e := identity.NewService(app, im, as)
	must(t, e)
	if mode == "fresh" {
		o, e := is.CreateAccount(ctx, "bootstrap", "labowner", pwd)
		must(t, e)
		owner = achrix.Principal(o.ID)
		d, e := is.CreateAccount(ctx, "bootstrap", "labdelegate", pwd)
		must(t, e)
		require(t, d.Enabled, "delegate creation failed")
		delegate = achrix.Principal(d.ID)
		_, e = is.CreateAccount(ctx, "denied", "foreign", pwd)
		require(t, errors.Is(e, achrix.ErrDenied), "denied account creation succeeded")
	} else {
		o, e := is.LookupAccount(ctx, "bootstrap", "labowner")
		must(t, e)
		owner = achrix.Principal(o.ID)
		d, e := is.LookupAccount(ctx, "bootstrap", "labdelegate")
		must(t, e)
		delegate = achrix.Principal(d.ID)
	}
	so, e := is.Login(ctx, "labowner", pwd, "")
	must(t, e)
	sd, e := is.Login(ctx, "labdelegate", pwd, "")
	must(t, e)
	po, e := is.Authenticate(ctx, so.Token)
	must(t, e)
	pd, e := is.Authenticate(ctx, sd.Token)
	must(t, e)
	require(t, po == owner && pd != po, "incorrect account identities")
	must(t, app.Authorize(ctx, po, "nodrix.node.change", "node-b"))
	must(t, app.Authorize(ctx, pd, "nodrix.node.inspect", "node-a"))
	require(t, errors.Is(app.Authorize(ctx, pd, "nodrix.node.change", "node-a"), achrix.ErrDenied), "delegated change allowed")
	require(t, errors.Is(app.Authorize(ctx, pd, "nodrix.node.inspect", "node-b"), achrix.ErrDenied), "delegated cross-resource read allowed")
	page, e := as.Query(ctx, "bootstrap", string(owner), "", 20)
	must(t, e)
	require(t, len(page.Records) >= 1, "atomic account audit absent")
	if mode == "restore" {
		var count int
		must(t, c.QueryRow(ctx, "SELECT count(*) FROM nodrix_lab_receipts").Scan(&count))
		require(t, count == 1000, "restored domain receipts lost")
		t.Log("native restore retained accounts, login, Audit history and 1000 domain receipts; no migration rerun")
		return
	}
	s := httptest.NewUnstartedServer(nil)
	url := "https://" + s.Listener.Addr().String() + "/mcp"
	cfg := bridge.Config{ResourceURL: url, AuthorizationServers: []string{"https://issuer.invalid"}, Scopes: []string{"nodrix.lab"},
		Verify: func(c context.Context, tok string) (bridge.Credential, error) {
			p, e := is.Authenticate(c, tok)
			if e != nil {
				return bridge.Credential{}, bridge.ErrInvalidCredential
			}
			return bridge.Credential{Caller: bridge.Caller{Principal: p, ClientID: "lab-client"}, ExpiresAt: time.Now().Add(time.Minute), Scopes: []string{"nodrix.lab"}}, nil
		},
		Admit: func(_ context.Context, c bridge.Caller) error {
			if c.Principal != po && c.Principal != pd {
				return achrix.ErrDenied
			}
			return nil
		},
		Diagnostic: func(context.Context, bridge.Diagnostic) {},
	}
	ep, e := bridge.New(cfg, func(r *bridge.Registrar) error {
		return bridge.AddTool(r, &mcp.Tool{Name: "node_change", Description: "Synthetic node operation"}, func(c context.Context, in nodeInput) (nodeOutput, error) {
			req, ok := bridge.RequestFromContext(c)
			if !ok {
				return nodeOutput{}, errors.New("missing trusted attribution")
			}
			e := app.Authorize(c, req.Caller.Principal, "nodrix.node.change", in.Resource)
			return nodeOutput{Allowed: e == nil}, e
		})
	})
	must(t, e)
	mux := http.NewServeMux()
	mux.Handle("/mcp", ep)
	s.Config.Handler = mux
	s.StartTLS()
	defer s.Close()
	invoke := func(tok string, allowed bool) {
		httpc := *s.Client()
		httpc.Transport = bearer{httpc.Transport, tok}
		cli := mcp.NewClient(&mcp.Implementation{Name: "nodrix-stage-a", Version: "1"}, &mcp.ClientOptions{MultiRoundTrip: &mcp.MultiRoundTripOptions{Disabled: true}})
		session, e := cli.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: s.URL + "/mcp", HTTPClient: &httpc, DisableStandaloneSSE: true, MaxRetries: -1}, &mcp.ClientSessionOptions{ProtocolVersion: "2026-07-28"})
		must(t, e)
		defer session.Close()
		result, e := session.CallTool(ctx, &mcp.CallToolParams{Name: "node_change", Arguments: nodeInput{"node-a"}})
		if allowed {
			must(t, e)
			require(t, result != nil && !result.IsError, "authorized MCP denied")
		} else {
			require(t, e != nil || result != nil && result.IsError, "MCP bypassed delegate denial")
		}
	}
	invoke(so.Token, true)
	invoke(sd.Token, false)
	must(t, is.RevokeAll(ctx, "bootstrap", string(pd)))
	_, e = is.Authenticate(ctx, sd.Token)
	require(t, errors.Is(e, identity.ErrAuthentication), "revoked session still authenticated")
	// Receipt-shaped storage workload, identical four columns/commit count to SQLite.
	_, e = c.Exec(ctx, "CREATE TABLE nodrix_lab_receipts(id INTEGER PRIMARY KEY, resource TEXT, actor TEXT, state TEXT)")
	must(t, e)
	start = time.Now()
	for i := 1; i <= 1000; i++ {
		_, e = c.Exec(ctx, "INSERT INTO nodrix_lab_receipts VALUES($1,$2,$3,$4)", i, "node-a", "owner", "verified")
		must(t, e)
	}
	var n int
	must(t, c.QueryRow(ctx, "SELECT count(*) FROM nodrix_lab_receipts").Scan(&n))
	require(t, n == 1000, "receipt writes lost")
	t.Log("PostgreSQL 1000 sequential receipt-shaped inserts:", time.Since(start))
	// Re-entry of the current explicit migrations must preserve retained state.
	must(t, audit.Migrate(ctx, dsn))
	must(t, identity.Migrate(ctx, dsn))
	var retained int
	must(t, c.QueryRow(ctx, "SELECT count(*) FROM nodrix_lab_receipts").Scan(&retained))
	require(t, retained == 1000, "re-entry lost domain receipts")
	t.Log("real AChrix account/login, live scoped policy, MCP direct official SDK grant and denial, revocation, Audit and current migration re-entry PASS")
}
func TestFoundationPolicyAndInstallation(t *testing.T) {
	dsn := "postgres://lab@localhost/nodrix_stage_a_fixture?sslmode=disable"
	_, e := identity.NewPostgres(dsn, identity.Config{SessionLifetime: 72 * time.Hour}, nil)
	require(t, errors.Is(e, identity.ErrConfiguration), "expected session policy restriction changed")
	_, e = identity.NewPostgres(dsn, identity.Config{HashConcurrency: 4}, nil)
	require(t, errors.Is(e, identity.ErrConfiguration), "expected hash concurrency restriction changed")
	p := achrix.PolicyFunc(func(context.Context, achrix.Principal, string, string) error { return nil })
	_, e = achrix.New(achrix.Config{StartupTimeout: 2 * time.Minute, ShutdownTimeout: time.Second}, p)
	require(t, errors.Is(e, achrix.ErrComposition), "expected lifecycle timeout constraint changed")
	profile := installation.Profile{Binding: installation.Binding{ProfileID: "lab-profile", OperationID: "lab-op", CandidateSHA256: sha("candidate"), PreconditionsSHA256: sha("preconditions")}, Requirements: []installation.Requirement{{ID: "existing", Required: true}, {ID: "missing", Required: true}, {ID: "incompatible", Required: false}}}
	obs := []installation.Observation{{RequirementID: "existing", State: installation.Satisfied}, {RequirementID: "missing", State: installation.Missing}, {RequirementID: "incompatible", State: installation.Unsupported}}
	support := []installation.Support{{RequirementID: "missing", AdapterID: "lab-adapter", Authorized: true}}
	plan, e := installation.Assess(profile, obs, support, installation.Progress{})
	must(t, e)
	require(t, len(plan.Actions()) == 1, "planner attempted redundant/unrelated installation")
	t.Log("actual Core/Identity hard policy bounds and Installation satisfied/missing/optional-incompatible behavior confirmed")
}

var _ = rand.Reader
