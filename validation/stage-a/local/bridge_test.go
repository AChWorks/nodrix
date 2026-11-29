// Selective Bridge reuse: product-local SQLite state, shared operation and policy.
// Synthetic fixture tokens only, not a production identity or OAuth system.
package local

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/AChWorks/achrix"
	"github.com/AChWorks/achrix/bridge"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type settingInput struct {
	Resource string `json:"resource"`
	Budget   int    `json:"budget"`
}
type settingOutput struct {
	Budget int `json:"budget"`
}
type tokenTransport struct {
	base  http.RoundTripper
	token string
}

func (x tokenTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	q := r.Clone(r.Context())
	q.Header.Set("Authorization", "Bearer "+x.token)
	return x.base.RoundTrip(q)
}
func TestSQLiteBridgeParity(t *testing.T) {
	d := dbOpen(t, filepath.Join(t.TempDir(), "bridge.db"))
	defer d.Close()
	_, e := d.Exec(`CREATE TABLE subjects(actor TEXT PRIMARY KEY, enabled INT NOT NULL, full_scope INT NOT NULL);
 CREATE TABLE credentials(token TEXT PRIMARY KEY, actor TEXT NOT NULL, audience TEXT NOT NULL, expires INTEGER NOT NULL);
 CREATE TABLE grants(actor TEXT, resource TEXT, action TEXT, PRIMARY KEY(actor,resource,action));
 CREATE TABLE settings(resource TEXT PRIMARY KEY, budget INT NOT NULL);
 CREATE TABLE evidence(actor TEXT, resource TEXT, budget INT, channel TEXT, request TEXT);
 INSERT INTO settings VALUES('a',1),('b',1)`)
	must(t, e)
	owner, delegate, ownerMCP, delegateMCP, expired := token(t), token(t), token(t), token(t), token(t)
	_, e = d.Exec("INSERT INTO subjects VALUES('owner',1,1),('delegate',1,0)")
	must(t, e)
	for _, c := range []struct {
		k, a, aud string
		exp       int64
	}{
		{owner, "owner", "/api", time.Now().Add(time.Minute).Unix()},
		{delegate, "delegate", "/api", time.Now().Add(time.Minute).Unix()},
		{ownerMCP, "owner", "/mcp", time.Now().Add(time.Minute).Unix()},
		{delegateMCP, "delegate", "/mcp", time.Now().Add(time.Minute).Unix()},
		{expired, "owner", "/api", time.Now().Add(-time.Minute).Unix()},
	} {
		_, e = d.Exec("INSERT INTO credentials VALUES(?,?,?,?)", digest(c.k), c.a, c.aud, c.exp)
		must(t, e)
	}
	_, e = d.Exec("INSERT INTO grants VALUES('delegate','a','inspect')")
	must(t, e)
	change := func(c context.Context, actor, channel, req string, in settingInput) (settingOutput, error) {
		tx, e := d.BeginTx(c, nil)
		if e != nil {
			return settingOutput{}, e
		}
		defer tx.Rollback()
		var enabled, full int
		e = tx.QueryRowContext(c, "SELECT enabled,full_scope FROM subjects WHERE actor=?", actor).Scan(&enabled, &full)
		if errors.Is(e, sql.ErrNoRows) || e == nil && enabled != 1 {
			return settingOutput{}, achrix.ErrDenied
		}
		if e != nil {
			return settingOutput{}, e
		}
		if full != 1 {
			var n int
			e = tx.QueryRowContext(c, "SELECT count(*) FROM grants WHERE actor=? AND resource=? AND action='change'", actor, in.Resource).Scan(&n)
			if e != nil {
				return settingOutput{}, e
			}
			if n != 1 {
				return settingOutput{}, achrix.ErrDenied
			}
		}
		if in.Budget <= 0 {
			return settingOutput{}, errors.New("positive budget required for fixture")
		}
		q, e := tx.ExecContext(c, "UPDATE settings SET budget=? WHERE resource=?", in.Budget, in.Resource)
		if e != nil {
			return settingOutput{}, e
		}
		n, e := q.RowsAffected()
		if e != nil || n != 1 {
			return settingOutput{}, errors.New("resource not found")
		}
		_, e = tx.ExecContext(c, "INSERT INTO evidence VALUES(?,?,?,?,?)", actor, in.Resource, in.Budget, channel, req)
		if e != nil {
			return settingOutput{}, e
		}
		return settingOutput{in.Budget}, tx.Commit()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_, e = change(ctx, "owner", "direct", "local-1", settingInput{"a", 17})
	must(t, e)
	_, e = change(ctx, "delegate", "direct", "local-2", settingInput{"a", 18})
	require(t, errors.Is(e, achrix.ErrDenied), "direct delegate bypass")
	mux := http.NewServeMux()
	s := httptest.NewUnstartedServer(mux)
	base := "https://" + s.Listener.Addr().String()
	cfg := func(path string) bridge.Config {
		// Token audiences are fixed by each fixture endpoint; these randomly
		// generated fixture tokens are not an actual production issuer.
		return bridge.Config{ResourceURL: base + path, AuthorizationServers: []string{"https://issuer.invalid"}, Scopes: []string{"lab"},
			Verify: func(c context.Context, k string) (bridge.Credential, error) {
				var actor string
				var enabled int
				var exp int64
				e := d.QueryRowContext(c, "SELECT s.actor,s.enabled,c.expires FROM credentials c JOIN subjects s ON s.actor=c.actor WHERE c.token=? AND c.audience=?", digest(k), path).Scan(&actor, &enabled, &exp)
				if errors.Is(e, sql.ErrNoRows) || e == nil && (enabled != 1 || exp <= time.Now().Unix()) {
					return bridge.Credential{}, bridge.ErrInvalidCredential
				}
				if e != nil {
					return bridge.Credential{}, e
				}
				return bridge.Credential{Caller: bridge.Caller{Principal: achrix.Principal(actor), ClientID: "lab-client"}, ExpiresAt: time.Unix(exp, 0), Scopes: []string{"lab"}}, nil
			},
			Admit: func(c context.Context, x bridge.Caller) error {
				var n int
				e := d.QueryRowContext(c, "SELECT enabled FROM subjects WHERE actor=?", string(x.Principal)).Scan(&n)
				if e != nil {
					return e
				}
				if n != 1 {
					return achrix.ErrDenied
				}
				return nil
			},
			Diagnostic: func(context.Context, bridge.Diagnostic) {},
		}
	}
	invoke := func(c context.Context, in settingInput) (settingOutput, error) {
		req, ok := bridge.RequestFromContext(c)
		if !ok {
			return settingOutput{}, errors.New("missing verified request")
		}
		return change(c, string(req.Caller.Principal), req.Channel, req.ID, in)
	}
	endpoint, e := bridge.New(cfg("/mcp"), func(r *bridge.Registrar) error {
		return bridge.AddTool(r, &mcp.Tool{Name: "setting_change", Description: "Synthetic configurable setting"}, invoke)
	})
	must(t, e)
	router := http.NewServeMux()
	h, e := bridge.JSONHandler("setting.change", func(r *http.Request) (settingInput, error) {
		var in settingInput
		dec := json.NewDecoder(r.Body)
		dec.DisallowUnknownFields()
		if e := dec.Decode(&in); e != nil {
			return in, e
		}
		var trailing any
		if e := dec.Decode(&trailing); e != io.EOF {
			return in, errors.New("trailing JSON")
		}
		return in, nil
	}, invoke)
	must(t, e)
	router.Handle("POST /api/setting", h)
	api, e := bridge.NewJSONHTTP(cfg("/api"), router)
	must(t, e)
	mux.Handle("/api/", api)
	mux.Handle("/mcp", endpoint)
	s.StartTLS()
	defer s.Close()
	httpChange := func(k, body string) int {
		r, e := http.NewRequestWithContext(ctx, "POST", s.URL+"/api/setting", strings.NewReader(body))
		must(t, e)
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Authorization", "Bearer "+k)
		res, e := s.Client().Do(r)
		must(t, e)
		defer res.Body.Close()
		_, e = io.Copy(io.Discard, res.Body)
		must(t, e)
		return res.StatusCode
	}
	mcpChange := func(k string, in settingInput, allowed bool) {
		c := *s.Client()
		c.Transport = tokenTransport{c.Transport, k}
		cli := mcp.NewClient(&mcp.Implementation{Name: "nodrix-stage-a", Version: "1"}, &mcp.ClientOptions{MultiRoundTrip: &mcp.MultiRoundTripOptions{Disabled: true}})
		ses, e := cli.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: s.URL + "/mcp", HTTPClient: &c, DisableStandaloneSSE: true, MaxRetries: -1}, &mcp.ClientSessionOptions{ProtocolVersion: "2026-07-28"})
		must(t, e)
		defer ses.Close()
		r, e := ses.CallTool(ctx, &mcp.CallToolParams{Name: "setting_change", Arguments: in})
		if allowed {
			must(t, e)
			require(t, r != nil && !r.IsError, "authorized MCP denied")
		} else {
			require(t, e != nil || r != nil && r.IsError, "MCP permission bypass")
		}
	}
	require(t, httpChange(ownerMCP, `{"resource":"b","budget":77}`) == 401, "wrong audience accepted")
	require(t, httpChange(expired, `{"resource":"b","budget":77}`) == 401, "expired credential accepted")
	require(t, httpChange(owner, `{"resource":"b","budget":10000}`) == 200, "owner HTTP denied")
	require(t, httpChange(delegate, `{"resource":"a","budget":33}`) == 403, "delegate HTTP denial failed")
	mcpChange(ownerMCP, settingInput{"a", 25}, true)
	mcpChange(delegateMCP, settingInput{"a", 35}, false)
	// Operator changes a resource-scoped grant at runtime; no rebuild.
	_, e = d.Exec("INSERT INTO grants VALUES('delegate','a','change')")
	must(t, e)
	mcpChange(delegateMCP, settingInput{"a", 123}, true)
	require(t, httpChange(delegate, `{"resource":"b","budget":45}`) == 403, "delegated cross-resource mutation succeeded")
	_, e = d.Exec("UPDATE subjects SET enabled=0 WHERE actor='delegate'")
	must(t, e)
	require(t, httpChange(delegate, `{"resource":"a","budget":55}`) == 401, "revoked credential accepted")
	var a, b, n int
	must(t, d.QueryRow("SELECT budget FROM settings WHERE resource='a'").Scan(&a))
	must(t, d.QueryRow("SELECT budget FROM settings WHERE resource='b'").Scan(&b))
	must(t, d.QueryRow("SELECT count(*) FROM evidence").Scan(&n))
	require(t, a == 123 && b == 10000 && n == 4, "wrong final settings or duplicate evidence")
	var channels int
	must(t, d.QueryRow("SELECT count(DISTINCT channel) FROM evidence").Scan(&channels))
	require(t, channels == 3, "channel attribution missing")
	t.Log("SQLite-backed current grants and runtime settings, actual Bridge HTTPS and MCP, parity/denials, revocation and same-transaction receipt evidence PASS without Identity/Audit or PostgreSQL")
}
