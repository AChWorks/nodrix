package controller

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"time"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/localapi"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
	"github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// AccessCall is a historical observation, never authority. Keep one successful
// invocation per listener channel in memory, without credentials or arguments.
type AccessCall struct {
	Actor, Connection, Operation string
	At                           time.Time
}

func (s *Store) LastAccessCalls() (api, mcp *AccessCall) {
	return s.lastAPI.Load(), s.lastMCP.Load()
}

type accessVerifiedRequest struct {
	ctx     context.Context
	digest  string
	id      string
	channel string
}

const accessRequestKey = "nodrix.verified.request"

type accessFailure struct {
	Class   string `json:"class"`
	Stage   string `json:"stage,omitempty"`
	Message string `json:"message"`
}
type accessResult struct {
	RequestID string         `json:"request_id"`
	Outcome   string         `json:"outcome"`
	Result    any            `json:"result,omitempty"`
	Error     *accessFailure `json:"error,omitempty"`
}

func accessResultError(id string, err error, mutating bool) (int, accessResult) {
	d := diagnostic.Describe(err)
	code := http.StatusServiceUnavailable
	outcome := "read_failed"
	if mutating {
		outcome = "submission_unknown"
	}
	message := "Operation could not be completed; inspect the request reference."
	switch {
	case errors.Is(err, ErrDenied) || d.Class == "denied":
		code, outcome, message = 403, "request_rejected", "Selected operation or resource is not authorized."
	case errors.Is(err, ErrConflict) || d.Class == "conflict":
		code, outcome, message = 409, "request_rejected", "Selected identity or authority changed; reconcile the exact record."
	case errors.Is(err, pgx.ErrNoRows):
		code, outcome, message = 404, "request_rejected", "Selected record was not found."
	case errors.Is(err, ErrBrowseQuery) || errors.Is(err, errHistoryQuery) || d.Class == "validation" || d.Class == "invalid_json":
		code, outcome, message = 400, "request_rejected", "Correct the typed input or query."
		d.Class = "validation"
	}
	if errors.Is(err, errCreationBindSelection) || errors.Is(err, errCleanupInFlight) || errors.Is(err, errRetainedMemberConflict) {
		message = d.Cause
	}
	return code, accessResult{RequestID: id, Outcome: outcome, Error: &accessFailure{d.Class, d.Stage, message}}
}

// Only validated record identifiers are logged, never request documents,
// secrets, arbitrary error strings or headers.
func accessAuditSelection(raw json.RawMessage) []any {
	var v struct {
		ID         string `json:"id"`
		Node       string `json:"node"`
		WorkflowID string `json:"workflow_id"`
		Plan       *struct {
			WorkflowID string `json:"workflow_id"`
		} `json:"plan"`
		Intent *struct {
			ID string `json:"id"`
		} `json:"intent"`
	}
	if json.Unmarshal(raw, &v) != nil {
		return nil
	}
	if v.ID == "" && v.Intent != nil {
		v.ID = v.Intent.ID
	}
	if v.ID == "" {
		v.ID = v.WorkflowID
	}
	if v.ID == "" && v.Plan != nil {
		v.ID = v.Plan.WorkflowID
	}
	var attrs []any
	if protocol.ValidID(v.ID) {
		attrs = append(attrs, "selection_id", v.ID)
	}
	if protocol.ValidID(v.Node) {
		attrs = append(attrs, "node", v.Node)
	}
	return attrs
}
func (s *Store) callAccess(v accessVerifiedRequest, op accessOperation, raw json.RawMessage) (int, accessResult) {
	id := diagnostic.NewRequestID()
	// Authenticate at each tool invocation, including calls sharing an MCP
	// HTTP request. Revocation/rotation affects new admissions, not work
	// already durably admitted. Do not retain an authenticated session or
	// hold a database connection across the native operation.
	p, err := s.authenticateAccessChannel(v.ctx, v.digest, v.channel)
	if err != nil || p.ID != v.id {
		if err == nil {
			err = accessDenied()
		}
		code, out := accessResultError(id, err, false)
		slog.Warn("delegated access authentication changed", "request_id", id, "operation", op.Name, "status", code, "class", out.Error.Class)
		return code, out
	}
	code, result := s.callAccessPrincipal(v.ctx, id, p, op, raw)
	if code == http.StatusOK {
		call := &AccessCall{Actor: p.actor(), Operation: op.Name, At: time.Now().UTC()}
		if p.human != nil {
			call.Connection = p.human.Connection
		}
		switch v.channel {
		case "api":
			s.lastAPI.Store(call)
		case "mcp":
			s.lastMCP.Store(call)
		}
	}
	return code, result
}
func (s *Store) callAccessPrincipal(ctx context.Context, id string, p accessPrincipal, op accessOperation, raw json.RawMessage) (int, accessResult) {
	attrs := []any{"request_id", id, "actor", p.actor(), "operation", op.Name, "client_revision", p.Revision}
	if p.human != nil {
		attrs = append(attrs, "channel", p.human.Channel, "connection", p.human.Connection, "account", p.human.Account)
	}
	if !p.hasOperation(accessGrantOperation(op.Name)) {
		code, out := accessResultError(id, accessDenied(), false)
		slog.Warn("application access denied", attrs...)
		return code, out
	}
	// The trusted invocation binds the exact current principal for ordinary
	// mutations; native transaction admission rechecks before commit.
	if op.Mutating && p.human != nil {
		ctx = context.WithValue(ctx, humanRequestKey{}, p)
	}
	selection := accessAuditSelection(raw)
	value, err := op.invoke(ctx, p, raw)
	if err != nil {
		code, out := accessResultError(id, err, op.Mutating)
		slog.Warn("application operation failed", append(append(attrs, "status", code, "outcome", out.Outcome, "class", out.Error.Class, "stage", out.Error.Stage), selection...)...)
		return code, out
	}
	if batch, ok := value.(CreationBatchResult); ok {
		for _, row := range batch.Paths {
			if protocol.ValidID(row.WorkflowID) {
				slog.Info("creation path admission", append(attrs, "workflow_id", row.WorkflowID, "state", row.State, "reason", row.Reason)...)
			}
		}
	}
	slog.Info("application operation completed", append(attrs, selection...)...)
	return http.StatusOK, accessResult{RequestID: id, Outcome: "completed", Result: value}
}

func (s *Store) authenticateAccessChannel(ctx context.Context, digest, channel string) (accessPrincipal, error) {
	p, e := s.authenticateAccess(ctx, digest)
	if e == nil || !errors.Is(e, ErrDenied) {
		return p, e
	}
	return s.authenticateLinked(ctx, digest, channel)
}

func verifiedAccess(t *auth.TokenInfo) (accessVerifiedRequest, bool) {
	if t == nil {
		return accessVerifiedRequest{}, false
	}
	v, ok := t.Extra[accessRequestKey].(accessVerifiedRequest)
	return v, ok && v.ctx != nil && v.id == t.UserID
}

// AccessHTTP serves a separate optional TLS listener. No Unix peer UID,
// panel cookie, Agent mTLS session, raw pathname or arbitrary forwarding
// can establish this identity. Request budgets reuse the operator's
// Controller configuration, not the SDK's implicit default.
func (s *Store) AccessHTTP(requestTimeout time.Duration, requestBytes int64, source AccessCatalogSource) (http.Handler, error) {
	if requestTimeout <= 0 || requestBytes <= 0 {
		return nil, accessInvalid()
	}
	reg, err := s.accessOperations(source)
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(reg))
	for name := range reg {
		names = append(names, name)
	}
	slices.Sort(names)
	// SDK protocol internals may carry arbitrary input. Retain the
	// product's attributed, correlated diagnostics rather than raw SDK
	// message/body/header logs.
	sdkLog := slog.New(slog.NewTextHandler(io.Discard, nil))
	mcpServer := mcp.NewServer(&mcp.Implementation{Name: "nodrix-controller", Version: "1"}, &mcp.ServerOptions{Logger: sdkLog, Instructions: "Use exact typed selections. Queue admission is not native execution. Reconcile retained operation IDs after uncertain results. Tool discovery is not a grant."})
	catalog := make([]accessOperation, 0, len(reg))
	for _, name := range names {
		op := reg[name]
		catalog = append(catalog, op)
		mcpServer.AddTool(&mcp.Tool{Name: op.Name, Description: op.Description, InputSchema: op.InputSchema, Annotations: &mcp.ToolAnnotations{ReadOnlyHint: !op.Mutating}}, func(_ context.Context, r *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			var v accessVerifiedRequest
			var ok bool
			if r.GetExtra() != nil {
				v, ok = verifiedAccess(r.GetExtra().TokenInfo)
			}
			if !ok {
				return &mcp.CallToolResult{IsError: true, Content: []mcp.Content{&mcp.TextContent{Text: "Verified caller is unavailable."}}}, nil
			}
			raw := r.Params.Arguments
			if len(raw) == 0 {
				raw = json.RawMessage("{}")
			}
			_, out := s.callAccess(v, op, raw)
			// Same JSON shape as HTTP; structured and text are the same
			// representation. No implicit retry, no server-owned effect jobs.
			encoded, e := json.Marshal(out)
			if e != nil {
				_, out = accessResultError(out.RequestID, diagnostic.Wrap("access.encode", e), op.Mutating)
				encoded, _ = json.Marshal(out)
			}
			return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: string(encoded)}}, StructuredContent: json.RawMessage(encoded), IsError: out.Error != nil}, nil
		})
	}
	stream := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return mcpServer }, &mcp.StreamableHTTPOptions{Stateless: true, JSONResponse: true, Logger: sdkLog, MaxRequestBodyBytes: requestBytes, PropagateRequestCancellation: true})
	mux := http.NewServeMux()
	mux.Handle("/mcp", stream)
	mux.HandleFunc("GET /v1/api", func(w http.ResponseWriter, r *http.Request) {
		localapi.JSON(w, http.StatusOK, map[string]any{"operations": catalog, "scope": "Discovery is not a permission grant. Every call evaluates current client grants."})
	})
	mux.HandleFunc("POST /v1/api/{operation}", func(w http.ResponseWriter, r *http.Request) {
		op, ok := reg[r.PathValue("operation")]
		if !ok {
			localapi.Error(w, http.StatusNotFound, errors.New("unknown typed operation"))
			return
		}
		v, ok := verifiedAccess(auth.TokenInfoFromContext(r.Context()))
		if !ok {
			localapi.Error(w, http.StatusUnauthorized, ErrDenied)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, requestBytes)
		var raw json.RawMessage
		if e := localapi.Decode(r, &raw); e != nil {
			var max *http.MaxBytesError
			if errors.As(e, &max) {
				localapi.Error(w, http.StatusRequestEntityTooLarge, errors.New("request exceeds configured Controller request budget"))
				return
			}
			localapi.Error(w, http.StatusBadRequest, errors.New("invalid typed operation document"))
			return
		}
		code, out := s.callAccess(v, op, raw)
		encoded, e := json.Marshal(out)
		if e != nil {
			code, out = accessResultError(out.RequestID, diagnostic.Wrap("access.encode", e), op.Mutating)
			encoded, _ = json.Marshal(out)
		}
		w.Header().Set(diagnostic.RequestIDHeader, out.RequestID)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		_, _ = w.Write(encoded)
	})
	authenticated := auth.RequireBearerToken(func(ctx context.Context, token string, r *http.Request) (*auth.TokenInfo, error) {
		if len(r.Header.Values("Authorization")) != 1 {
			return nil, auth.ErrInvalidToken
		}
		digest, e := accessDigest(token)
		if e != nil {
			return nil, auth.ErrInvalidToken
		}
		channel := "api"
		if r.URL.Path == "/mcp" {
			channel = "mcp"
		}
		p, e := s.authenticateAccessChannel(ctx, digest, channel)
		if e != nil {
			if errors.Is(e, ErrDenied) {
				return nil, auth.ErrInvalidToken
			}
			slog.Warn("delegated authentication unavailable", "request_id", diagnostic.NewRequestID(), "class", diagnostic.Describe(e).Class)
			return nil, errors.New("authentication unavailable")
		}
		return &auth.TokenInfo{UserID: p.ID, Extra: map[string]any{accessRequestKey: accessVerifiedRequest{ctx, digest, p.ID, channel}}}, nil
	}, &auth.RequireBearerTokenOptions{AllowMissingExpiration: true})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Del("WWW-Authenticate")
		mux.ServeHTTP(w, r)
	}))
	origin := http.NewCrossOriginProtection()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set(diagnostic.RequestIDHeader, diagnostic.NewRequestID())
		if r.TLS == nil {
			localapi.Error(w, http.StatusForbidden, errors.New("HTTPS required"))
			return
		}
		// The bearer-only machine API does not use cookies or CORS. Use
		// Go's native browser cross-origin checks for both transport paths.
		if e := origin.Check(r); e != nil {
			localapi.Error(w, http.StatusForbidden, ErrDenied)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), requestTimeout)
		defer cancel()
		w.Header().Set("WWW-Authenticate", "Bearer")
		authenticated.ServeHTTP(w, r.WithContext(ctx))
	}), nil
}

func (s *Store) registerAccessManagement(m *http.ServeMux, timeout time.Duration) {
	// This mux is installed only on the existing verified Unix owner
	// socket. Explicit actor checks also prevent an accidental direct
	// ServeHTTP call from acquiring owner authority.
	owner := func(w http.ResponseWriter, r *http.Request) (string, bool) {
		actor := localapi.Actor(r.Context())
		if actor == "" {
			localapi.Error(w, 403, ErrDenied)
			return "", false
		}
		return actor, true
	}
	m.HandleFunc("GET /v1/access/clients", func(w http.ResponseWriter, r *http.Request) {
		if _, ok := owner(w, r); !ok {
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), timeout)
		defer cancel()
		q, e := historyValues(r.URL.RawQuery, "limit", "cursor")
		if e != nil {
			s.sendError(w, r, accessInvalid())
			return
		}
		limit, e := historyLimit(q)
		if e != nil {
			s.sendError(w, r, accessInvalid())
			return
		}
		v, e := s.ListAccessClients(ctx, limit, q.Get("cursor"))
		if e != nil {
			s.sendError(w, r, e)
			return
		}
		localapi.JSON(w, 200, v)
	})
	m.HandleFunc("GET /v1/access/clients/{id}", func(w http.ResponseWriter, r *http.Request) {
		if _, ok := owner(w, r); !ok {
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), timeout)
		defer cancel()
		v, e := s.AccessClient(ctx, r.PathValue("id"))
		if errors.Is(e, pgx.ErrNoRows) {
			localapi.Error(w, 404, errors.New("unknown client"))
			return
		}
		if e != nil {
			s.sendError(w, r, e)
			return
		}
		localapi.JSON(w, 200, v)
	})
	m.HandleFunc("POST /v1/access/save", func(w http.ResponseWriter, r *http.Request) {
		actor, ok := owner(w, r)
		if !ok {
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), timeout)
		defer cancel()
		var in AccessChange
		if e := localapi.Decode(r, &in); e != nil {
			s.invalid(w, r, "access.save.decode", e, "invalid client change")
			return
		}
		v, e := s.SaveAccessClient(ctx, in, actor)
		if e != nil {
			s.sendError(w, r, e)
			return
		}
		localapi.JSON(w, 200, v)
	})
	m.HandleFunc("POST /v1/access/revoke", func(w http.ResponseWriter, r *http.Request) {
		actor, ok := owner(w, r)
		if !ok {
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), timeout)
		defer cancel()
		var in AccessRevocation
		if e := localapi.Decode(r, &in); e != nil {
			s.invalid(w, r, "access.revoke.decode", e, "invalid client revocation")
			return
		}
		v, e := s.RevokeAccessClient(ctx, in, actor)
		if e != nil {
			s.sendError(w, r, e)
			return
		}
		localapi.JSON(w, 200, v)
	})
}
