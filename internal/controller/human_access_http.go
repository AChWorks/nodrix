package controller

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/AChWorks/nodrix/internal/localapi"
	"github.com/jackc/pgx/v5"
)

// Local installation Owner administration, on the existing authenticated
// Unix socket only. Password preparation remains local; the supplied PHC
// hash is deliberately not part of account readback or machine tools.
type HumanAccountAdminChange struct {
	HumanAccountChange
	PreparedPasswordHash string `json:"password_hash,omitempty"`
}

func (s *Store) registerHumanManagement(m *http.ServeMux, timeout time.Duration) {
	handle := func(pattern string, invoke func(context.Context, *http.Request, string) (any, error)) {
		m.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			actor := localapi.Actor(r.Context())
			if actor == "" {
				localapi.Error(w, 403, ErrDenied)
				return
			}
			ctx, cancel := context.WithTimeout(r.Context(), timeout)
			defer cancel()
			out, e := invoke(ctx, r, actor)
			if errors.Is(e, pgx.ErrNoRows) {
				localapi.Error(w, 404, errors.New("unknown selected account or connection"))
				return
			}
			if e != nil {
				s.sendError(w, r, e)
				return
			}
			localapi.JSON(w, 200, out)
		})
	}
	page := func(r *http.Request) (int64, string, error) {
		q, e := historyValues(r.URL.RawQuery, "limit", "cursor")
		if e != nil {
			return 0, "", accessInvalid()
		}
		limit, e := historyLimit(q)
		return limit, q.Get("cursor"), e
	}
	handle("GET /v1/access/accounts", func(ctx context.Context, r *http.Request, _ string) (any, error) {
		limit, cursor, e := page(r)
		if e != nil {
			return nil, e
		}
		return s.ListHumanAccounts(ctx, limit, cursor)
	})
	handle("GET /v1/access/accounts/{id}", func(ctx context.Context, r *http.Request, _ string) (any, error) {
		return s.ReadHumanAccount(ctx, r.PathValue("id"))
	})
	handle("POST /v1/access/accounts/save", func(ctx context.Context, r *http.Request, actor string) (any, error) {
		var in HumanAccountAdminChange
		if e := localapi.Decode(r, &in); e != nil {
			return nil, accessInvalid()
		}
		in.HumanAccountChange.PasswordHash = in.PreparedPasswordHash
		return s.SaveHumanAccount(ctx, in.HumanAccountChange, actor)
	})
	handle("GET /v1/access/accounts/{id}/connections", func(ctx context.Context, r *http.Request, _ string) (any, error) {
		limit, cursor, e := page(r)
		if e != nil {
			return nil, e
		}
		return s.ListLinkedConnections(ctx, r.PathValue("id"), limit, cursor)
	})
	handle("POST /v1/access/connections/save", func(ctx context.Context, r *http.Request, actor string) (any, error) {
		var in LinkedConnectionChange
		if e := localapi.Decode(r, &in); e != nil {
			return nil, accessInvalid()
		}
		return s.SaveLinkedConnection(ctx, in, actor)
	})
}
