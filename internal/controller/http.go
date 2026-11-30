package controller

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/AChWorks/nodrix/internal/localapi"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func sendError(w http.ResponseWriter, e error) {
	switch {
	case errors.Is(e, ErrDenied):
		localapi.Error(w, http.StatusForbidden, e)
	case errors.Is(e, ErrConflict):
		localapi.Error(w, http.StatusConflict, e)
	default:
		// DB details may include DSN or payload. Report class with correlation
		// via operation ID at caller; do not expose arbitrary SQL diagnostics.
		slog.Error("controller request failed", "class", "storage_or_validation", "error_type", errors.Unwrap(e) != nil)
		localapi.Error(w, http.StatusUnprocessableEntity, errors.New("request not admitted; inspect operation identity and controller state"))
	}
}
func sendHistoryPage(w http.ResponseWriter, page any, err error) {
	switch {
	case errors.Is(err, errHistoryQuery):
		localapi.Error(w, http.StatusBadRequest, err)
	case errors.Is(err, pgx.ErrNoRows):
		localapi.Error(w, http.StatusNotFound, errors.New("unknown node"))
	case err != nil:
		sendError(w, err)
	default:
		localapi.JSON(w, http.StatusOK, page)
	}
}

func (s *Store) Local(requestTimeout time.Duration) http.Handler {
	m := http.NewServeMux()
	m.HandleFunc("POST /v1/nodes/register", func(w http.ResponseWriter, r *http.Request) {
		var v protocol.NodeRegistration
		if e := localapi.Decode(r, &v); e != nil {
			localapi.Error(w, 400, errors.New("invalid registration"))
			return
		}
		if e := s.Register(r.Context(), v); e != nil {
			sendError(w, e)
			return
		}
		localapi.JSON(w, 201, map[string]string{"node": v.Node})
	})
	m.HandleFunc("POST /v1/nodes/{node}/revoke", func(w http.ResponseWriter, r *http.Request) {
		if e := s.Revoke(r.Context(), r.PathValue("node")); e != nil {
			sendError(w, e)
			return
		}
		localapi.JSON(w, 200, map[string]bool{"revoked": true})
	})
	m.HandleFunc("GET /v1/nodes/{node}/inventory", func(w http.ResponseWriter, r *http.Request) {
		v, e := s.Inventory(r.Context(), r.PathValue("node"))
		if errors.Is(e, pgx.ErrNoRows) {
			localapi.Error(w, http.StatusNotFound, errors.New("unknown node"))
			return
		}
		if e != nil {
			sendError(w, e)
			return
		}
		localapi.JSON(w, 200, v)
	})
	m.HandleFunc("POST /v1/jobs", func(w http.ResponseWriter, r *http.Request) {
		var c protocol.Command
		if e := localapi.Decode(r, &c); e != nil {
			localapi.Error(w, 400, errors.New("invalid operation JSON"))
			return
		}
		if e := s.Enqueue(r.Context(), c, localapi.Actor(r.Context())); e != nil {
			sendError(w, e)
			return
		}
		localapi.JSON(w, 202, map[string]string{"id": c.ID})
	})
	m.HandleFunc("GET /v1/jobs/{id}", func(w http.ResponseWriter, r *http.Request) {
		j, e := s.Job(r.Context(), r.PathValue("id"))
		if e != nil {
			sendError(w, e)
			return
		}
		localapi.JSON(w, 200, j)
	})
	m.HandleFunc("GET /v1/authority", func(w http.ResponseWriter, r *http.Request) {
		a, e := s.Authority(r.Context(), r.URL.Query().Get("node"), r.URL.Query().Get("resource"))
		if e != nil {
			sendError(w, e)
			return
		}
		localapi.JSON(w, 200, a)
	})
	// Owner-only local history; never install these routes on Remote.
	// Reuse the request budget for read-only optional database work.
	m.HandleFunc("GET /v1/nodes/{node}/telemetry/history", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), requestTimeout)
		defer cancel()
		page, err := s.historyPage(ctx, r.PathValue("node"), r.URL.RawQuery)
		sendHistoryPage(w, page, err)
	})
	m.HandleFunc("GET /v1/nodes/{node}/telemetry/streams", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), requestTimeout)
		defer cancel()
		page, err := s.streamPage(ctx, r.PathValue("node"), r.URL.RawQuery)
		sendHistoryPage(w, page, err)
	})
	return m
}
func (s *Store) Remote(requestTimeout time.Duration) http.Handler {
	m := http.NewServeMux()
	cert := func(r *http.Request) string {
		if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.PeerCertificates) == 0 {
			return ""
		}
		return protocol.Digest(r.TLS.PeerCertificates[0].Raw)
	}
	auth := func(w http.ResponseWriter, r *http.Request) (string, bool) {
		if cert(r) == "" {
			sendError(w, ErrDenied)
			return "", false
		}
		n, e := s.Authenticate(r.Context(), cert(r))
		if e != nil {
			sendError(w, e)
			return "", false
		}
		return n, true
	}
	m.HandleFunc("POST /v1/join", func(w http.ResponseWriter, r *http.Request) {
		if cert(r) == "" {
			sendError(w, ErrDenied)
			return
		}
		var j protocol.Join
		if e := localapi.Decode(r, &j); e != nil {
			localapi.Error(w, 400, errors.New("invalid join"))
			return
		}
		v, e := s.Join(r.Context(), cert(r), j)
		if e != nil {
			sendError(w, e)
			return
		}
		localapi.JSON(w, 200, v)
	})
	m.HandleFunc("GET /v1/session", func(w http.ResponseWriter, r *http.Request) {
		if n, ok := auth(w, r); ok {
			localapi.JSON(w, 200, protocol.JoinResult{Version: protocol.Version, Node: n, Epoch: s.epoch})
		}
	})
	m.HandleFunc("POST /v1/poll", func(w http.ResponseWriter, r *http.Request) {
		n, ok := auth(w, r)
		if !ok {
			return
		}
		var report protocol.PollRequest
		if e := localapi.Decode(r, &report); e != nil {
			localapi.Error(w, http.StatusBadRequest, errors.New("invalid poll report"))
			return
		}
		p, e := s.Poll(r.Context(), n, report)
		if e != nil {
			sendError(w, e)
			return
		}
		localapi.JSON(w, 200, p)
	})
	m.HandleFunc("POST /v1/telemetry", func(w http.ResponseWriter, r *http.Request) {
		// HTTP read/write deadlines alone do not bound database work.
		// Use the existing configured request budget for optional intake.
		ctx, cancel := context.WithTimeout(r.Context(), requestTimeout)
		defer cancel()
		r = r.WithContext(ctx)
		n, ok := auth(w, r)
		if !ok {
			return
		}
		var publication protocol.TelemetryPublication
		if err := localapi.Decode(r, &publication); err != nil {
			localapi.Error(w, http.StatusBadRequest, errors.New("invalid telemetry publication"))
			return
		}
		ack, err := s.AcceptTelemetry(r.Context(), n, publication)
		if errors.Is(err, ErrTelemetryConflict) {
			localapi.Error(w, http.StatusConflict, err)
			return
		}
		if err != nil {
			if errors.Is(err, ErrDenied) {
				sendError(w, err)
				return
			}
			// Correlate admission failures without logging observation
			// data, SQL detail, or a connection string.
			var pgErr *pgconn.PgError
			state := "storage_or_validation"
			if errors.As(err, &pgErr) {
				state = pgErr.Code
			}
			slog.Warn("telemetry publication not admitted", "node", n, "stream", publication.Stream, "sequence", publication.Sequence, "class", state)
			localapi.Error(w, http.StatusUnprocessableEntity, errors.New("telemetry not admitted; retry or inspect stream and storage diagnostics"))
			return
		}
		localapi.JSON(w, http.StatusOK, ack)
	})
	m.HandleFunc("POST /v1/receipt", func(w http.ResponseWriter, r *http.Request) {
		n, ok := auth(w, r)
		if !ok {
			return
		}
		var v protocol.Receipt
		if e := localapi.Decode(r, &v); e != nil {
			localapi.Error(w, 400, errors.New("invalid receipt"))
			return
		}
		if e := s.AcceptReceipt(r.Context(), n, v); e != nil {
			sendError(w, e)
			return
		}
		localapi.JSON(w, 200, map[string]bool{"accepted": true})
	})
	m.HandleFunc("POST /v1/local-evidence", func(w http.ResponseWriter, r *http.Request) {
		n, ok := auth(w, r)
		if !ok {
			return
		}
		var v protocol.LocalEvidence
		if e := localapi.Decode(r, &v); e != nil {
			localapi.Error(w, 400, errors.New("invalid local evidence"))
			return
		}
		if e := s.AcceptLocal(r.Context(), n, v); e != nil {
			sendError(w, e)
			return
		}
		localapi.JSON(w, 200, map[string]bool{"accepted": true})
	})
	return m
}
