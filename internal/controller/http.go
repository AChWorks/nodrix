package controller

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/localapi"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

// Log only known identity fields and registered route patterns. In
// particular, never log raw request URLs, bodies, certificates or queries.
func identityAttrs(node, resource, operation string) []any {
	var attrs []any
	if protocol.ValidID(node) {
		attrs = append(attrs, "node", node)
	}
	if engine, instance, ok := strings.Cut(resource, ":"); ok && protocol.ValidID(engine) && protocol.ValidID(instance) {
		attrs = append(attrs, "resource", resource)
	}
	if protocol.ValidID(operation) {
		attrs = append(attrs, "operation", operation)
	}
	return attrs
}

// Failure IDs are generated here, not accepted from request headers.
// The wire status/error body is unchanged; the optional header links the
// Agent's HTTP error to the Controller's structured diagnostic.
func (s *Store) failure(w http.ResponseWriter, r *http.Request, status int, cause, response error, attrs ...any) {
	id := diagnostic.NewRequestID()
	w.Header().Set(diagnostic.RequestIDHeader, id)
	w.Header().Set(diagnostic.FailureClassHeader, diagnostic.Describe(cause).Class)
	fields := []any{"component", "controller", "epoch", s.epoch, "request_id", id, "route", r.Pattern, "status", status}
	fields = append(fields, attrs...)
	fields = append(fields, diagnostic.Describe(cause).Attrs()...)
	level := slog.LevelWarn
	if status == http.StatusUnprocessableEntity {
		level = slog.LevelError
	}
	slog.Log(r.Context(), level, "controller request failed", fields...)
	localapi.Error(w, status, response)
}

func (s *Store) sendError(w http.ResponseWriter, r *http.Request, e error, attrs ...any) {
	switch {
	case errors.Is(e, errCleanupInFlight), errors.Is(e, errRetainedMemberConflict):
		s.failure(w, r, http.StatusConflict, e, errors.New(diagnostic.Describe(e).Cause), attrs...)
	case errors.Is(e, errCreationBindSelection):
		s.failure(w, r, http.StatusUnprocessableEntity, e, errors.New(diagnostic.Describe(e).Cause), attrs...)
	case errors.Is(e, ErrDenied):
		if diagnostic.Describe(e).Class != "denied" {
			e = diagnostic.WithDetail("request.authorize", "denied", ErrDenied.Error(), e)
		}
		s.failure(w, r, http.StatusForbidden, e, ErrDenied, attrs...)
	case errors.Is(e, ErrConflict):
		// Keep the storage layer's specific conflict stage.
		if diagnostic.Describe(e).Class != "conflict" {
			e = diagnostic.WithDetail("request.conflict", "conflict", ErrConflict.Error(), e)
		}
		s.failure(w, r, http.StatusConflict, e, ErrConflict, attrs...)
	default:
		s.failure(w, r, http.StatusUnprocessableEntity, e, errors.New("request not admitted; inspect operation identity and controller state"), attrs...)
	}
}
func (s *Store) invalid(w http.ResponseWriter, r *http.Request, stage string, err error, message string, attrs ...any) {
	cause := diagnostic.Wrap(stage, err)
	if diagnostic.Describe(cause).Class == "internal_error" {
		var readFailure *localapi.BodyReadError
		switch {
		case errors.As(err, &readFailure):
			cause = diagnostic.WithDetail(stage, "request_read", "request body read failed", err)
		case errors.Is(err, localapi.ErrMultipleDocuments):
			cause = diagnostic.Known(stage, "invalid_json", err)
		default:
			cause = diagnostic.WithDetail(stage, "invalid_json", "request must be a single valid JSON document with declared fields", err)
		}
	}
	s.failure(w, r, http.StatusBadRequest, cause, errors.New(message), attrs...)
}
func (s *Store) sendHistoryPage(w http.ResponseWriter, r *http.Request, page any, err error) {
	attrs := identityAttrs(r.PathValue("node"), "", "")
	switch {
	case errors.Is(err, errHistoryQuery):
		s.failure(w, r, http.StatusBadRequest, diagnostic.Known("history.validate_query", "validation", errHistoryQuery), errHistoryQuery, attrs...)
	case errors.Is(err, pgx.ErrNoRows):
		s.failure(w, r, http.StatusNotFound, err, errors.New("unknown node"), attrs...)
	case err != nil:
		s.sendError(w, r, err, attrs...)
	default:
		localapi.JSON(w, http.StatusOK, page)
	}
}

func (s *Store) Local(requestTimeout time.Duration, alerts ...AlertLocalOperations) http.Handler {
	return s.LocalWithOwnerCreation(requestTimeout, nil, alerts...)
}

// The runtime supplies the same current Unix owner predicate to the
// listener, creation application and durable-stage driver.
func (s *Store) LocalWithOwnerCreation(requestTimeout time.Duration, owner func(uint32) bool, alerts ...AlertLocalOperations) http.Handler {
	m := http.NewServeMux()
	s.registerOperationalReads(m, requestTimeout)
	if owner != nil {
		s.registerCredentialOwner(m, requestTimeout, owner)
		s.registerCreationOwnerOperations(m, requestTimeout, owner)
		s.registerConnectionOperations(m, requestTimeout, owner)
		s.registerHandoffOwner(m, requestTimeout, owner)
	}
	s.registerAccessManagement(m, requestTimeout)
	s.registerHumanManagement(m, requestTimeout)
	s.registerAlertOperations(m, requestTimeout, alerts)
	m.HandleFunc("POST /v1/agent-updates", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), requestTimeout)
		defer cancel()
		var v protocol.AgentUpdateSelection
		if err := localapi.Decode(r, &v); err != nil {
			s.invalid(w, r, "agent_update.decode", err, "invalid Agent update selection")
			return
		}
		out, err := s.EnqueueAgentUpdate(ctx, v, localapi.Actor(ctx))
		if err != nil {
			s.sendError(w, r, err, identityAttrs(v.Node, "", v.ID)...)
			return
		}
		localapi.JSON(w, 200, out)
	})
	m.HandleFunc("GET /v1/agent-updates/{id}", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), requestTimeout)
		defer cancel()
		id := r.PathValue("id")
		v, err := s.AgentUpdate(ctx, id)
		if errors.Is(err, pgx.ErrNoRows) {
			s.failure(w, r, 404, err, errors.New("unknown Agent update"), identityAttrs("", "", id)...)
			return
		}
		if err != nil {
			s.sendError(w, r, err, identityAttrs("", "", id)...)
			return
		}
		localapi.JSON(w, 200, v)
	})
	m.HandleFunc("POST /v1/nodes/register", func(w http.ResponseWriter, r *http.Request) {
		var v protocol.NodeRegistration
		if e := localapi.Decode(r, &v); e != nil {
			s.invalid(w, r, "register.decode", e, "invalid registration")
			return
		}
		if e := s.Register(r.Context(), v); e != nil {
			s.sendError(w, r, e, identityAttrs(v.Node, "", "")...)
			return
		}
		localapi.JSON(w, 201, map[string]string{"node": v.Node})
	})
	m.HandleFunc("POST /v1/nodes/{node}/revoke", func(w http.ResponseWriter, r *http.Request) {
		if e := s.Revoke(r.Context(), r.PathValue("node")); e != nil {
			s.sendError(w, r, e, identityAttrs(r.PathValue("node"), "", "")...)
			return
		}
		localapi.JSON(w, 200, map[string]bool{"revoked": true})
	})
	m.HandleFunc("POST /v1/services/save", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), requestTimeout)
		defer cancel()
		var v ServiceChange
		if e := localapi.Decode(r, &v); e != nil {
			s.invalid(w, r, "service.decode", e, "invalid logical service selection")
			return
		}
		out, e := s.SaveService(ctx, v, localapi.Actor(ctx))
		if e != nil {
			s.sendError(w, r, e, identityAttrs("", "", v.ID)...)
			return
		}
		localapi.JSON(w, 200, out)
	})
	m.HandleFunc("GET /v1/services/{id}", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), requestTimeout)
		defer cancel()
		revision, e := parseServiceRevision(r.URL.RawQuery)
		if e != nil {
			s.invalid(w, r, "service.query", e, "invalid service revision")
			return
		}
		out, e := s.ReadService(ctx, r.PathValue("id"), revision)
		if errors.Is(e, pgx.ErrNoRows) {
			s.failure(w, r, 404, e, errors.New("unknown service revision"))
			return
		}
		if e != nil {
			s.sendError(w, r, e, identityAttrs("", "", r.PathValue("id"))...)
			return
		}
		localapi.JSON(w, 200, out)
	})
	m.HandleFunc("POST /v1/nodes/metadata", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), requestTimeout)
		defer cancel()
		var v NodeMetadataChange
		if e := localapi.Decode(r, &v); e != nil {
			s.invalid(w, r, "node_metadata.decode", e, "invalid node metadata")
			return
		}
		out, e := s.SaveNodeMetadata(ctx, v, localapi.Actor(ctx))
		if e != nil {
			s.sendError(w, r, e, identityAttrs(v.Node, "", "")...)
			return
		}
		localapi.JSON(w, 200, out)
	})
	m.HandleFunc("GET /v1/nodes/{node}/inventory", func(w http.ResponseWriter, r *http.Request) {
		v, e := s.Inventory(r.Context(), r.PathValue("node"))
		if errors.Is(e, pgx.ErrNoRows) {
			s.failure(w, r, http.StatusNotFound, e, errors.New("unknown node"), identityAttrs(r.PathValue("node"), "", "")...)
			return
		}
		if e != nil {
			s.sendError(w, r, e, identityAttrs(r.PathValue("node"), "", "")...)
			return
		}
		localapi.JSON(w, 200, v)
	})
	m.HandleFunc("GET /v1/monitoring/probe-definitions", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), requestTimeout)
		defer cancel()
		q, err := ParseBrowseQuery("probe_definitions", r.URL.RawQuery)
		if err != nil {
			s.sendError(w, r, err)
			return
		}
		page, err := s.ListProbeDefinitions(ctx, q)
		if err != nil {
			s.sendError(w, r, err)
			return
		}
		localapi.JSON(w, 200, page)
	})
	m.HandleFunc("GET /v1/nodes/{node}/probe-definitions/{id}", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), requestTimeout)
		defer cancel()
		v, err := s.ReadProbeDefinition(ctx, r.PathValue("node"), r.PathValue("id"))
		if err != nil {
			s.sendError(w, r, err)
			return
		}
		localapi.JSON(w, 200, v)
	})
	m.HandleFunc("POST /v1/tunnel-quality", func(w http.ResponseWriter, r *http.Request) {
		var q QualityQuery
		if err := localapi.Decode(r, &q); err != nil {
			s.invalid(w, r, "quality.decode", err, "invalid quality query JSON")
			return
		}
		if err := q.Validate(); err != nil {
			s.invalid(w, r, "quality.validate", err, "check the report window, weights and unique selections")
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), requestTimeout)
		defer cancel()
		report, err := s.TunnelQuality(ctx, q)
		if err != nil {
			s.sendError(w, r, err)
			return
		}
		localapi.JSON(w, http.StatusOK, report)
	})
	m.HandleFunc("POST /v1/path-rank", func(w http.ResponseWriter, r *http.Request) {
		var q PathRankingQuery
		if err := localapi.Decode(r, &q); err != nil {
			s.invalid(w, r, "path.rank.decode", err, "invalid path ranking JSON")
			return
		}
		if err := q.Validate(); err != nil {
			s.invalid(w, r, "path.rank.validate", diagnostic.Known("path.rank.validate", "validation", err), err.Error())
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), requestTimeout)
		defer cancel()
		result, err := s.RankPaths(ctx, q)
		if err != nil {
			s.sendError(w, r, err)
			return
		}
		localapi.JSON(w, http.StatusOK, result)
	})
	m.HandleFunc("GET /v1/path-runs", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), requestTimeout)
		defer cancel()
		q, err := ParseBrowseQuery("path_runs", r.URL.RawQuery)
		if err != nil {
			s.sendError(w, r, err)
			return
		}
		page, err := s.ListPathRuns(ctx, q)
		if err != nil {
			s.sendError(w, r, err)
			return
		}
		localapi.JSON(w, 200, page)
	})
	m.HandleFunc("POST /v1/path-runs", func(w http.ResponseWriter, r *http.Request) {
		var run protocol.PathRun
		if err := localapi.Decode(r, &run); err != nil {
			s.invalid(w, r, "path.run.decode", err, "invalid path run JSON")
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), requestTimeout)
		defer cancel()
		if err := s.EnqueuePathRun(ctx, run, localapi.Actor(r.Context())); err != nil {
			s.sendError(w, r, err)
			return
		}
		localapi.JSON(w, 202, map[string]string{"id": run.ID})
	})
	// Reuse the same owner-authorized typed preview/submit and native
	// dependency resolution already used by Web and delegated access.
	m.HandleFunc("GET /v1/path-dependency", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), requestTimeout)
		defer cancel()
		q := r.URL.Query()
		d, err := s.ResolvePathDependency(ctx, q.Get("node"), q.Get("resource"))
		if err != nil {
			s.sendError(w, r, err)
			return
		}
		localapi.JSON(w, 200, d)
	})
	m.HandleFunc("POST /v1/path-runs/preview", func(w http.ResponseWriter, r *http.Request) {
		var run protocol.PathRun
		if err := localapi.Decode(r, &run); err != nil {
			s.invalid(w, r, "path.preview.decode", err, "invalid path run JSON")
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), requestTimeout)
		defer cancel()
		out, err := s.PreviewPathRun(ctx, run, localapi.Actor(ctx))
		if err != nil {
			s.sendError(w, r, err)
			return
		}
		localapi.JSON(w, 200, out)
	})
	m.HandleFunc("POST /v1/path-runs/submit", func(w http.ResponseWriter, r *http.Request) {
		var prepared PreparedPathRun
		if err := localapi.Decode(r, &prepared); err != nil {
			s.invalid(w, r, "path.submit.decode", err, "invalid prepared path JSON")
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), requestTimeout)
		defer cancel()
		if err := s.SubmitPreparedPathRun(ctx, prepared, localapi.Actor(ctx)); err != nil {
			s.sendError(w, r, err)
			return
		}
		localapi.JSON(w, 202, map[string]string{"id": prepared.Intent.ID})
	})
	m.HandleFunc("GET /v1/path-runs/{id}", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), requestTimeout)
		defer cancel()
		run, err := s.PathRun(ctx, r.PathValue("id"))
		if err != nil {
			s.sendError(w, r, err)
			return
		}
		localapi.JSON(w, 200, run)
	})
	m.HandleFunc("POST /v1/path-runs/{id}/cancel", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), requestTimeout)
		defer cancel()
		run, err := s.CancelPathRun(ctx, r.PathValue("id"))
		if err != nil {
			s.sendError(w, r, err)
			return
		}
		localapi.JSON(w, 200, run)
	})
	m.HandleFunc("POST /v1/jobs", func(w http.ResponseWriter, r *http.Request) {
		var c protocol.Command
		if e := localapi.Decode(r, &c); e != nil {
			s.invalid(w, r, "enqueue.decode", e, "invalid operation JSON")
			return
		}
		if e := s.Enqueue(r.Context(), c, localapi.Actor(r.Context())); e != nil {
			s.sendError(w, r, e, identityAttrs(c.Node, c.Resource.Key(), c.ID)...)
			return
		}
		localapi.JSON(w, 202, map[string]string{"id": c.ID})
	})
	m.HandleFunc("POST /v1/jobs/{id}/cancel-measurement", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), requestTimeout)
		defer cancel()
		job, err := s.CancelMeasurement(ctx, r.PathValue("id"))
		if err != nil {
			s.sendError(w, r, err, identityAttrs("", "", r.PathValue("id"))...)
			return
		}
		localapi.JSON(w, 200, job)
	})
	m.HandleFunc("GET /v1/jobs/{id}", func(w http.ResponseWriter, r *http.Request) {
		j, e := s.Job(r.Context(), r.PathValue("id"))
		if e != nil {
			s.sendError(w, r, e, identityAttrs("", "", r.PathValue("id"))...)
			return
		}
		localapi.JSON(w, 200, j)
	})
	m.HandleFunc("GET /v1/authority", func(w http.ResponseWriter, r *http.Request) {
		a, e := s.Authority(r.Context(), r.URL.Query().Get("node"), r.URL.Query().Get("resource"))
		if e != nil {
			s.sendError(w, r, e, identityAttrs(r.URL.Query().Get("node"), r.URL.Query().Get("resource"), "")...)
			return
		}
		localapi.JSON(w, 200, a)
	})
	// Owner-only local history; never install these routes on Remote.
	// Reuse the request budget for read-only optional database work.
	m.HandleFunc("GET /v1/nodes/{node}/telemetry/history", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), requestTimeout)
		defer cancel()
		if r.URL.Query().Has("rollup") {
			hourly, err := s.monitoringHistory(ctx, r.PathValue("node"), r.URL.RawQuery)
			s.sendHistoryPage(w, r, hourly, err)
			return
		}
		page, err := s.historyPage(ctx, r.PathValue("node"), r.URL.RawQuery)
		s.sendHistoryPage(w, r, page, err)
	})
	m.HandleFunc("GET /v1/nodes/{node}/telemetry/streams", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), requestTimeout)
		defer cancel()
		page, err := s.streamPage(ctx, r.PathValue("node"), r.URL.RawQuery)
		s.sendHistoryPage(w, r, page, err)
	})
	// Experimental machine consumer on the existing owner-only Unix
	// socket. No Remote route, new privilege, persisted probe or UI.
	m.HandleFunc("POST /v1/monitoring/backhaul", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), requestTimeout)
		defer cancel()
		r = r.WithContext(ctx)
		var v struct {
			Query   BackhaulMonitoringQuery        `json:"query"`
			Capture *evidence.PairedServiceCapture `json:"capture,omitempty"`
		}
		if err := localapi.Decode(r, &v); err != nil {
			s.invalid(w, r, "service_monitor.decode", err, "invalid monitoring request")
			return
		}
		report, err := s.ReadBackhaulMonitoring(ctx, v.Query, v.Capture)
		if err != nil {
			if diagnostic.Describe(err).Class == "validation" {
				s.failure(w, r, http.StatusBadRequest, err, errors.New("invalid monitoring scope or freshness policy"))
				return
			}
			s.failure(w, r, http.StatusUnprocessableEntity, err, errors.New("monitoring read incomplete; inspect Controller diagnostics"))
			return
		}
		localapi.JSON(w, http.StatusOK, report)
	})
	return m
}
func (s *Store) Remote(requestTimeout time.Duration) http.Handler {
	return s.RemoteWithRenewal(requestTimeout, nil)
}

func (s *Store) RemoteWithRenewal(requestTimeout time.Duration, issuer *ClientIssuer) http.Handler {
	m := http.NewServeMux()
	s.registerCredentialRemote(m, requestTimeout, issuer)
	cert := func(r *http.Request) string {
		if leaf := verifiedClient(r, nil); leaf != nil {
			return protocol.Digest(leaf.Raw)
		}
		return ""
	}
	auth := func(w http.ResponseWriter, r *http.Request) (string, bool) {
		if cert(r) == "" {
			s.sendError(w, r, diagnostic.Known("authenticate.verify_certificate", "denied", ErrDenied))
			return "", false
		}
		n, e := s.Authenticate(r.Context(), cert(r))
		if e != nil {
			s.sendError(w, r, e)
			return "", false
		}
		return n, true
	}
	m.HandleFunc("POST /v1/join", func(w http.ResponseWriter, r *http.Request) {
		if cert(r) == "" {
			s.sendError(w, r, diagnostic.Known("join.verify_certificate", "denied", ErrDenied))
			return
		}
		var j protocol.Join
		if e := localapi.Decode(r, &j); e != nil {
			s.invalid(w, r, "join.decode", e, "invalid join")
			return
		}
		v, e := s.Join(r.Context(), cert(r), j)
		if e != nil {
			s.sendError(w, r, e, identityAttrs(j.Node, "", "")...)
			return
		}
		v.CredentialRenewal = issuer.managed(r, v.Node)
		localapi.JSON(w, 200, v)
	})
	m.HandleFunc("GET /v1/session", func(w http.ResponseWriter, r *http.Request) {
		if n, ok := auth(w, r); ok {
			localapi.JSON(w, 200, protocol.JoinResult{CredentialRenewal: issuer.managed(r, n), Version: protocol.Version, Node: n, Epoch: s.epoch, WriterGeneration: s.writerGeneration, ProbeControl: true, ProbeCatalog: true, LinkDiagnosis: true, PathWorkload: true, PathService: true, PathSTLNativeReport: true, NativeRepair: true, RouteTransition: true, RouteCancellation: true, RouteRecovery: true, TypedRouteAttachment: true, ResourceFeatures: protocol.ResourceFeatures(), AgentRuntime: true, TelemetryRuntime: true, TelemetryChanges: true, ManagementPaths: true, ManagementChanges: true, AgentUpdate: true, AgentUpdateResolution: true, ProtectedHandoff: true})
		}
	})
	s.registerHandoffRemote(m, requestTimeout, auth)
	m.HandleFunc("POST /v1/agent-updates/exchange", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), requestTimeout)
		defer cancel()
		r = r.WithContext(ctx)
		n, ok := auth(w, r)
		if !ok {
			return
		}
		var v protocol.AgentUpdateExchange
		if err := localapi.Decode(r, &v); err != nil {
			s.invalid(w, r, "agent_update.exchange_decode", err, "invalid Agent update exchange", identityAttrs(n, "", "")...)
			return
		}
		out, err := s.ExchangeAgentUpdate(ctx, n, v)
		if err != nil {
			s.sendError(w, r, err, identityAttrs(n, "", "")...)
			return
		}
		localapi.JSON(w, 200, out)
	})
	m.HandleFunc("POST /v1/poll", func(w http.ResponseWriter, r *http.Request) {
		n, ok := auth(w, r)
		if !ok {
			return
		}
		var report protocol.PollRequest
		if e := localapi.Decode(r, &report); e != nil {
			s.invalid(w, r, "poll.decode", e, "invalid poll report", identityAttrs(n, "", "")...)
			return
		}
		p, e := s.Poll(r.Context(), n, report)
		if e != nil {
			s.sendError(w, r, e, identityAttrs(n, "", "")...)
			return
		}
		localapi.JSON(w, 200, p)
	})
	m.HandleFunc("POST /v1/probe-catalog", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), requestTimeout)
		defer cancel()
		r = r.WithContext(ctx)
		n, ok := auth(w, r)
		if !ok {
			return
		}
		var publication protocol.ProbeCatalogPublication
		if err := localapi.Decode(r, &publication); err != nil {
			s.invalid(w, r, "probe_catalog.decode", err, "invalid probe catalog", identityAttrs(n, "", "")...)
			return
		}
		digest, err := s.AcceptProbeCatalog(ctx, n, publication)
		if err != nil {
			s.sendError(w, r, err, identityAttrs(n, "", "")...)
			return
		}
		localapi.JSON(w, 200, map[string]string{"digest": digest})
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
		attrs := identityAttrs(n, "", "")
		if err := localapi.Decode(r, &publication); err != nil {
			s.invalid(w, r, "telemetry.decode", err, "invalid telemetry publication", attrs...)
			return
		}
		if protocol.ValidID(publication.Stream) {
			attrs = append(attrs, "stream", publication.Stream, "sequence", publication.Sequence)
		}
		ack, err := s.AcceptTelemetry(r.Context(), n, publication)
		if errors.Is(err, ErrTelemetryConflict) {
			s.failure(w, r, http.StatusConflict, diagnostic.Known("telemetry.reconcile", "conflict", err), err, attrs...)
			return
		}
		if err != nil {
			if errors.Is(err, ErrDenied) {
				s.sendError(w, r, err, attrs...)
				return
			}
			s.failure(w, r, http.StatusUnprocessableEntity, err, errors.New("telemetry not admitted; retry or inspect stream and storage diagnostics"), attrs...)
			return
		}
		localapi.JSON(w, http.StatusOK, ack)
	})
	receiptDecodeError := func(w http.ResponseWriter, r *http.Request, node, stage, kind string, err error) {
		var envelope *http.MaxBytesError
		if errors.As(err, &envelope) {
			s.failure(w, r, http.StatusRequestEntityTooLarge, diagnostic.Wrap(stage, err), errors.New(kind+" exceeds configured request envelope"), identityAttrs(node, "", "")...)
			return
		}
		s.invalid(w, r, stage, err, "invalid "+kind, identityAttrs(node, "", "")...)
	}
	m.HandleFunc("POST /v1/receipt", func(w http.ResponseWriter, r *http.Request) {
		n, ok := auth(w, r)
		if !ok {
			return
		}
		var v protocol.Receipt
		if e := localapi.Decode(r, &v); e != nil {
			receiptDecodeError(w, r, n, "receipt.decode", "receipt", e)
			return
		}
		if e := s.AcceptReceipt(r.Context(), n, v); e != nil {
			s.sendError(w, r, e, identityAttrs(n, v.Resource, v.ID)...)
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
			receiptDecodeError(w, r, n, "local_evidence.decode", "local evidence", e)
			return
		}
		if e := s.AcceptLocal(r.Context(), n, v); e != nil {
			s.sendError(w, r, e, identityAttrs(n, v.Command.Resource.Key(), v.Command.ID)...)
			return
		}
		localapi.JSON(w, 200, map[string]bool{"accepted": true})
	})
	return m
}
