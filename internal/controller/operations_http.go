package controller

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/localapi"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

func (s *Store) registerOperationalReads(m *http.ServeMux, timeout time.Duration) {
	m.HandleFunc("POST /v1/route-plans", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), timeout)
		defer cancel()
		var p RoutePlan
		if err := localapi.Decode(r, &p); err != nil {
			s.invalid(w, r, "route.plan.decode", err, "invalid route plan")
			return
		}
		if err := s.PrepareRoutePlan(ctx, p, localapi.Actor(r.Context())); err != nil {
			s.sendError(w, r, err)
			return
		}
		localapi.JSON(w, http.StatusAccepted, map[string]string{"id": p.ID})
	})
	m.HandleFunc("GET /v1/route-plans/{id}", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), timeout)
		defer cancel()
		q := r.URL.Query()
		if len(q) > 1 || len(q) == 1 && (len(q["run_id"]) != 1 || !protocol.ValidID(q.Get("run_id"))) {
			s.invalid(w, r, "route.plan.query", errors.New("select an exact optional run_id"), "invalid route plan query")
			return
		}
		v, err := s.ReadRoutePlan(ctx, r.PathValue("id"), q.Get("run_id"))
		if err != nil {
			s.sendError(w, r, err)
			return
		}
		localapi.JSON(w, http.StatusOK, v)
	})
	m.HandleFunc("POST /v1/route-plans/submit", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), timeout)
		defer cancel()
		var in RoutePlanSubmission
		if err := localapi.Decode(r, &in); err != nil {
			s.invalid(w, r, "route.plan.submit.decode", err, "invalid route plan submission")
			return
		}
		if err := s.SubmitRoutePlan(ctx, in, localapi.Actor(r.Context())); err != nil {
			s.sendError(w, r, err)
			return
		}
		localapi.JSON(w, http.StatusAccepted, map[string]string{"id": in.ID})
	})

	m.HandleFunc("POST /v1/route-plans/{id}/cancel", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), timeout)
		defer cancel()
		v, err := s.CancelRoutePlan(ctx, r.PathValue("id"), localapi.Actor(r.Context()))
		if err != nil {
			s.sendError(w, r, err)
			return
		}
		localapi.JSON(w, http.StatusOK, v)
	})

	// Owner-local advisory inventory, not a delegated or native change API.
	m.HandleFunc("GET /v1/nodes/{node}/address-review", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), timeout)
		defer cancel()
		q, err := ParseAddressReviewQuery(r.PathValue("node"), r.URL.RawQuery)
		if err == nil {
			var page AddressReviewPage
			page, err = s.ReviewAddressReferences(ctx, q)
			if err == nil {
				localapi.JSON(w, http.StatusOK, page)
				return
			}
		}
		if errors.Is(err, ErrBrowseQuery) {
			s.failure(w, r, http.StatusBadRequest, diagnostic.Known("address_review.query", "validation", err), errors.New("select a host/IP address, optional replacement, and matching continuation"))
			return
		}
		s.sendError(w, r, err)
	})
	for _, x := range []struct {
		path, kind string
		read       func(context.Context, BrowseQuery) (any, error)
	}{
		{"/v1/services", "services", func(ctx context.Context, q BrowseQuery) (any, error) { return s.ListServices(ctx, q) }},
		{"/v1/nodes", "nodes", func(ctx context.Context, q BrowseQuery) (any, error) { return s.ListNodes(ctx, q) }},
		{"/v1/resources", "resources", func(ctx context.Context, q BrowseQuery) (any, error) { return s.ListResources(ctx, q) }},
		{"/v1/connection-credential-references", "resources", func(ctx context.Context, q BrowseQuery) (any, error) {
			return s.ListConnectionCredentialReferences(ctx, q)
		}},
		{"/v1/jobs", "jobs", func(ctx context.Context, q BrowseQuery) (any, error) { return s.ListJobs(ctx, q) }},
	} {
		m.HandleFunc("GET "+x.path, func(w http.ResponseWriter, r *http.Request) {
			ctx, cancel := context.WithTimeout(r.Context(), timeout)
			defer cancel()
			q, err := ParseBrowseQuery(x.kind, r.URL.RawQuery)
			if err == nil {
				var page any
				page, err = x.read(ctx, q)
				if err == nil {
					localapi.JSON(w, http.StatusOK, page)
					return
				}
			}
			if errors.Is(err, ErrBrowseQuery) {
				s.failure(w, r, http.StatusBadRequest, diagnostic.Known("operations.query", "validation", err), ErrBrowseQuery)
				return
			}
			s.sendError(w, r, err)
		})
	}
	for _, action := range []string{"preview", "submit"} {
		m.HandleFunc("POST /v1/operations/"+action, func(w http.ResponseWriter, r *http.Request) {
			ctx, cancel := context.WithTimeout(r.Context(), timeout)
			defer cancel()
			var c protocol.Command
			if err := localapi.Decode(r, &c); err != nil {
				s.invalid(w, r, "operations.decode", err, "invalid operation JSON")
				return
			}
			if action == "preview" {
				prepared, err := s.PreviewOperation(ctx, c, localapi.Actor(r.Context()))
				if err != nil {
					s.sendError(w, r, err, identityAttrs(c.Node, c.Resource.Key(), c.ID)...)
					return
				}
				localapi.JSON(w, http.StatusOK, prepared)
				return
			}
			if err := s.SubmitPrepared(ctx, c, localapi.Actor(r.Context())); err != nil {
				s.sendError(w, r, err, identityAttrs(c.Node, c.Resource.Key(), c.ID)...)
				return
			}
			localapi.JSON(w, http.StatusAccepted, map[string]string{"id": c.ID})
		})
	}
	m.HandleFunc("POST /v1/resources/inspect", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), timeout)
		defer cancel()
		var v InspectSelection
		if err := localapi.Decode(r, &v); err != nil {
			s.invalid(w, r, "operations.inspect.decode", err, "invalid inspection selection")
			return
		}
		if err := s.QueueResourceInspection(ctx, v, localapi.Actor(r.Context())); err != nil {
			s.sendError(w, r, err, identityAttrs(v.Node, v.Resource, v.ID)...)
			return
		}
		localapi.JSON(w, http.StatusAccepted, map[string]string{"id": v.ID})
	})
	m.HandleFunc("GET /v1/nodes/{node}/telemetry/capacity", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), timeout)
		defer cancel()
		page, err := s.ListCapacityObservations(ctx, r.PathValue("node"), r.URL.RawQuery)
		s.sendHistoryPage(w, r, page, err)
	})
	m.HandleFunc("GET /v1/nodes/{node}/capabilities", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), timeout)
		defer cancel()
		policy, err := s.ParseDiscoveryPolicy(r.URL.RawQuery)
		var result NodeDiscovery
		if err == nil {
			result, err = s.ReadNodeDiscovery(ctx, r.PathValue("node"), policy)
		}
		s.sendHistoryPage(w, r, result, err)
	})
	m.HandleFunc("GET /v1/monitoring/probes", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), timeout)
		defer cancel()
		q, err := s.ParseProbeQuery(r.URL.RawQuery)
		var result ProbePage
		if err == nil {
			result, err = s.ListProbes(ctx, q)
		}
		s.sendHistoryPage(w, r, result, err)
	})
	m.HandleFunc("GET /v1/nodes/{node}/probes/{id}", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), timeout)
		defer cancel()
		policy, err := s.ParseDiscoveryPolicy(r.URL.RawQuery)
		var result ProbeReport
		if err == nil {
			result, err = s.ReadProbe(ctx, r.PathValue("node"), r.PathValue("id"), policy)
		}
		s.sendHistoryPage(w, r, result, err)
	})
	m.HandleFunc("GET /v1/nodes/{node}/probes/{id}/health", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), timeout)
		defer cancel()
		policy, err := s.ParseDiscoveryPolicy(r.URL.RawQuery)
		var result ConfiguredProbeHealth
		if err == nil {
			result, err = s.ReadConfiguredProbeHealth(ctx, r.PathValue("node"), r.PathValue("id"), policy)
		}
		s.sendHistoryPage(w, r, result, err)
	})
	m.HandleFunc("POST /v1/monitoring/probe-health-set", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), timeout)
		defer cancel()
		var q ProbeHealthSetQuery
		if err := localapi.Decode(r, &q); err != nil {
			s.invalid(w, r, "probe_health_set.decode", err, "invalid selected probe health query")
			return
		}
		result, err := s.ReadProbeHealthSet(ctx, q)
		s.sendHistoryPage(w, r, result, err)
	})
	m.HandleFunc("GET /v1/monitoring/incidents", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), timeout)
		defer cancel()
		q, err := ParseIncidentBrowseQuery(r.URL.RawQuery)
		var page BrowsePage[IncidentDomainReport]
		if err == nil {
			page, err = s.ListIncidentDomains(ctx, q)
		}
		s.sendHistoryPage(w, r, page, err)
	})
	m.HandleFunc("GET /v1/monitoring/incident-transitions", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), timeout)
		defer cancel()
		q, err := ParseIncidentTimelineQuery(r.URL.RawQuery)
		var page IncidentTimeline
		if err == nil {
			page, err = s.ReadIncidentTimeline(ctx, q)
		}
		if errors.Is(err, pgx.ErrNoRows) {
			s.failure(w, r, http.StatusNotFound, err, errors.New("unknown incident scope"))
			return
		}
		s.sendHistoryPage(w, r, page, err)
	})
	m.HandleFunc("POST /v1/monitoring/probe-health/evaluate", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), timeout)
		defer cancel()
		var p ProbeHealthPolicy
		if err := localapi.Decode(r, &p); err != nil {
			s.invalid(w, r, "probe_policy.decode", err, "invalid sampled health policy")
			return
		}
		result, err := s.EvaluateProbeHealthPolicy(ctx, p)
		s.sendHistoryPage(w, r, result, err)
	})
	m.HandleFunc("POST /v1/monitoring/incidents/reconcile", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), timeout)
		defer cancel()
		var q IncidentEvaluationRequest
		if err := localapi.Decode(r, &q); err != nil {
			s.invalid(w, r, "incident.evaluate.decode", err, "invalid incident evaluation")
			return
		}
		result, err := s.EvaluateIncident(ctx, q)
		s.sendHistoryPage(w, r, incidentEvaluationResult(result), err)
	})
	m.HandleFunc("POST /v1/monitoring/frp-registration", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), timeout)
		defer cancel()
		var q FRPRegistrationQuery
		if err := localapi.Decode(r, &q); err != nil {
			s.invalid(w, r, "frp_registration.decode", err, "invalid FRP registration selection")
			return
		}
		result, err := s.ReadFRPRegistration(ctx, q)
		s.sendHistoryPage(w, r, result, err)
	})
	m.HandleFunc("POST /v1/monitoring/diagnosis", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), timeout)
		defer cancel()
		var q DoctorQuery
		if err := localapi.Decode(r, &q); err != nil {
			s.invalid(w, r, "doctor.decode", err, "invalid diagnosis selection")
			return
		}
		result, err := s.ReadDoctor(ctx, q)
		s.sendHistoryPage(w, r, result, err)
	})
	m.HandleFunc("GET /v1/overview", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), timeout)
		defer cancel()
		v, err := s.ReadOperationalOverview(ctx)
		if err != nil {
			s.sendError(w, r, err)
			return
		}
		localapi.JSON(w, http.StatusOK, v)
	})
}
