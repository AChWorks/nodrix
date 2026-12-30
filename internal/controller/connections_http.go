package controller

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/localapi"
	"github.com/jackc/pgx/v5"
)

// This is a local application surface with the existing Unix owner
// predicate. No new delegated grant or public API/MCP contract.
func (s *Store) registerConnectionOperations(m *http.ServeMux, timeout time.Duration, owner func(uint32) bool) {
	handle := func(pattern string, f func(context.Context, *http.Request, string) (any, error)) {
		m.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			ctx, cancel := context.WithTimeout(r.Context(), timeout)
			defer cancel()
			actor, err := localCreationActor(ctx, owner)
			if err != nil {
				s.sendError(w, r, err)
				return
			}
			v, err := f(ctx, r, actor)
			if errors.Is(err, pgx.ErrNoRows) {
				s.failure(w, r, http.StatusNotFound, err, errors.New("unknown selected record"))
				return
			}
			if errors.Is(err, ErrBrowseQuery) {
				s.failure(w, r, http.StatusBadRequest, diagnostic.Known("connection.query", "validation", err), ErrBrowseQuery)
				return
			}
			if err != nil {
				s.sendError(w, r, err)
				return
			}
			localapi.JSON(w, http.StatusOK, v)
		})
	}
	handle("GET /v1/connections", func(ctx context.Context, r *http.Request, _ string) (any, error) {
		q, err := ParseBrowseQuery("connections", r.URL.RawQuery)
		if err != nil {
			return nil, err
		}
		return s.ListConnections(ctx, q)
	})
	handle("GET /v1/automatic-checks", func(ctx context.Context, r *http.Request, _ string) (any, error) {
		if r.URL.RawQuery != "" {
			return nil, ErrBrowseQuery
		}
		return s.ReadAutomaticChecks(ctx)
	})
	handle("POST /v1/automatic-checks", func(ctx context.Context, r *http.Request, actor string) (any, error) {
		var v AutomaticChange
		if err := localapi.Decode(r, &v); err != nil {
			return nil, catalogInvalid("automatic_checks")
		}
		return s.SetAutomaticChecks(ctx, v, actor)
	})
	handle("POST /v1/connections/external-check", func(ctx context.Context, r *http.Request, actor string) (any, error) {
		var v ExternalCheck
		if err := localapi.Decode(r, &v); err != nil {
			return nil, catalogInvalid("external_check")
		}
		return s.RunExternalCheck(ctx, v, actor)
	})
	handle("POST /v1/connections/save", func(ctx context.Context, r *http.Request, actor string) (any, error) {
		var v ConnectionChange
		if err := localapi.Decode(r, &v); err != nil {
			return nil, diagnostic.Known("connection.decode", "validation", errors.New("invalid connection edit"))
		}
		return s.SaveConnection(ctx, v, actor)
	})
	handle("POST /v1/connections/suggest", func(ctx context.Context, r *http.Request, _ string) (any, error) {
		var v ConnectionSuggestionSelection
		if err := localapi.Decode(r, &v); err != nil {
			return nil, diagnostic.Known("connection.suggest.decode", "validation", errors.New("invalid connection suggestion selection"))
		}
		return s.SuggestConnection(ctx, v)
	})
	handle("POST /v1/connections/detail", func(ctx context.Context, r *http.Request, _ string) (any, error) {
		var v ConnectionSelection
		if err := localapi.Decode(r, &v); err != nil {
			return nil, diagnostic.Known("connection.detail.decode", "validation", errors.New("invalid connection selection"))
		}
		return s.ReadConnectionDetail(ctx, v)
	})
	handle("POST /v1/connections/delete-preview", func(ctx context.Context, r *http.Request, actor string) (any, error) {
		var v ConnectionRetirementSelection
		if err := localapi.Decode(r, &v); err != nil {
			return nil, catalogInvalid("connection.delete")
		}
		return s.previewConnectionDelete(ctx, v, actor)
	})
	handle("POST /v1/connections/delete-confirm", func(ctx context.Context, r *http.Request, actor string) (any, error) {
		var v ConnectionDeleteReview
		if err := localapi.Decode(r, &v); err != nil {
			return nil, catalogInvalid("connection.delete")
		}
		return s.confirmConnectionDelete(ctx, v, actor)
	})
	handle("POST /v1/connections/retirement-preview", func(ctx context.Context, r *http.Request, actor string) (any, error) {
		var v ConnectionRetirementSelection
		if err := localapi.Decode(r, &v); err != nil {
			return nil, catalogInvalid("connection.retirement")
		}
		return s.previewConnectionRetirement(ctx, v, actor)
	})
	handle("POST /v1/connections/retirement-confirm", func(ctx context.Context, r *http.Request, actor string) (any, error) {
		var v ConnectionRetirementRecord
		if err := localapi.Decode(r, &v); err != nil {
			return nil, catalogInvalid("connection.retirement")
		}
		return s.confirmConnectionRetirement(ctx, v.Review, v.Mode, actor)
	})
	handle("POST /v1/configuration/preview", func(ctx context.Context, r *http.Request, actor string) (any, error) {
		var v NativeConfigurationPreview
		if err := localapi.Decode(r, &v); err != nil {
			return nil, diagnostic.Known("configuration.decode", "validation", errors.New("invalid configuration selection"))
		}
		return s.PreviewNativeConfiguration(ctx, v, actor)
	})
	handle("POST /v1/instance-lifecycle/preview", func(ctx context.Context, r *http.Request, actor string) (any, error) {
		var v InstanceLifecyclePreview
		if err := localapi.Decode(r, &v); err != nil {
			return nil, diagnostic.Known("lifecycle.decode", "validation", errors.New("invalid lifecycle selection"))
		}
		return s.PreviewInstanceLifecycle(ctx, v, actor)
	})
}
