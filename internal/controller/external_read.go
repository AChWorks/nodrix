package controller

import (
	"context"
	"errors"
	"time"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/jackc/pgx/v5"
)

// Only the selected writer and exact path revision can display a run. Order
// by admission, so a slow old response never overwrites a newer selection.
func (s *Store) fillExternal(ctx context.Context, tx pgx.Tx, at time.Time, policy DiscoveryPolicy, rows []ConnectionSummary, visible []int, request string) error {
	if len(visible) == 0 {
		return nil
	}
	var kinds, ids []string
	var revisions []int64
	for _, i := range visible {
		r := rows[i]
		kinds = append(kinds, r.Kind)
		ids = append(ids, r.ID)
		revisions = append(revisions, r.Revision)
	}
	result, err := tx.Query(ctx, `SELECT q.ord,c.request_id,c.provider,c.method,c.address,c.port,c.started_at,
 coalesce(c.completed_at,'0001-01-01 UTC'),coalesce(c.measurement,'{}'::jsonb)
 FROM unnest($1::text[],$2::text[],$3::bigint[]) WITH ORDINALITY q(k,id,rev,ord)
 CROSS JOIN LATERAL (SELECT request_id,provider,method,address,port,started_at,completed_at,measurement
 FROM external_checks WHERE writer_generation=$4 AND kind=q.k AND connection_id=q.id AND revision=q.rev
 AND ($5='' OR request_id=$5) ORDER BY ordinal DESC LIMIT 1) c
 WHERE EXISTS (SELECT 1 FROM controller_identity WHERE singleton AND writer_generation=$4)`, kinds, ids, revisions, s.writerGeneration, request)
	if err != nil {
		return diagnostic.Wrap("external_health.query", err)
	}
	defer result.Close()
	for result.Next() {
		var ord int
		var r ExternalReport
		if err = result.Scan(&ord, &r.RequestID, &r.Provider, &r.Method, &r.Address, &r.Port, &r.StartedAt, &r.CompletedAt, &r.ExternalMeasurement); err != nil {
			return diagnostic.Wrap("external_health.scan", err)
		}
		row := &rows[visible[ord-1]]
		r.Kind, r.ID, r.Revision = row.Kind, row.ID, row.Revision
		r.assessWithin(at, policy.ReceiptMaxAge, s.externalTimeout())
		row.External = &r
		if row.Health == nil {
			row.Health = newConnectionHealth()
		}
		row.Health.Public = r.Signal
	}
	return result.Err()
}

type externalSelection struct {
	Kind      string `json:"kind"`
	ID        string `json:"id"`
	Revision  int64  `json:"revision"`
	RequestID string `json:"request_id,omitempty"`
}

func (s *Store) registerExternalAccess(reg accessRegistry) error {
	return errors.Join(
		addAccess(reg, "automatic_checks", "Read Controller-wide scheduled public checks, target inventory and regional observations. No submission.", "controller", false,
			func(ctx context.Context, p accessPrincipal, _ accessEmpty) (AutomaticOverview, error) {
				if err := p.require("automatic_checks", "*", "*", ""); err != nil {
					return AutomaticOverview{}, err
				}
				return s.ReadAutomaticChecks(ctx)
			}),
		addAccess(reg, "automatic_checks_save", "Change the Controller-wide public checking policy. Enabling discloses present and future public targets to Check-Host. Use the current writer and revision.", "controller", true,
			func(ctx context.Context, p accessPrincipal, v AutomaticChange) (AutomaticPolicy, error) {
				if err := p.require("automatic_checks_save", "*", "*", ""); err != nil {
					return AutomaticPolicy{}, err
				}
				return s.setAutomaticChecks(ctx, v, p.actor(), &p)
			}),
		addAccess(reg, "external_check", "Explicitly submit one public IP to Check-Host. Requires confirm_public, exact current path revision, writer_generation and fresh 32-hex request_id. Reuse the same request for replay. Use ping or tcp with port.", "external_check and connection_detail over every participant. Observations require external_health", true,
			func(ctx context.Context, p accessPrincipal, v ExternalCheck) (ExternalReport, error) {
				return s.runExternalCheck(ctx, v, p.actor(), &p)
			}),
		addAccess(reg, "external_health", "Read the latest independent public observation or a selected check receipt for the current path revision. Does not submit a check.", "external_health and connection_detail over every participant", false,
			func(ctx context.Context, p accessPrincipal, v externalSelection) (*ExternalReport, error) {
				if v.RequestID != "" && !diagnostic.ValidRequestID(v.RequestID) {
					return nil, accessInvalid()
				}
				tx, at, err := beginBrowse(ctx, s)
				if err != nil {
					return nil, err
				}
				defer tx.Rollback(ctx)
				d, m, err := s.connectionFrom(ctx, tx, ConnectionSelection{Kind: v.Kind, ID: v.ID})
				if err != nil {
					return nil, p.recordError("external_health", err)
				}
				scope := connectionReadScope(d, m)
				if p.requirePairs("connection_detail", "", scope) != nil || p.requirePairs("external_health", "", scope) != nil {
					return nil, accessDenied()
				}
				if d.Retired || v.Revision != d.CurrentRevision {
					return nil, catalogConflict("external_health")
				}
				rows := []ConnectionSummary{d.ConnectionSummary}
				if err = s.fillExternal(ctx, tx, at, DefaultDiscoveryPolicy(), rows, []int{0}, v.RequestID); err != nil {
					return nil, err
				}
				return rows[0].External, tx.Commit(ctx)
			}))
}
