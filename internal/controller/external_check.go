package controller

import (
	"context"
	"errors"
	"net/netip"
	"time"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

// There is deliberately no native configuration, hostname or credential in
// the provider interface. The path is an operator-declared context only.
type externalObserver interface {
	Measure(context.Context, string, netip.Addr, uint16) evidence.ExternalMeasurement
}

type ExternalCheck struct {
	Kind             string `json:"kind"`
	ID               string `json:"id"`
	Revision         int64  `json:"revision"`
	WriterGeneration string `json:"writer_generation"`
	RequestID        string `json:"request_id"`
	Provider         string `json:"provider"`
	Method           string `json:"method"`
	Address          string `json:"address"`
	Port             uint16 `json:"port,omitempty"`
	ConfirmPublic    bool   `json:"confirm_public"`
}

type ExternalReport struct {
	Kind        string    `json:"kind"`
	ID          string    `json:"id"`
	Revision    int64     `json:"revision"`
	RequestID   string    `json:"request_id"`
	Provider    string    `json:"provider"`
	Method      string    `json:"method"`
	Address     string    `json:"address"`
	Port        uint16    `json:"port,omitempty"`
	StartedAt   time.Time `json:"started_at"`
	CompletedAt time.Time `json:"completed_at,omitzero"`
	Freshness   string    `json:"freshness"`
	Signal      string    `json:"signal"`
	Iran        string    `json:"iran"`
	Other       string    `json:"other"`
	evidence.ExternalMeasurement
}

func publicEndpoint(method, address string, port uint16) (netip.Addr, bool) {
	ip, err := netip.ParseAddr(address)
	return ip, err == nil && evidence.PublicProbeAddress(ip) &&
		(method == "ping" && port == 0 || method == "tcp" && port != 0)
}

func (v ExternalCheck) target(provider string) (netip.Addr, error) {
	ip, ok := publicEndpoint(v.Method, v.Address, v.Port)
	if !ok || !v.ConfirmPublic || provider == "" || v.Provider != provider ||
		!diagnostic.ValidRequestID(v.RequestID) || !protocol.ValidID(v.ID) ||
		!validConnectionKind(v.Kind) || v.Revision < 1 {
		return netip.Addr{}, catalogInvalid("external_check")
	}
	return ip, nil
}

// A fresh response only answers the selected method at the specified public
// endpoint. Never merge a private check, a different port or an older run.
func (r *ExternalReport) assess(at time.Time, age time.Duration) {
	r.assessWithin(at, age, externalBudget)
}
func (r *ExternalReport) assessWithin(at time.Time, age, timeout time.Duration) {
	r.Signal, r.Iran, r.Other = "unmeasured", "unmeasured", "unmeasured"
	r.Freshness = "unknown"
	if r.CompletedAt.IsZero() {
		r.State = "running"
		if at.Sub(r.StartedAt) > timeout {
			r.State = "interrupted"
		}
	} else if !r.CompletedAt.Before(r.StartedAt) && !at.Before(r.CompletedAt) {
		r.Freshness = "recent"
		if at.Sub(r.StartedAt) > age {
			r.Freshness = "stale"
		}
	}
	for _, o := range r.Observations {
		region := &r.Other
		if o.Location.Country == "ir" {
			region = &r.Iran
		}
		signal := o.Outcome
		if r.Freshness == "stale" {
			signal = "stale"
		} else if r.Freshness != "recent" {
			signal = "unknown"
		}
		mergeCheckSignal(region, signal)
		mergeCheckSignal(&r.Signal, signal)
	}
	if r.Signal == "unmeasured" {
		r.Signal = "unknown"
	}
}

// The Controller budget bounds an unfinished reservation after a crash.
// IO runs once per committed request, outside the management pool.
const externalBudget = 15 * time.Second

func (s *Store) RunExternalCheck(ctx context.Context, v ExternalCheck, actor string) (ExternalReport, error) {
	return s.runExternalCheck(ctx, v, actor, nil)
}

func (s *Store) runExternalCheck(ctx context.Context, v ExternalCheck, actor string, p *accessPrincipal) (ExternalReport, error) {
	source := s.publicSource
	ip, err := v.target(source.id)
	if err != nil || actor == "" {
		return ExternalReport{}, catalogInvalid("external_check")
	}
	v.Address = ip.String()
	digest, err := catalogDigest(v, actor)
	if err != nil {
		return ExternalReport{}, err
	}
	var out ExternalReport
	var start bool
	disclose := p == nil
	err = s.catalogWrite(ctx, "connection", v.ID, v.WriterGeneration, func(tx pgx.Tx) error {
		d, members, _, e := s.loadConnection(ctx, tx, ConnectionSelection{Kind: v.Kind, ID: v.ID})
		if e != nil {
			if p != nil && errors.Is(e, pgx.ErrNoRows) {
				return accessDenied()
			}
			return e
		}
		if p != nil {
			scope := connectionReadScope(d, members)
			disclose = p.requirePairs("external_health", "", scope) == nil
			if p.requirePairs("external_check", "", scope) != nil || p.requirePairs("connection_detail", "", scope) != nil {
				return accessDenied()
			}
			if e := s.checkPublicCaller(ctx, tx, p); e != nil {
				return e
			}
		}
		if d.Retired || d.CurrentRevision != v.Revision {
			return catalogConflict("external_check")
		}
		row, e := tx.Exec(ctx, `INSERT INTO external_checks
 (writer_generation,request_id,kind,connection_id,revision,actor,change_sha256,provider,method,address,port)
 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)
 ON CONFLICT(writer_generation,request_id) DO NOTHING`, v.WriterGeneration, v.RequestID, v.Kind, v.ID, v.Revision, actor, digest, v.Provider, v.Method, v.Address, v.Port)
		if e != nil {
			return e
		}
		start = row.RowsAffected() == 1
		var saved string
		var at time.Time
		e = tx.QueryRow(ctx, `SELECT change_sha256, started_at,coalesce(completed_at,'0001-01-01 UTC'),
 coalesce(measurement,'{}'::jsonb),clock_timestamp() FROM external_checks
 WHERE writer_generation=$1 AND request_id=$2`, v.WriterGeneration, v.RequestID).Scan(&saved, &out.StartedAt, &out.CompletedAt, &out.ExternalMeasurement, &at)
		if e != nil {
			return e
		}
		if saved != digest {
			return catalogConflict("external_check")
		}
		out.Kind, out.ID, out.Revision, out.RequestID = v.Kind, v.ID, v.Revision, v.RequestID
		out.Provider, out.Method, out.Address, out.Port = v.Provider, v.Method, v.Address, v.Port
		out.assessWithin(at, DefaultDiscoveryPolicy().ReceiptMaxAge, s.externalTimeout())
		return nil
	})
	if err != nil {
		return ExternalReport{}, err
	}
	if !start {
		return out.receipt(disclose), nil
	}

	// A pending observer must not consume the entire API / MCP write
	// deadline. Leave time for the durable update and response serialization.
	budget := s.externalTimeout()
	if deadline, ok := ctx.Deadline(); ok {
		remaining := time.Until(deadline)
		budget = min(budget, remaining-min(remaining/5, 500*time.Millisecond))
	}
	call, cancel := context.WithTimeout(ctx, budget)
	result := source.observer.Measure(call, v.Method, ip, v.Port)
	cancel()
	// Retain the outcome of an admitted check even if the browser went away.
	save, stop := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer stop()
	var at time.Time
	err = s.db.QueryRow(save, `UPDATE external_checks SET completed_at=clock_timestamp(),measurement=$3
 WHERE writer_generation=$1 AND request_id=$2 AND completed_at IS NULL
 AND EXISTS(SELECT 1 FROM controller_identity WHERE singleton AND writer_generation=$1)
 RETURNING completed_at,clock_timestamp()`, v.WriterGeneration, v.RequestID, result).Scan(&out.CompletedAt, &at)
	if err != nil {
		return ExternalReport{}, diagnostic.Wrap("external_check.complete", err)
	}
	out.ExternalMeasurement = result
	out.assessWithin(at, DefaultDiscoveryPolicy().ReceiptMaxAge, s.externalTimeout())
	return out.receipt(disclose), nil
}

// Write authority does not confer the independent report read.
func (r ExternalReport) receipt(disclose bool) ExternalReport {
	if disclose {
		return r
	}
	return ExternalReport{Kind: r.Kind, ID: r.ID, Revision: r.Revision, RequestID: r.RequestID, StartedAt: r.StartedAt}
}

// Validate checks the explicit submission before any provider or database IO.
func (v ExternalCheck) Validate() error { _, err := v.target(CheckHostProvider); return err }

// Revalidate machine credentials after the catalog lock is acquired. A
// human-bound request is independently checked by catalogWrite at commit.
func (s *Store) checkPublicCaller(ctx context.Context, tx pgx.Tx, p *accessPrincipal) error {
	if p == nil || p.human != nil {
		return nil
	}
	current, e := scanAccess(tx.QueryRow(ctx, "SELECT "+accessColumns+" FROM api_clients WHERE id=$2 AND human_account_id IS NULL FOR SHARE", s.writerGeneration, p.ID))
	if e != nil && !errors.Is(e, pgx.ErrNoRows) {
		return e
	}
	if current.State != "active" || current.Revision != p.Revision || current.authorityGeneration != p.AuthorityGeneration || current.digest != p.credentialDigest {
		return accessDenied()
	}
	return nil
}
