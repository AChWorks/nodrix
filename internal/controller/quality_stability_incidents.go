package controller

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/jackc/pgx/v5"
)

// A currently open check-only alert can explain the reported issue.
// It never contributes to the incident counts or downtime of a path.
type QualityCheckAlert struct {
	PolicyID  string `json:"policy_id"`
	Revision  string `json:"revision"`
	DomainKey string `json:"domain_key"`
	State     string `json:"state"`
}

// QualityIncident describes a policy decision, not continuous packet loss.
// Seconds, when present, is the confirmed interval clipped to the window.
// Unresolved interruptions or still-open incidents have no known duration.
type QualityIncident struct {
	PolicyID   string     `json:"policy_id"`
	Revision   string     `json:"revision"`
	ID         string     `json:"id"`
	State      string     `json:"state"`
	OpenedAt   time.Time  `json:"opened_at"`
	ResolvedAt *time.Time `json:"resolved_at,omitempty"`
	Seconds    *float64   `json:"seconds,omitempty"`
	Partial    bool       `json:"partial"`
}

func (s *Store) qualityIncidents(ctx context.Context, tx pgx.Tx, out []QualityStability, from, until time.Time) error {
	type target struct {
		path      PathIncidentScope
		selection ProbeHealthSelection
	}
	checks := map[target]*QualityCheck{}
	var paths []PathIncidentScope
	var selections []ProbeHealthSelection
	byCheck := map[ProbeHealthSelection][]*QualityCheck{}
	for _, r := range out {
		path := PathIncidentScope{Kind: r.Kind, ID: r.ID, Revision: r.Revision}
		first := true
		for i := range r.Checks {
			c := &r.Checks[i]
			if c.HistoryAvailable && c.Check.Layer == "application" {
				if first {
					paths = append(paths, path)
					first = false
				}
				sel := ProbeHealthSelection{Node: c.Check.Node, ID: c.Check.ID, Origin: c.Origin, Revision: c.Revision}
				checks[target{path, sel}] = c
				if len(byCheck[sel]) == 0 {
					selections = append(selections, sel)
				}
				byCheck[sel] = append(byCheck[sel], c)
			}
		}
	}
	if len(paths) == 0 {
		return nil
	}
	rows, err := tx.Query(ctx, "SELECT "+incidentDomainFields+incidentDomainJoin+`
 WHERE p.definition->>'Epoch'=$1 AND (
 p.definition->'ProbeHealth'->'connection' IN (SELECT value FROM jsonb_array_elements($2::jsonb))
 OR (p.definition->'ProbeHealth'->'connection' IS NULL
 AND p.definition->'ProbeHealth'->'selection' IN (SELECT value FROM jsonb_array_elements($3::jsonb))
 AND `+incidentActivePredicate+`))
 ORDER BY d.policy_id,d.revision,d.domain_key`, s.epoch, paths, selections)
	if err != nil {
		return err
	}
	domains, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (IncidentDomainReport, error) { return scanIncidentDomain(row) })
	if err != nil {
		return err
	}
	for _, domain := range domains {
		rule := domain.Definition.ProbeHealth
		if rule == nil {
			continue
		}
		if rule.Connection == nil {
			for _, c := range byCheck[rule.Selection] {
				c.CheckAlerts = append(c.CheckAlerts, QualityCheckAlert{domain.PolicyID, domain.Revision, domain.DomainKey, domain.Checkpoint.ActiveState})
			}

			continue
		}
		c := checks[target{*rule.Connection, rule.Selection}]
		if c == nil {
			continue
		}
		c.PolicyCount++
		if err = readQualityIncidents(ctx, tx, c, domain, from, until); err != nil {
			return err
		}
	}
	for _, c := range checks {
		c.summarizeIncidents(from, until)
	}
	return nil
}

func qualityEventError() error {
	return diagnostic.Known("quality.timeline", "integrity", errors.New("invalid sampled incident timeline"))
}

func readQualityIncidents(ctx context.Context, tx pgx.Tx, c *QualityCheck, d IncidentDomainReport, from, until time.Time) error {
	var after int64
	var current QualityIncident
	var last time.Time
	// Preserve checkpoint/sequence validation even where raw telemetry expired.
	for after < d.Checkpoint.EventSequence {
		events, err := readIncidentTransitions(ctx, tx, d.PolicyID, d.Revision, d.DomainKey, after, 128)
		if err != nil {
			return err
		}
		if len(events) == 0 {
			return qualityEventError()
		}
		for _, v := range events {
			after++
			if v.Sequence != after || after > d.Checkpoint.EventSequence || !validSampledTransition(v, *d.Definition.ProbeHealth) {
				return qualityEventError()
			}
			if v.SnapshotAt.Before(last) {
				current.Partial = true
			}
			last = v.SnapshotAt
			if current.ID == "" {
				if v.State != "open" {
					return qualityEventError()
				}
				current = QualityIncident{ID: v.IncidentID, PolicyID: d.PolicyID, Revision: d.Revision, OpenedAt: v.SnapshotAt, State: "open"}
				continue
			}
			if current.ID != v.IncidentID {
				return qualityEventError()
			}
			switch v.State {
			case "open":
				if current.State != "unresolved" {
					return qualityEventError()
				}
				current.State = "open"
			case "unresolved":
				current.Partial = true
				current.State = "unresolved"
			case "resolved":
				current.State = "resolved"
				current.ResolvedAt = &v.SnapshotAt
				c.appendIncident(current, from, until)
				current = QualityIncident{}
			}
		}
	}
	if d.Checkpoint.ActiveID != current.ID || d.Checkpoint.ActiveState != current.State {
		return qualityEventError()
	}
	if current.ID != "" {
		c.appendIncident(current, from, until)
	}
	return nil
}

func (v *QualityCheck) appendIncident(i QualityIncident, from, until time.Time) {
	if !i.OpenedAt.Before(until) {
		return
	}
	start := i.OpenedAt
	if start.Before(from) {
		start = from
	}
	end := i.ResolvedAt
	if end != nil && !end.After(from) {
		return
	}
	if end != nil && !i.Partial && end.After(start) {
		stop := *end
		if stop.After(until) {
			stop = until
		}
		seconds := stop.Sub(start).Seconds()
		i.Seconds = &seconds
	}
	i.Partial = i.Seconds == nil || i.OpenedAt.Before(from) || !end.Before(until)
	v.Incidents = append(v.Incidents, i)
}

// Fold overlapping policy confirmations once. Omit any merged span clipped
// by the requested window from mean recovery, even when one nested event
// fits. A gap in confirmation is not a confirmed downtime measurement.
func (v *QualityCheck) summarizeIncidents(from, until time.Time) {
	slices.SortStableFunc(v.Incidents, func(a, b QualityIncident) int { return a.OpenedAt.Compare(b.OpenedAt) })
	var start, stop time.Time
	var total, complete float64
	var n int
	var partial bool
	flush := func() {
		if start.IsZero() {
			return
		}
		seconds := stop.Sub(start).Seconds()
		total += seconds
		if !partial {
			n++
			complete += seconds
		}
	}
	for _, i := range v.Incidents {
		if i.Seconds == nil {
			continue
		}
		a, b := i.OpenedAt, *i.ResolvedAt
		if a.Before(from) {
			a = from
		}
		if b.After(until) {
			b = until
		}
		if start.IsZero() || !a.Before(stop) {
			flush()
			start, stop, partial = a, b, i.Partial
		} else {
			if b.After(stop) {
				stop = b
			}
			partial = partial || i.Partial
		}
	}
	flush()
	if total > 0 {
		v.DowntimeSeconds = &total
	}
	if n > 0 {
		mean := complete / float64(n)
		v.MeanRecoverySeconds = &mean
	}
}
