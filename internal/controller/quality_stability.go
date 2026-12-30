package controller

import (
	"context"
	"math"
	"time"

	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

// QualityStability reports retained evidence only for the current revision.
// The check's current signal is separate from its receipt-window statistics.
type QualityStability struct {
	Kind               string         `json:"kind"`
	ID                 string         `json:"id"`
	Name               string         `json:"name"`
	Revision           int64          `json:"revision"`
	AsOf               time.Time      `json:"as_of"`
	Nodes              []string       `json:"nodes"`
	Engines            []string       `json:"engines"`
	Checks             []QualityCheck `json:"checks"`
	IncidentsAvailable bool           `json:"incidents_available"`
}

type QualityCheck struct {
	deps            []protocol.ProbeDependency
	BestStability   bool   `json:"best_stability,omitempty"`
	Group           int    `json:"group,omitempty"`
	AlternateSHA256 string `json:"alternate_sha256"`

	Provider            string            `json:"provider"`
	Check               ConnectionCheck   `json:"check"`
	Origin              string            `json:"origin"`
	Revision            string            `json:"revision"`
	ComparisonSHA256    string            `json:"comparison_sha256"`
	Interval            time.Duration     `json:"interval_ns"`
	MaxGap              time.Duration     `json:"max_gap_ns"`
	HistoryAvailable    bool              `json:"history_available"`
	First               *time.Time        `json:"first_received_at,omitempty"`
	Last                *time.Time        `json:"last_received_at,omitempty"`
	Success             int64             `json:"success"`
	Failed              int64             `json:"failed"`
	Unanswered          int64             `json:"unanswered"`
	Unknown             int64             `json:"unknown"`
	Gaps                int64             `json:"gaps"`
	Discontinuities     int64             `json:"discontinuities"`
	SuccessFraction     *float64          `json:"success_fraction,omitempty"`
	Hours               []MonitoringHour  `json:"hours"`
	PolicyCount         int               `json:"policy_count"`
	Incidents           []QualityIncident `json:"incidents"`
	DowntimeSeconds     *float64          `json:"downtime_seconds,omitempty"`
	MeanRecoverySeconds *float64          `json:"mean_recovery_seconds,omitempty"`
}

func (s *Store) qualityStability(ctx context.Context, tx pgx.Tx, at time.Time, sel ConnectionSelection, q QualityQuery, principal *accessPrincipal) (QualityStability, error) {
	var empty QualityStability
	policy := DefaultDiscoveryPolicy()
	from, until, maxGap := q.From, q.Until, q.MaxGap
	d, members, err := s.connectionFrom(ctx, tx, sel)
	if err != nil {
		if principal != nil {
			err = principal.recordError("tunnel_quality", principal.recordError("connection_detail", err))
		}
		return empty, err
	}
	if principal != nil {
		scope := connectionReadScope(d, members)
		for _, op := range []string{"tunnel_quality", "connection_detail"} {
			if err = principal.requirePairs(op, "", scope); err != nil {
				return empty, err
			}
		}
	}
	if d.Retired || d.Revision != d.CurrentRevision {
		return empty, catalogConflict("connection")
	}
	out := QualityStability{Kind: d.Kind, ID: d.ID, Name: d.Name, Revision: d.Revision, AsOf: at.UTC(), Nodes: d.Nodes, Engines: d.Engines, Checks: []QualityCheck{},
		IncidentsAvailable: principal == nil || principal.allows("incidents", "*", "*", "") && principal.allows("incident_transitions", "*", "*", "")}
	var specs []string
	err = s.projectConnectionChecks(ctx, tx, at, policy, []ConnectionSummary{d.ConnectionSummary}, [][]CreationPairMember{members}, principal, false, func(_ int, check ConnectionCheck, c *protocol.ProbeConfiguration) {
		v := newQualityCheck(check, c, maxGap)
		v.HistoryAvailable = principal == nil || principal.probeSpec("history", check.Node, c.Effective.Spec) == nil
		out.Checks = append(out.Checks, v)
		specs = append(specs, c.Effective.Spec.Revision())
	})
	if err != nil {
		return empty, err
	}
	for i := range out.Checks {
		v := &out.Checks[i]
		if !v.HistoryAvailable {
			continue
		}
		if err = s.readQualitySeries(ctx, tx, v, specs[i], from, until); err != nil {
			return empty, err
		}
	}
	if out.IncidentsAvailable {
		if err = s.qualityIncidents(ctx, tx, &out, from, until); err != nil {
			return empty, err
		}
	}
	return out, nil
}

func newQualityCheck(check ConnectionCheck, c *protocol.ProbeConfiguration, maxGap time.Duration) QualityCheck {
	def := *c.Effective
	interval, _ := time.ParseDuration(def.Interval) // validated by readConfiguredProbeHealth
	if maxGap == 0 {
		// Mirror the three-interval connection freshness default without overflow.
		maxGap = math.MaxInt64
		if interval <= math.MaxInt64/3 {
			maxGap = 3 * interval
		}
	}
	// The observation method, source, destination, binding, expected response
	// and cadence must still agree. The path and its dependency set may vary.
	// Keep TargetID: it is an operator-defined logical identity, not the ingress port.
	def.Spec.ID = check.Node
	def.Spec.PathRef = nil
	def.Spec.Dependency = nil
	def.Spec.Dependencies = nil
	def.Interval = interval.String()
	v := QualityCheck{
		Provider: "agent", Check: check, Origin: c.EffectiveOrigin(), Revision: c.EffectiveRevision(),
		deps: c.Effective.Spec.NativeDependencies(), Interval: interval, MaxGap: maxGap,
		Hours: []MonitoringHour{}, Incidents: []QualityIncident{},
	}
	fingerprint := func() string { return protocol.Digest([]byte(v.Provider + ":" + def.Digest())) }
	v.ComparisonSHA256 = fingerprint()
	// Alternate ingresses may be compared only after the operator has
	// independently established a common purpose and equivalent conditions.
	addr, _ := protocol.ParseProbeAddress(def.Spec.Address)
	def.Spec.Address = "IPv6"
	if addr.Is4() {
		def.Spec.Address = "IPv4"
	}
	def.Spec.Port = 0
	def.Spec.BindAddress = ""
	def.Spec.Interface = ""
	v.AlternateSHA256 = fingerprint()
	return v
}

func (s *Store) readQualitySeries(ctx context.Context, tx pgx.Tx, v *QualityCheck, specSHA256 string, from, until time.Time) error {
	resource := protocol.TelemetryProbePrefix + v.Check.ID
	rows, err := tx.Query(ctx, `SELECT received_at,stream,sequence,payload_sha256,payload,COALESCE(receipt_clock,'')
FROM telemetry_observations WHERE node=$1 AND epoch=$2 AND resource=$3 AND received_at>=$4 AND received_at<$5
ORDER BY received_at,stream,sequence`, v.Check.Node, s.epoch, resource, historySQLTime(from), historySQLTime(until))
	if err != nil {
		return err
	}
	defer rows.Close()
	history := MonitoringHistory{MaxGap: v.MaxGap, Hours: v.Hours}
	var state hourlyState
	var interrupted bool
	for rows.Next() {
		var ref evidence.ObservationRef
		var raw []byte
		var token string
		if err = rows.Scan(&ref.ReceivedAt, &ref.Stream, &ref.Sequence, &ref.PayloadSHA256, &raw, &token); err != nil {
			return err
		}
		o, e := evidence.DecodeRetainedObservation[evidence.ProbeEvidence](v.Check.Node, s.epoch, resource, ref, raw)
		if e != nil {
			return e
		}
		// Match sameProbeDefinition with a single digest per requested
		// scope, rather than serializing the configuration for every row.
		if o.ConfigurationOrigin != v.Origin || o.ConfigurationRevision != v.Revision || o.SpecSHA256 != specSHA256 {
			// A local definition can return to its original digest after
			// a change. Do not join samples across that interruption.
			if state.previous.data != nil {
				state = hourlyState{}
				interrupted = true
			}
			continue
		}
		id, e := evidence.TelemetrySampleIdentity(o)
		if e != nil {
			return e
		}
		q := SourceObservationQuery{Node: v.Check.Node, Epoch: s.epoch, Resource: resource, Stream: ref.Stream, Sequence: ref.Sequence, PayloadSHA256: ref.PayloadSHA256}
		before, after := s.sourceClockBounds(q, id.SourceAnchor, token)
		state.add(&history, hourSample{ref: ref, id: id, data: o, before: before, after: after})
		if interrupted {
			history.Hours[len(history.Hours)-1].Discontinuities++
			interrupted = false
		}
	}
	if err = rows.Err(); err != nil {
		return err
	}
	v.Hours = history.Hours
	v.summarizeHours()
	return ctx.Err()
}

func (v *QualityCheck) summarizeHours() {
	if len(v.Hours) == 0 {
		return
	}
	v.First = &v.Hours[0].First
	v.Last = &v.Hours[len(v.Hours)-1].Last
	for _, h := range v.Hours {
		v.Success += h.Probe.Success
		v.Failed += h.Probe.Failed
		v.Unanswered += h.Probe.Unanswered
		v.Unknown += h.Probe.Unknown
		v.Gaps += h.Gaps
		v.Discontinuities += h.Discontinuities
	}
	if n := v.Success + v.Failed + v.Unanswered; n > 0 {
		f := float64(v.Success) / float64(n)
		v.SuccessFraction = &f
	}
}

// Signal reuses the same qualified state as connection details.
func (c QualityCheck) Signal() string { return checkSignal(c.Check) }
