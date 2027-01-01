package controller

import (
	"context"
	"math"
	"time"

	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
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
	// Presentation only. Retain the tail of the already authorized receipt
	// series without changing the public Quality report or its aggregates.
	Recent []string `json:"-"`

	deps            []protocol.ProbeDependency
	BestStability   bool   `json:"best_stability,omitempty"`
	Group           int    `json:"group,omitempty"`
	AlternateSHA256 string `json:"alternate_sha256"`

	Provider            string              `json:"provider"`
	Check               ConnectionCheck     `json:"check"`
	Origin              string              `json:"origin"`
	Revision            string              `json:"revision"`
	ComparisonSHA256    string              `json:"comparison_sha256"`
	Interval            time.Duration       `json:"interval_ns"`
	MaxGap              time.Duration       `json:"max_gap_ns"`
	HistoryAvailable    bool                `json:"history_available"`
	First               *time.Time          `json:"first_received_at,omitempty"`
	Last                *time.Time          `json:"last_received_at,omitempty"`
	Success             int64               `json:"success"`
	Failed              int64               `json:"failed"`
	Unanswered          int64               `json:"unanswered"`
	Unknown             int64               `json:"unknown"`
	Gaps                int64               `json:"gaps"`
	Discontinuities     int64               `json:"discontinuities"`
	SuccessFraction     *float64            `json:"success_fraction,omitempty"`
	Hours               []MonitoringHour    `json:"hours"`
	CheckAlerts         []QualityCheckAlert `json:"check_alerts,omitempty"`
	PolicyCount         int                 `json:"policy_count"`
	Incidents           []QualityIncident   `json:"incidents"`
	DowntimeSeconds     *float64            `json:"downtime_seconds,omitempty"`
	MeanRecoverySeconds *float64            `json:"mean_recovery_seconds,omitempty"`
}

// Retain indices while appending checks. An append may move the backing
// array, so only bind their addresses once the projection is complete.
type qualitySeries struct {
	row, index int
	definition probeDefinitionKey
}

func (snap *qualitySnapshot) qualityStability(ctx context.Context, selections []QualityConnection, q QualityQuery, principal *accessPrincipal) ([]QualityStability, error) {
	s, tx, at := snap.store, snap.tx, snap.at
	recordError := func(err error) error {
		if principal != nil {
			return principal.recordError("tunnel_quality", principal.recordError("connection_detail", err))
		}
		return err
	}
	choices, err := snap.connectionProjections(ctx, selections)
	if err != nil {
		return nil, recordError(err)
	}
	incidents := principal == nil || principal.allows("incidents", "*", "*", "") && principal.allows("incident_transitions", "*", "*", "")
	out := make([]QualityStability, len(selections))
	rows := make([]ConnectionSummary, len(selections))
	groups := make([][]CreationPairMember, len(selections))
	for i, sel := range selections {
		c, ok := choices[sel]
		if !ok {
			return nil, recordError(pgx.ErrNoRows)
		}
		if principal != nil {
			for _, op := range []string{"tunnel_quality", "connection_detail"} {
				if err := principal.requirePairs(op, "", c.scope); err != nil {
					return nil, err
				}
			}
		}
		d := c.row
		if d.Retired {
			return nil, catalogConflict("connection")
		}
		rows[i], groups[i] = d, c.members
		out[i] = QualityStability{Kind: d.Kind, ID: d.ID, Name: d.Name, Revision: d.Revision, AsOf: at.UTC(), Nodes: d.Nodes, Engines: d.Engines, Checks: []QualityCheck{}, IncidentsAvailable: incidents}
	}
	if principal != nil && !principal.hasOperation("probe_health") {
		return out, nil
	}
	var series []qualitySeries
	err = s.projectConnectionChecks(ctx, tx, at, s.DiscoveryPolicy(), rows, groups, principal, false, func(i int, check ConnectionCheck, c *protocol.ProbeConfiguration) {
		v := newQualityCheck(check, c, q.MaxGap)
		v.HistoryAvailable = principal == nil || principal.probeSpec("history", check.Node, c.Effective.Spec) == nil
		if v.HistoryAvailable {
			series = append(series, qualitySeries{i, len(out[i].Checks), probeDefinitionKey{v.Origin, v.Revision, c.Effective.Spec.Revision()}})
		}
		out[i].Checks = append(out[i].Checks, v)
	})
	if err != nil {
		return nil, err
	}
	if len(series) > 0 {
		if err = s.readQualitySeries(ctx, tx, out, series, q.From, q.Until); err != nil {
			return nil, err
		}
		if incidents {
			if err = s.qualityIncidents(ctx, tx, out, q.From, q.Until); err != nil {
				return nil, err
			}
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

func (s *Store) readQualitySeries(ctx context.Context, tx pgx.Tx, out []QualityStability, series []qualitySeries, from, until time.Time) error {
	nodes, resources := make([]string, len(series)), make([]string, len(series))
	for i, key := range series {
		v := &out[key.row].Checks[key.index]
		nodes[i], resources[i] = v.Check.Node, protocol.TelemetryProbePrefix+v.Check.ID
	}
	// Keep only one acquisition stream in the hourly accumulator. The
	// ordinality also distinguishes equal probe IDs on different nodes.
	rows, err := tx.Query(ctx, `SELECT k.ord,o.received_at,o.stream,o.sequence,o.payload_sha256,o.payload,COALESCE(o.receipt_clock,'')
FROM unnest($1::text[],$2::text[]) WITH ORDINALITY k(node,resource,ord)
CROSS JOIN LATERAL (SELECT received_at,stream,sequence,payload_sha256,payload,receipt_clock
 FROM telemetry_observations WHERE node=k.node AND epoch=$3 AND resource=k.resource AND received_at>=$4 AND received_at<$5
 ORDER BY received_at,stream,sequence) o
ORDER BY k.ord,o.received_at,o.stream,o.sequence`, nodes, resources, s.epoch, historySQLTime(from), historySQLTime(until))
	if err != nil {
		return err
	}
	defer rows.Close()
	var history MonitoringHistory
	var state hourlyState
	var interrupted bool
	var current int64
	var v *QualityCheck
	finish := func() {
		if v != nil {
			v.Hours = history.Hours
			v.summarizeHours()
		}
	}
	for rows.Next() {
		var ord int64
		var ref evidence.ObservationRef
		var raw pgtype.DriverBytes
		var token string
		if err = rows.Scan(&ord, &ref.ReceivedAt, &ref.Stream, &ref.Sequence, &ref.PayloadSHA256, &raw, &token); err != nil {
			return err
		}
		key := series[ord-1]
		if ord != current {
			finish()
			current = ord
			v = &out[key.row].Checks[key.index]
			history = MonitoringHistory{MaxGap: v.MaxGap, Hours: v.Hours}
			state, interrupted = hourlyState{}, false
		}
		resource := resources[ord-1]
		o, e := evidence.DecodeRetainedObservation[evidence.ProbeEvidence](v.Check.Node, s.epoch, resource, ref, raw)
		if e != nil {
			return e
		}
		if !key.definition.matches(&o) {
			v.Recent = nil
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
		v.noteAttempt(state.previous.state)
		if interrupted {
			history.Hours[len(history.Hours)-1].Discontinuities++
			interrupted = false
		}
	}
	if err = rows.Err(); err != nil {
		return err
	}
	finish()
	return ctx.Err()
}

// Match the twelve-attempt Overview strip. Order is oldest first within
// this report window and stops at a different definition.
func (v *QualityCheck) noteAttempt(state string) {
	const preview = 12
	if len(v.Recent) == preview {
		copy(v.Recent, v.Recent[1:])
		v.Recent = v.Recent[:preview-1]
	}
	v.Recent = append(v.Recent, state)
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
