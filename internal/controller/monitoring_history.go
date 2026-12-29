package controller

import (
	"context"
	"math"
	"strconv"
	"time"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// MonitoringHistory is an exact, read-only retained sample projection. Empty
// UTC receipt hours are omitted, never represented by zeroes. Last freshness
// is for the final publication in the requested window, not current intent.
// Rebuilding from the protected observations respects pruning and restore.
type MonitoringHistory struct {
	Node                 string           `json:"node"`
	Epoch                string           `json:"epoch"`
	Resource             string           `json:"resource"`
	From                 time.Time        `json:"from"`
	Until                time.Time        `json:"until"`
	AsOf                 time.Time        `json:"as_of"`
	MaxGap               time.Duration    `json:"max_gap_ns"`
	LastReceiptFreshness string           `json:"last_receipt_freshness"`
	LastSourceFreshness  string           `json:"last_source_freshness"`
	Hours                []MonitoringHour `json:"hours"`
}

// Counts and changes concern the resource being sampled. A failed probe
// is not host downtime, and a local process is not an end-to-end response.
type MonitoringHour struct {
	Hour            time.Time   `json:"receipt_hour"`
	First           time.Time   `json:"first_received_at"`
	Last            time.Time   `json:"last_received_at"`
	LastObserved    time.Time   `json:"last_observed_at"`
	Samples         int64       `json:"samples"`
	Gaps            int64       `json:"gaps"`
	Discontinuities int64       `json:"discontinuities"`
	MixedRevisions  bool        `json:"mixed_revisions,omitempty"`
	Probe           *HourProbe  `json:"probe,omitempty"`
	Node            *HourNode   `json:"node_resources,omitempty"`
	Engine          *HourEngine `json:"engine,omitempty"`
}

type HourMetric struct {
	Count int64   `json:"count"`
	Mean  float64 `json:"mean"`
	Min   float64 `json:"min"`
	Max   float64 `json:"max"`
}

func addHourMetric(dst **HourMetric, value float64) {
	if *dst == nil {
		*dst = &HourMetric{Min: value, Max: value}
	}
	m := *dst
	m.Count++
	m.Mean += (value - m.Mean) / float64(m.Count)
	m.Min = min(m.Min, value)
	m.Max = max(m.Max, value)
}

type HourNode struct {
	CPUReports     int64       `json:"cpu_reports"`
	NetworkReports int64       `json:"network_reports"`
	RAM            *HourMetric `json:"memory_unavailable_fraction,omitempty"`
	Root           *HourMetric `json:"root_used_fraction,omitempty"`
	Swap           *HourMetric `json:"swap_used_fraction,omitempty"`
}

type HourEngine struct {
	HourTransitions
	Scope    string      `json:"scope"`
	Verified int64       `json:"verified"`
	Inactive int64       `json:"inactive"`
	Unknown  int64       `json:"unknown"`
	Ingress  *HourMetric `json:"ingress_bytes_per_second,omitempty"`
	Egress   *HourMetric `json:"egress_bytes_per_second,omitempty"`
}

// SuccessFraction measures successful attempts among concrete outcomes,
// including unanswered attempts. It is not continuous uptime. Variation
// uses adjacent successful attempts, not packet jitter or wire RTT.
type HourProbe struct {
	// Only single native ICMP attempts with a definite exit outcome count.
	// This excludes deadlines and local errors, and cannot locate a loss.
	EchoNoReply         int64       `json:"icmp_no_reply,omitempty"`
	EchoNoReplyFraction *float64    `json:"icmp_no_reply_fraction,omitempty"`
	Success             int64       `json:"success"`
	Failed              int64       `json:"failed"`
	Unanswered          int64       `json:"unanswered"`
	Unknown             int64       `json:"unknown"`
	SuccessFraction     *float64    `json:"success_fraction,omitempty"`
	Elapsed             *HourMetric `json:"successful_elapsed_ms,omitempty"`
	Variation           *HourMetric `json:"absolute_elapsed_change_ms,omitempty"`
	HourTransitions
}

// Events describe adjacent comparable samples of one scope. Receipt spans
// are measured between confirmed observations, not actual outage durations.
type HourTransitions struct {
	ComparablePairs   int64          `json:"comparable_pairs"`
	Interruptions     int64          `json:"sampled_interruptions"`
	Recoveries        int64          `json:"sampled_recoveries"`
	LastInterruption  *time.Time     `json:"last_interruption_received_at,omitempty"`
	LastRecovery      *time.Time     `json:"last_recovery_received_at,omitempty"`
	LastRecoveredSpan *time.Duration `json:"last_recovered_receipt_span_ns,omitempty"`
}

func (s *Store) monitoringHistory(ctx context.Context, node, raw string) (MonitoringHistory, error) {
	v, err := historyValues(raw, "resource", "from", "until", "rollup", "max_gap")
	start, e1 := historyTime(v, "from")
	end, e2 := historyTime(v, "until")
	gap, e3 := time.ParseDuration(v.Get("max_gap"))
	if err != nil || e1 != nil || e2 != nil || e3 != nil || v.Get("rollup") != "hour" {
		return MonitoringHistory{}, errHistoryQuery
	}
	return s.ReadMonitoringHistory(ctx, node, v.Get("resource"), start, end, gap)
}

// ReadMonitoringHistory is opt-in on the local owner history route only.
// A streaming index scan retains one preceding sample and one accumulator
// per populated hour, without a job per source or a second durable database.
func (s *Store) ReadMonitoringHistory(ctx context.Context, node, resource string, from, until time.Time, maxGap time.Duration) (MonitoringHistory, error) {
	var empty MonitoringHistory
	if !protocol.ValidID(node) || from.IsZero() || until.IsZero() || !from.Before(until) || maxGap <= 0 {
		return empty, errHistoryQuery
	}
	kind := protocol.TelemetryKind(resource)
	var decode func(string, string, string, evidence.ObservationRef, []byte) (evidence.TelemetrySample, error)
	switch kind {
	case protocol.TelemetryNode:
		decode = decodeHour[evidence.NodeResourceEvidence]
	case protocol.TelemetryProbe:
		decode = decodeHour[evidence.ProbeEvidence]
	case protocol.TelemetrySTL:
		decode = decodeHour[evidence.ManagedLinkEvidence]
	case protocol.TelemetryFRP:
		decode = decodeHour[evidence.ManagedFRPEvidence]
	case protocol.TelemetryBackhaul:
		decode = decodeHour[evidence.ManagedBackhaulEvidence]
	default:
		return empty, errHistoryQuery
	}
	tx, at, err := beginBrowse(ctx, s)
	if err != nil {
		return empty, err
	}
	defer tx.Rollback(ctx)
	var id string
	if err = tx.QueryRow(ctx, "SELECT id FROM nodes WHERE id=$1", node).Scan(&id); err != nil {
		return empty, diagnostic.Wrap("monitoring.history.node", err)
	}
	var now int64
	var clockOK bool
	if s.sourceClock != nil {
		now, clockOK = s.sourceClock.now()
	}
	rows, err := tx.Query(ctx, `SELECT received_at,stream,sequence,payload_sha256,payload,COALESCE(receipt_clock,'')
FROM telemetry_observations WHERE node=$1 AND epoch=$2 AND resource=$3 AND received_at>=$4 AND received_at<$5
ORDER BY received_at,stream,sequence`, node, s.epoch, resource, historySQLTime(from), historySQLTime(until))
	if err != nil {
		return empty, diagnostic.Wrap("monitoring.history.query", err)
	}
	defer rows.Close()
	out := MonitoringHistory{Node: node, Epoch: s.epoch, Resource: resource, From: from.UTC(), Until: until.UTC(), MaxGap: maxGap, AsOf: at.UTC(), Hours: []MonitoringHour{}, LastReceiptFreshness: "unknown", LastSourceFreshness: "unknown"}
	var state hourlyState
	for rows.Next() {
		if ctx.Err() != nil {
			return empty, ctx.Err()
		}
		var ref evidence.ObservationRef
		var raw []byte
		var token string
		if err = rows.Scan(&ref.ReceivedAt, &ref.Stream, &ref.Sequence, &ref.PayloadSHA256, &raw, &token); err != nil {
			return empty, diagnostic.Wrap("monitoring.history.scan", err)
		}
		sample, e := decode(node, s.epoch, resource, ref, raw)
		if e != nil {
			return empty, e
		}
		identity, e := evidence.TelemetrySampleIdentity(sample)
		if e != nil {
			return empty, e
		}
		q := SourceObservationQuery{Node: node, Epoch: s.epoch, Resource: resource, Stream: ref.Stream, Sequence: ref.Sequence, PayloadSHA256: ref.PayloadSHA256}
		before, after := s.sourceClockBounds(q, identity.SourceAnchor, token)
		state.add(&out, hourSample{ref: ref, id: identity, data: sample, before: before, after: after})
	}
	if err = rows.Err(); err != nil {
		return empty, diagnostic.Wrap("monitoring.history.rows", err)
	}
	if len(out.Hours) > 0 {
		prev := state.previous
		source, e := evidence.AssessSourceFreshness(now, clockOK, prev.before, prev.after, maxGap)
		if e != nil {
			return empty, e
		}
		receipt, e := evidence.AssessReceiptFreshness(prev.ref.ReceivedAt, at, maxGap)
		if e != nil {
			return empty, e
		}
		out.LastSourceFreshness, out.LastReceiptFreshness = source.State, receipt.State
	}
	if err = tx.Commit(ctx); err != nil {
		return empty, diagnostic.Wrap("monitoring.history.commit", err)
	}
	return out, nil
}

func decodeHour[T evidence.TelemetrySample](node, epoch, resource string, ref evidence.ObservationRef, raw []byte) (evidence.TelemetrySample, error) {
	return evidence.DecodeRetainedObservation[T](node, epoch, resource, ref, raw)
}

type hourSample struct {
	ref           evidence.ObservationRef
	id            evidence.TelemetryIdentity
	data          evidence.TelemetrySample
	before, after *int64
	revision      string
	state         string
	traffic       *engine.ServiceTraffic
}

type hourlyState struct {
	previous    hourSample
	interrupted time.Time
}

func hourEngineRevision(spec string, fence *int64) string {
	if fence == nil || *fence < 0 || !protocol.ValidDigest(spec) {
		return ""
	}
	return spec + ":" + strconv.FormatInt(*fence, 10)
}

func (v *hourSample) service(config, unit, process string, pid *int, traffic *engine.ServiceTraffic) {
	if config != "verified" || v.revision == "" {
		return
	}
	if unit == "active" && process == "verified" && pid != nil && *pid > 0 {
		v.state = "verified"
		v.traffic = traffic
	} else if (unit == "inactive" || unit == "failed") && process == "no_main_pid" && pid != nil && *pid == 0 {
		v.state = "inactive"
	}
}

func (v *hourSample) classify() {
	switch x := v.data.(type) {
	case evidence.ProbeEvidence:
		v.revision = x.SpecSHA256 + ":" + x.ConfigurationOrigin + ":" + x.ConfigurationRevision
		v.state, _ = classifyProbeOutcome(x)
	case evidence.NodeResourceEvidence:
		v.id.RuntimeOrder = protocol.RuntimeOrder{Series: x.CounterSeries, Sequence: x.CounterSequence}
		v.revision = protocol.TelemetryNodeResource
	case evidence.ManagedLinkEvidence:
		v.revision = hourEngineRevision(x.SpecSHA256, x.Fence)
		if v.revision != "" && x.Reason == "" {
			if x.LocalState == "verified" {
				v.state = "verified"
			} else if x.LocalState == "absent" && x.Reading == nil {
				v.state = "inactive"
			}
		}
	case evidence.ManagedBackhaulEvidence:
		v.revision = hourEngineRevision(x.SpecSHA256, x.Fence)
		if r := x.Reading; r != nil && x.Reason == "" && x.Failure == nil {
			v.service(r.ConfigurationState, r.UnitActiveState, r.ProcessState, r.MainPID, r.ServiceTraffic)
		}
	case evidence.ManagedFRPEvidence:
		v.revision = hourEngineRevision(x.SpecSHA256, x.Fence)
		if r := x.Reading; r != nil && x.Reason == "" && x.Failure == nil {
			v.service(r.ConfigurationState, r.UnitActiveState, r.ProcessState, r.MainPID, r.ServiceTraffic)
		}
	}
}

// Serial acquisition identity establishes order. Neither receipt nor wall
// timestamps alone can join samples. Wall regression, a revision switch,
// restart or a large gap breaks the chain. An elapsed clock bound is
// additionally required for sampled interruption/recovery correlations.
func (v hourSample) follows(p hourSample, gap time.Duration) bool {
	a, b := p.id.RuntimeOrder, v.id.RuntimeOrder
	return v.revision != "" && v.revision == p.revision && p.ref.Stream == v.ref.Stream && p.ref.Sequence < v.ref.Sequence &&
		a.Valid() && b.Valid() && a.Series == b.Series && a.Sequence < b.Sequence &&
		(v.revision != protocol.TelemetryNodeResource || b.Sequence == a.Sequence+1) &&
		!v.id.ObservedAt.Before(v.id.StartedAt) && !p.id.ObservedAt.Before(p.id.StartedAt) &&
		!v.id.StartedAt.Before(p.id.ObservedAt) && v.id.ObservedAt.After(p.id.ObservedAt) && v.id.ObservedAt.Sub(p.id.ObservedAt) <= gap &&
		v.ref.ReceivedAt.After(p.ref.ReceivedAt) && v.ref.ReceivedAt.Sub(p.ref.ReceivedAt) <= gap
}

func (v hourSample) boundedAfter(p hourSample, gap time.Duration) bool {
	return v.before != nil && v.after != nil && p.before != nil && p.after != nil &&
		*p.before >= 0 && *p.before <= *p.after && *v.before >= 0 && *v.before <= *v.after &&
		*p.after <= *v.after && *v.after-min(*p.before, *v.before) <= int64(gap)
}

func (s *hourlyState) add(out *MonitoringHistory, v hourSample) {
	v.classify()
	p := s.previous
	at := v.ref.ReceivedAt.UTC()
	hour := at.Truncate(time.Hour)
	if len(out.Hours) == 0 || out.Hours[len(out.Hours)-1].Hour != hour {
		out.Hours = append(out.Hours, MonitoringHour{Hour: hour, First: at})
	}
	h := &out.Hours[len(out.Hours)-1]
	if h.Samples > 0 && v.revision != p.revision {
		h.MixedRevisions = true
	}
	h.Samples++
	h.Last = at
	h.LastObserved = v.id.ObservedAt.UTC()
	joined := v.follows(p, out.MaxGap)
	if p.data != nil && !joined {
		if at.Sub(p.ref.ReceivedAt) > out.MaxGap || v.id.ObservedAt.Sub(p.id.ObservedAt) > out.MaxGap {
			h.Gaps++
		} else {
			h.Discontinuities++
		}
	}
	switch x := v.data.(type) {
	case evidence.ProbeEvidence:
		if h.Probe == nil {
			h.Probe = &HourProbe{}
		}
		comparable := joined && v.boundedAfter(p, out.MaxGap)
		if joined && !comparable {
			h.Discontinuities++
		}
		s.probe(h, v, x, comparable)
		s.transition(&h.Probe.HourTransitions, at, comparable && p.state != "unknown" && v.state != "unknown", p.state == "response_observed", v.state == "response_observed")
	case evidence.NodeResourceEvidence:
		if h.Node == nil {
			h.Node = &HourNode{}
		}
		c := capacityObservation(x, v.ref)
		if x.CPU.State == "observed" && x.CPU.Value != nil {
			h.Node.CPUReports++
		}
		if x.Network.State == "observed" && x.Network.Value != nil {
			h.Node.NetworkReports++
		}
		if a := c.RootUsage(); a != nil {
			addHourMetric(&h.Node.Root, *a)
		}
		if a := gaugeFraction(c.Capacity.MemoryUnavailable); a != nil {
			addHourMetric(&h.Node.RAM, *a)
		}
		if a := gaugeFraction(c.Capacity.SwapUsed); a != nil {
			addHourMetric(&h.Node.Swap, *a)
		}
	default:
		if h.Engine == nil {
			h.Engine = &HourEngine{Scope: "local_process_and_service_ip_bytes"}
		}
		if _, ok := x.(evidence.ManagedLinkEvidence); ok {
			h.Engine.Scope = "local_interface_presence"
		}
		switch v.state {
		case "verified":
			h.Engine.Verified++
		case "inactive":
			h.Engine.Inactive++
		default:
			h.Engine.Unknown++
		}
		comparable := joined && v.boundedAfter(p, out.MaxGap)
		s.transition(&h.Engine.HourTransitions, at, comparable && p.state != "" && v.state != "", p.state == "verified", v.state == "verified")
		if joined && p.traffic != nil && v.traffic != nil {
			a, b, dt, ok := evidence.ServiceTrafficDelta(p.traffic, v.traffic)
			switch {
			case !ok:
				h.Discontinuities++
			case dt > out.MaxGap:
				h.Gaps++
			case !h.MixedRevisions:
				addHourMetric(&h.Engine.Ingress, float64(a)/dt.Seconds())
				addHourMetric(&h.Engine.Egress, float64(b)/dt.Seconds())
			}
		}
		if h.MixedRevisions {
			h.Engine.Ingress, h.Engine.Egress = nil, nil
		}
	}
	s.previous = v
}

func (s *hourlyState) probe(h *MonitoringHour, v hourSample, x evidence.ProbeEvidence, bounded bool) {
	p, dst := s.previous, h.Probe
	switch v.state {
	case "response_observed":
		dst.Success++
	case "response_issue_observed":
		dst.Failed++
	case "response_unconfirmed":
		dst.Unanswered++
	default:
		dst.Unknown++
	}
	if x.Spec.Kind == "icmp" && x.Stage == "echo" && x.Outcome == "no_reply" && x.Reason == "icmp_no_reply" {
		dst.EchoNoReply++
	}
	if h.MixedRevisions {
		dst.SuccessFraction, dst.Elapsed, dst.Variation, dst.EchoNoReplyFraction = nil, nil, nil, nil
	} else {
		if n := dst.Success + dst.EchoNoReply; x.Spec.Kind == "icmp" && n > 0 {
			if dst.EchoNoReplyFraction == nil {
				dst.EchoNoReplyFraction = new(float64)
			}
			*dst.EchoNoReplyFraction = float64(dst.EchoNoReply) / float64(n)
		}
		if n := h.Samples - dst.Unknown; n > 0 {
			if dst.SuccessFraction == nil {
				dst.SuccessFraction = new(float64)
			}
			*dst.SuccessFraction = float64(dst.Success) / float64(n)
		}
		if v.state == "response_observed" {
			addHourMetric(&dst.Elapsed, float64(x.ElapsedNS)/1e6)
			if bounded && p.state == v.state {
				prior := p.data.(evidence.ProbeEvidence)
				addHourMetric(&dst.Variation, math.Abs(float64(x.ElapsedNS)-float64(prior.ElapsedNS))/1e6)
			}
		}
	}
}

// A local acquisition error breaks continuity. A timeout is counted
// as unanswered, never promoted to a confirmed incident or packet loss.
func (s *hourlyState) transition(dst *HourTransitions, at time.Time, comparable, previous, current bool) {
	if !comparable {
		s.interrupted = time.Time{}
		return
	}
	dst.ComparablePairs++
	if previous && !current {
		s.interrupted = at
		dst.Interruptions++
		dst.LastInterruption = &at
	} else if current && !previous {
		dst.Recoveries++
		dst.LastRecovery = &at
		dst.LastRecoveredSpan = nil
		if !s.interrupted.IsZero() {
			span := at.Sub(s.interrupted)
			dst.LastRecoveredSpan = &span
		}
		s.interrupted = time.Time{}
	}
}
