package controller

import (
	"context"
	"encoding/json"
	"net"
	"time"

	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

// QualityComparison describes one retained direction, not a route or a
// recommendation to switch. Group numbers are local to this response.
// ReceivedAt is the later of the two Controller receipts. A sender TCP
// mean is supplementary and never part of receiver ranking or health.
type QualityComparison struct {
	LatencyGroup     int      `json:"latency_group,omitempty"`
	ScoreState       string   `json:"score_state"`
	Score            *float64 `json:"score,omitempty"`
	BestScore        bool     `json:"best_score,omitempty"`
	Stability        *float64 `json:"success_fraction,omitempty"`
	ConnectionID     string   `json:"connection_id,omitempty"`
	ConnectionKind   string   `json:"connection_kind,omitempty"`
	deps             []protocol.ProbeDependency
	Service          *protocol.PathService `json:"service,omitempty"`
	Port             uint16                `json:"port,omitempty"`
	DurationSeconds  uint32                `json:"duration_seconds,omitempty"`
	Streams          uint32                `json:"streams,omitempty"`
	Bitrate          *uint64               `json:"bitrate,omitempty"`
	PayloadBytes     *uint32               `json:"payload_bytes,omitempty"`
	RunID            string                `json:"run_id"`
	PlanID           string                `json:"plan_id,omitempty"`
	Revision         uint64                `json:"revision,omitempty"`
	Direction        string                `json:"direction,omitempty"`
	Sender           string                `json:"sender,omitempty"`
	Receiver         string                `json:"receiver,omitempty"`
	Source           string                `json:"source,omitempty"`
	Destination      string                `json:"destination,omitempty"`
	Protocol         string                `json:"protocol,omitempty"`
	State            string                `json:"state"`
	Scope            string                `json:"current_retained_scope,omitempty"`
	ScopeSHA256      string                `json:"scope_sha256,omitempty"`
	Attachment       string                `json:"attachment,omitempty"`
	AttachmentSHA256 string                `json:"attachment_sha256,omitempty"`
	ReceivedAt       *time.Time            `json:"received_at,omitempty"`
	GoodputBPS       *float64              `json:"goodput_bps,omitempty"`
	RTTMS            *float64              `json:"sender_mean_rtt_ms,omitempty"`
	LossPercent      *float64              `json:"udp_loss_percent,omitempty"`
	JitterMS         *float64              `json:"udp_jitter_ms,omitempty"`
	Group            int                   `json:"group,omitempty"`
	BestSpeed        bool                  `json:"best_speed,omitempty"`
	BestLatency      bool                  `json:"best_sender_rtt,omitempty"`
}

// compareQuality reads only selected runs. Both receipts must fall in
// [from,until). The caller can assert comparable external conditions,
// but cannot override the checks on observed workloads or attachments.
func (s *Store) compareQuality(ctx context.Context, tx pgx.Tx, at time.Time, q QualityQuery, principal *accessPrincipal, connections []QualityStability) ([]QualityComparison, error) {
	ids := q.RunIDs
	if len(ids) == 0 {
		return []QualityComparison{}, nil
	}
	groups := []PathRankingSelection{{ID: "selected", RunIDs: ids}}
	reads, err := s.readRankingRuns(ctx, tx, groups)
	if err != nil {
		return nil, err
	}
	if principal != nil {
		if err := principal.qualityRuns(ids, reads); err != nil {
			return nil, err
		}
	}
	return compareQualityRows(ids, reads, q.From, q.Until, at, q.Comparable, connections...), nil
}

// Check the same immutable reads used for the report. A missing run must
// not be distinguishable from an inaccessible one by a scoped caller.
func (p accessPrincipal) qualityRuns(ids []string, reads map[string]pathRankingRead) error {
	for _, id := range ids {
		read, ok := reads[id]
		for _, op := range []string{"tunnel_quality", "path_run"} {
			if !ok {
				if err := p.recordError(op, pgx.ErrNoRows); err != pgx.ErrNoRows {
					return err
				}
				continue
			}
			if err := p.pathView(op, read.View); err != nil {
				return err
			}
		}
	}
	return nil
}

func qualityRow(r pathRankingRead, d PathDirectionResult, from, until, at time.Time) QualityComparison {
	v := r.View
	o := rankingObservation(v, d)
	row := QualityComparison{
		RunID: v.Intent.ID, PlanID: v.Intent.PlanID, Revision: v.Intent.Revision, Direction: d.Direction,
		State: rankObservationState(o, r.Scope, at, nil), Scope: r.Scope, ScopeSHA256: pathRankingScope(v.Intent),
		Attachment: o.Attachment, AttachmentSHA256: o.AttachmentSHA256, ReceivedAt: o.NewestReceiptAt,
	}
	for _, intent := range v.Intent.Directions {
		if intent.Direction == d.Direction {
			row.Sender, row.Receiver, row.Protocol = intent.Sender.Node, intent.Receiver.Node, intent.Protocol
			row.Source, row.Destination = intent.Sender.Address, intent.Receiver.Address
			row.Service, row.Port = intent.Service, intent.Port
			row.DurationSeconds, row.Streams, row.Bitrate, row.PayloadBytes = intent.DurationSeconds, intent.Streams, intent.Bitrate, intent.PayloadBytes
			row.deps = append(row.deps, intent.Sender.Dependencies...)
			row.deps = append(row.deps, intent.Receiver.Dependencies...)
			break
		}
	}
	if o.OldestReceiptAt != nil && (o.OldestReceiptAt.Before(from) || !o.NewestReceiptAt.Before(until)) {
		row.State = "outside_window"
		return row
	}
	m := d.Receiver
	if row.State != "qualified" && row.State != "unknown_parameters" {
		return row
	}
	// Incomplete comparison settings may still leave a valid reading.
	if rankFinite(m.GoodputBPS) {
		row.GoodputBPS = &m.GoodputBPS
	}
	if row.Protocol == "udp" {
		metrics := rankMetrics([]evidence.ReceiverMeasurement{*m})
		if loss, ok := metrics["udp_loss_median_percent"]; ok {
			row.LossPercent = &loss
		}
		if jitter, ok := metrics["udp_jitter_median_ms"]; ok {
			row.JitterMS = &jitter
		}
	}
	if d.SenderMeanRTTUS > 0 {
		ms := float64(d.SenderMeanRTTUS) / 1000
		row.RTTMS = &ms
	}
	return row
}

// An alternate TCP ingress port can represent the same workload only
// after explicit attestation and an exact, current connection lookup.
// Compare private copies so the reported endpoints remain unchanged.
func (links qualityLinks) comparisonInput(row *QualityComparison, m evidence.ReceiverMeasurement) evidence.ReceiverMeasurement {
	if row.Service == nil || m.Service == nil || *row.Service != *m.Service || row.Protocol != "tcp" || row.Scope != "current_retained_dependencies_match" || m.ServiceListener == "" || m.ServiceProfile == nil {
		return m
	}
	v := links.unique(row).check
	if v == nil || v.Check.Layer != "application" || v.AlternateSHA256 == "" {
		return m
	}
	switch checkSignal(v.Check) {
	case "observed", "issue", "unconfirmed":
	default:
		return m
	}
	host, _, err := net.SplitHostPort(m.Service.Entry)
	if err != nil {
		return m
	}
	service := *m.Service
	service.Entry = host + "#" + v.AlternateSHA256
	m.Service = &service
	return m
}

// Partition by observed receiver settings before checking each candidate
// with the shared comparator. Distinct direct path addresses in the same
// family may be compared. Translated services retain exact backend endpoints.
func qualityBucket(v PathRunView, m *evidence.ReceiverMeasurement) string {
	source, _ := protocol.ParseProbeAddress(m.Source)
	destination, _ := protocol.ParseProbeAddress(m.Destination)
	fields := []any{rankDirectionNames(v), m.Direction, m.Sender, m.Receiver, source.Is4(), destination.Is4()}
	if m.Service != nil {
		fields = append(fields, m.Source, m.Destination, m.Service, m.ServiceProfile, m.ServiceListener, m.Workload.Version)
	} else {
		fields = append(fields, m.Workload)
	}
	raw, _ := json.Marshal(fields)
	return protocol.Digest(raw)
}

// The history trend's RTTGroup includes endpoint addresses. For comparing
// selected alternative paths with different addresses, check the sender
// workload itself in addition to the qualified receiver group.
func qualitySenderSettings(v PathRunView, d PathDirectionResult) string {
	if d.RTTGroup == "" || d.SenderMeanRTTUS == 0 {
		return ""
	}
	for _, c := range v.Children {
		t := c.Command.Path
		if t == nil || t.Direction.Direction != d.Direction || t.Role != "sender" || c.Receipt == nil || c.Receipt.PathResult == nil {
			continue
		}
		mean, settings := evidence.SingleStreamSenderRTT(c.Receipt.PathResult.Report)
		if mean == d.SenderMeanRTTUS && settings.ComparableSingleTCP() {
			raw, _ := json.Marshal(settings)
			return protocol.Digest(raw)
		}
	}
	return ""
}

func compareQualityRows(ids []string, reads map[string]pathRankingRead, from, until, at time.Time, comparable bool, connections ...QualityStability) []QualityComparison {
	rows := []QualityComparison{}
	type sample struct {
		index     int
		direction PathDirectionResult
	}
	var samples []sample
	reports := map[string]int{}
	attachments := map[string]string{}
	changed := map[string]bool{}
	for _, id := range ids {
		r, ok := reads[id]
		if !ok {
			rows = append(rows, QualityComparison{RunID: id, State: "not_found"})
			continue
		}
		for _, d := range r.View.Directions {
			row := qualityRow(r, d, from, until, at)
			if d.Receiver != nil && d.Receiver.ReportSHA256 != "" {
				reports[d.Receiver.ReportSHA256]++
			}
			if row.State == "qualified" {
				samples = append(samples, sample{len(rows), d})
				key := row.ScopeSHA256 + row.Direction
				if prev, seen := attachments[key]; seen && prev != row.AttachmentSHA256 {
					changed[key] = true
				}
				attachments[key] = row.AttachmentSHA256
			}
			rows = append(rows, row)
		}
	}

	type group struct {
		reference *evidence.ReceiverMeasurement
		members   []int
		senders   map[string][]int
		fastest   float64
	}
	groups := []*group{}
	buckets := map[string]*group{}
	links := indexQuality(connections)
	for _, selected := range samples {
		row, d := &rows[selected.index], selected.direction
		m := d.Receiver
		switch {
		case reports[m.ReportSHA256] > 1:
			row.State = "duplicate_receiver_capture"
			continue
		case changed[row.ScopeSHA256+row.Direction]:
			row.State = "attachment_changed"
			continue
		case !comparable:
			row.State = "comparison_context_unasserted"
			continue
		}
		v := reads[row.RunID].View
		normalized := links.comparisonInput(row, *m)
		m = &normalized
		key := qualityBucket(v, m)
		g := buckets[key]
		if g == nil {
			g = &group{reference: m, senders: map[string][]int{}}
			buckets[key] = g
			groups = append(groups, g)
		} else {
			match := evidence.ReceiverPathRankingComparison(*g.reference, *m)
			if match != "matching_parameters" && match != "matching_workload_distinct_path_endpoints" {
				row.State = "single_sample"
				continue
			}
		}
		if settings := qualitySenderSettings(v, d); settings != "" && row.RTTMS != nil {
			g.senders[settings] = append(g.senders[settings], selected.index)
		}
		g.members = append(g.members, selected.index)
		g.fastest = max(g.fastest, m.GoodputBPS)

	}
	number, latencyGroup := 0, 0
	for _, g := range groups {
		if len(g.members) < 2 {
			rows[g.members[0]].State = "single_sample"
			continue
		}
		number++
		for _, i := range g.members {
			row := &rows[i]
			row.Group = number
			row.BestSpeed = *row.GoodputBPS == g.fastest
		}
		// A missing TCP observation must not invalidate other comparable
		// senders. Assign stable subgroups in selection order.
		byIndex := map[int][]int{}
		for _, indices := range g.senders {
			if len(indices) > 1 {
				byIndex[indices[0]] = indices
			}
		}
		for _, i := range g.members {
			indices := byIndex[i]
			if len(indices) == 0 {
				continue
			}
			latencyGroup++
			low := *rows[i].RTTMS
			for _, j := range indices {
				low = min(low, *rows[j].RTTMS)
			}
			for _, j := range indices {
				rows[j].LatencyGroup = latencyGroup
				rows[j].BestLatency = *rows[j].RTTMS == low
			}
		}
	}
	return rows
}
