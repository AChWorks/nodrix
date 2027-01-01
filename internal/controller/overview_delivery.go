package controller

import (
	"context"
	"slices"
	"time"

	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

// Owner overview only. The strip is a sequence of retained attempts,
// not an evenly sampled time axis or a count of downtime.
type DeliverySamples struct {
	Check      ConnectionCheck
	Outcomes   []string
	Successful int
}

func (s *Store) overviewDelivery(ctx context.Context, tx pgx.Tx, at time.Time, rows []ConnectionSummary, groups [][]CreationPairMember, tiles []OverviewConnectionTile) error {
	r := QualityReport{AsOf: at}
	for _, row := range rows {
		r.Connections = append(r.Connections, QualityStability{Kind: row.Kind, ID: row.ID})
	}
	configs := make([][]*protocol.ProbeConfiguration, len(rows))
	err := s.projectConnectionChecks(ctx, tx, at, s.DiscoveryPolicy(), rows, groups, nil, false, func(i int, c ConnectionCheck, config *protocol.ProbeConfiguration) {
		sel := &r.Connections[i]
		sel.Checks = append(sel.Checks, newQualityCheck(c, config, 0))
		if c.Layer != "application" {
			return
		}
		configs[i] = append(configs[i], config)
		tiles[i].Samples = append(tiles[i].Samples, DeliverySamples{Check: c})
	})
	if err != nil {
		return err
	}
	for i, row := range rows {
		tiles[i].Delivery = "unmeasured"
		if row.Health != nil {
			tiles[i].Delivery = row.Health.Application
		}
	}
	if !slices.ContainsFunc(r.Connections, func(c QualityStability) bool { return len(c.Checks) > 0 }) {
		return nil
	}
	if err := s.readDeliverySamples(ctx, tx, at, tiles, configs); err != nil {
		return err
	}
	page, err := s.listPathRunsFrom(ctx, tx, at, BrowseQuery{Limit: s.operatingDefaults().JobPreview})
	if err != nil {
		return err
	}
	var q QualityQuery
	q.Until = at.Add(time.Nanosecond)
	for _, run := range page.Items {
		q.RunIDs = append(q.RunIDs, run.ID)
	}
	r.Measurements, err = s.compareQuality(ctx, tx, at, q, nil, nil)
	if err != nil {
		return err
	}
	r.score()
	for i := range tiles {
		tiles[i].Latest = r.LatestFor(tiles[i].Kind, tiles[i].ID)
	}
	return nil
}

// Preserve the existing twelve-attempt strip and stop each strip at its
// first definition change. Resolve every strip in a single ordered read.
func (s *Store) readDeliverySamples(ctx context.Context, tx pgx.Tx, at time.Time, tiles []OverviewConnectionTile, configs [][]*protocol.ProbeConfiguration) error {
	var nodes, resources []string
	var targets []*DeliverySamples
	var definitions []probeDefinitionKey
	for i := range tiles {
		for j := range tiles[i].Samples {
			v := &tiles[i].Samples[j]
			nodes, resources = append(nodes, v.Check.Node), append(resources, protocol.TelemetryProbePrefix+v.Check.ID)
			targets = append(targets, v)
			definitions = append(definitions, definitionKey(configs[i][j]))
		}
	}
	if len(targets) == 0 {
		return nil
	}
	rows, err := tx.Query(ctx, `SELECT k.ord,o.received_at,o.stream,o.sequence,o.payload_sha256,o.payload
FROM unnest($1::text[],$2::text[]) WITH ORDINALITY k(node,resource,ord)
CROSS JOIN LATERAL (SELECT received_at,stream,sequence,payload_sha256,payload FROM telemetry_observations
 WHERE node=k.node AND epoch=$3 AND resource=k.resource AND received_at<=$4
 ORDER BY received_at DESC,stream DESC,sequence DESC LIMIT 12) o
ORDER BY k.ord,o.received_at DESC,o.stream DESC,o.sequence DESC`, nodes, resources, s.epoch, at)
	if err != nil {
		return err
	}
	defer rows.Close()
	var stopped int64
	for rows.Next() {
		var ord int64
		var ref evidence.ObservationRef
		var raw pgtype.DriverBytes
		if err := rows.Scan(&ord, &ref.ReceivedAt, &ref.Stream, &ref.Sequence, &ref.PayloadSHA256, &raw); err != nil {
			return err
		}
		if ord == stopped {
			continue
		}
		v := targets[ord-1]
		o, err := evidence.DecodeRetainedObservation[evidence.ProbeEvidence](v.Check.Node, s.epoch, resources[ord-1], ref, raw)
		if err != nil {
			return err
		}
		if !definitions[ord-1].matches(&o) {
			stopped = ord
			continue
		}
		state, _ := classifyProbeOutcome(o)
		if state == "response_observed" {
			v.Successful++
		}
		v.Outcomes = append(v.Outcomes, state)
	}
	for _, v := range targets {
		slices.Reverse(v.Outcomes)
	}
	return rows.Err()
}

// Keep both directions independent. Only the exact dependency and
// initiator match from the shared report may put a rate on a path.
func (r QualityReport) LatestFor(kind, id string) []QualityComparison {
	var out []QualityComparison
	for _, m := range r.Measurements {
		if id == "" || m.ConnectionKind != kind || m.ConnectionID != id || m.GoodputBPS == nil || m.ReceivedAt == nil {
			continue
		}
		n := slices.IndexFunc(out, func(v QualityComparison) bool {
			return v.Sender == m.Sender && v.Receiver == m.Receiver && v.Protocol == m.Protocol
		})
		if n < 0 {
			out = append(out, m)
		} else if m.ReceivedAt.After(*out[n].ReceivedAt) {
			out[n] = m
		}
	}
	return out
}

func (tile OverviewConnectionTile) LocalReady() bool {
	return len(tile.NativeEvidence) > 0 && !slices.ContainsFunc(tile.NativeEvidence, func(m ConnectionListMember) bool {
		return m.State != "local_ready"
	})
}

// Issue returns the most recently observed application problem in this
// snapshot. Keep all directions in Samples, including missing observations.
func (tile OverviewConnectionTile) Issue() *ConnectionCheck {
	var latest *ConnectionCheck
	for i := range tile.Samples {
		c := &tile.Samples[i].Check
		if checkSignal(*c) == "issue" && (latest == nil || c.ObservedAt.After(latest.ObservedAt)) {
			latest = c
		}
	}
	return latest
}

// DeliveryPreview shares the existing connection list projection with the
// owner's job history. No telemetry, measurement comparisons or per-job reads.
func (s *Store) DeliveryPreview(ctx context.Context, node string) (BrowsePage[OverviewConnectionTile], error) {
	page, err := s.ListConnections(ctx, BrowseQuery{State: "active", Node: node, Limit: s.operatingDefaults().ConnectionPreview})
	out := BrowsePage[OverviewConnectionTile]{AsOf: page.AsOf, NextCursor: page.NextCursor}
	if err != nil {
		return out, err
	}
	for _, row := range page.Items {
		tile := OverviewConnectionTile{Kind: row.Kind, ID: row.ID, Name: row.Name}
		for _, check := range row.Checks {
			if check.Layer == "application" && checkSignal(check) == "issue" {
				tile.Samples = append(tile.Samples, DeliverySamples{Check: check})
			}
		}
		if tile.Issue() != nil {
			out.Items = append(out.Items, tile)
		}
	}
	return out, nil
}

// Count affected preview paths once, including a mixed result only if
// an application check actually observed a problem.
func (o MonitoringOverview) DeliveryIssues() int {
	n := 0
	for _, tile := range o.ConnectionPreview {
		if tile.Delivery == "issue" || tile.Issue() != nil {
			n++
		}
	}
	return n
}

func (o MonitoringOverview) Responding() int {
	n := 0
	for _, tile := range o.ConnectionPreview {
		if tile.Delivery == "observed" {
			n++
		}
	}
	return n
}
