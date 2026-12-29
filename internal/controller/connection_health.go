package controller

import (
	"context"
	"sort"
	"time"

	"github.com/AChWorks/nodrix/internal/evidence"

	"github.com/jackc/pgx/v5"
)

// Layers describe only the visible checks. A socket, a peer session and
// a response from a configured receiver answer different questions.
func newConnectionHealth() *ConnectionHealth {
	return &ConnectionHealth{Application: "unmeasured", Endpoint: "unmeasured", Overlay: "unmeasured", Public: "unmeasured"}
}

func checkSignal(c ConnectionCheck) string {
	switch c.State {
	case "delivery_reply", "monitor_tcp_ok", "monitor_tls_ok", "monitor_ping_ok":
		return "observed"
	case "delivery_issue":
		return "issue"
	case "delivery_http_absent", "delivery_no_reply":
		return "unconfirmed"
	case "monitor_paused":
		return "paused"
	case "delivery_stale":
		return "stale"
	default:
		return "unknown"
	}
}

func (h *ConnectionHealth) include(c ConnectionCheck) {
	var layer *string
	switch c.Layer {
	case "application":
		layer = &h.Application
	case "endpoint":
		layer = &h.Endpoint
	case "overlay":
		layer = &h.Overlay
	default:
		return
	}
	mergeCheckSignal(layer, checkSignal(c))
}
func mergeCheckSignal(layer *string, signal string) {
	if *layer == "unmeasured" {
		*layer = signal
	} else if *layer != signal {
		*layer = "mixed"
	}
}

func canReadCheckHistory(p *accessPrincipal, v ConfiguredProbeHealth, c ConnectionCheck) bool {
	signal := checkSignal(c)
	if signal != "observed" && signal != "issue" {
		return false
	}
	r := v.RetainedProbe
	return r != nil && r.Qualified && sameProbeDefinition(v.Configuration, r.Observation) &&
		v.position != nil && v.position.order.Valid() && r.Observation.RuntimeOrder == v.position.order &&
		(p == nil || p.probeSpec("history", v.Node, v.Configuration.Effective.Spec) == nil)
}

type checkHistory struct {
	row, index int
	head       *evidence.ProbeEvidence
	samples    []checkSample
}
type checkSample struct {
	sequence uint64
	observed time.Time
	signal   string
}

// Bound the detail read independently of retention. Source sequence, never
// receipt order or wall time, orders events within the selected series.
func (s *Store) fillCheckHistory(ctx context.Context, tx pgx.Tx, rows []ConnectionSummary, history []checkHistory) error {
	if len(history) == 0 {
		return nil
	}
	var nodes, resources []string
	for _, h := range history {
		nodes = append(nodes, h.head.Node)
		resources = append(resources, h.head.Resource)
	}
	result, err := tx.Query(ctx, `SELECT k.ord,o.stream,o.sequence,o.received_at,o.payload_sha256,o.payload
 FROM unnest($1::text[],$2::text[]) WITH ORDINALITY k(node,resource,ord)
 CROSS JOIN LATERAL (
 SELECT stream,sequence,received_at,payload_sha256,payload FROM telemetry_observations
 WHERE node=k.node AND epoch=$3 AND resource=k.resource ORDER BY observed_at DESC LIMIT 64
 ) o`, nodes, resources, s.epoch)
	if err != nil {
		return err
	}
	defer result.Close()
	for result.Next() {
		var ord int
		var ref CounterObservationRef
		var raw []byte
		if err = result.Scan(&ord, &ref.Stream, &ref.Sequence, &ref.ReceivedAt, &ref.PayloadSHA256, &raw); err != nil {
			return err
		}
		h := &history[ord-1]
		if _, err = evidence.DecodeRetainedIdentity(h.head.Node, s.epoch, h.head.Resource, ref, raw); err != nil {
			return err
		}
		obs, e := evidence.DecodeProbeEvidence(raw)
		if e != nil {
			return e
		}
		h.add(obs)
	}
	if err = result.Err(); err != nil {
		return err
	}
	for _, h := range history {
		h.project(&rows[h.row].Checks[h.index])
	}
	return ctx.Err()
}

func (h *checkHistory) add(o evidence.ProbeEvidence) {
	a := h.head
	if !o.RuntimeOrder.Valid() || o.RuntimeOrder.Series != a.RuntimeOrder.Series || o.RuntimeOrder.Sequence > a.RuntimeOrder.Sequence {
		return
	}
	signal := "changed"
	if o.SpecSHA256 == a.SpecSHA256 && o.ConfigurationOrigin == a.ConfigurationOrigin && o.ConfigurationRevision == a.ConfigurationRevision {
		signal, _ = classifyProbeOutcome(o)
	}
	h.samples = append(h.samples, checkSample{o.RuntimeOrder.Sequence, o.ObservedAt, signal})
}

func (h checkHistory) project(c *ConnectionCheck) {
	samples := h.samples
	sort.Slice(samples, func(i, j int) bool { return samples[i].sequence > samples[j].sequence })
	if len(samples) == 0 || samples[0].sequence != h.head.RuntimeOrder.Sequence {
		return
	}
	var success, failure *time.Time
	for i, v := range samples {
		if i > 0 && (samples[i-1].sequence == v.sequence || samples[i-1].observed.Before(v.observed)) {
			return
		}
		if v.signal == "changed" {
			break
		}
		if failure != nil {
			continue
		}
		switch v.signal {
		case "response_observed":
			success = &samples[i].observed
		case "response_issue_observed":
			failure = &samples[i].observed
		}
	}
	if failure != nil {
		c.LastFailureAt = failure
		if checkSignal(*c) == "observed" {
			c.RecoveredAt = success
		}
	}
}
