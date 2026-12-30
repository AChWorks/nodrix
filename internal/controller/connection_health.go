package controller

import (
	"cmp"
	"context"
	"slices"
	"time"

	"github.com/AChWorks/nodrix/internal/evidence"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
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
	row, index       int
	head             *evidence.ProbeEvidence
	ties             []checkSample
	previous         checkSample
	success, failure time.Time
	invalid          bool
}
type checkSample struct {
	sequence uint64
	observed time.Time
	signal   string
}

// Stream only authorized probe scopes through the resource/time index.
// A long run of successes must not hide the last retained failure.
func (s *Store) fillCheckHistory(ctx context.Context, tx pgx.Tx, rows []ConnectionSummary, history []checkHistory) error {
	if len(history) == 0 {
		return nil
	}
	var batch pgx.Batch
	for _, h := range history {
		batch.Queue(`SELECT stream,sequence,received_at,payload_sha256,payload FROM telemetry_observations
 WHERE node=$1 AND epoch=$2 AND resource=$3 ORDER BY observed_at DESC`, h.head.Node, s.epoch, h.head.Resource)
	}
	results := tx.SendBatch(ctx, &batch)
	defer results.Close()
	for _, h := range history {
		result, err := results.Query()
		if err != nil {
			return err
		}
		var ref CounterObservationRef
		var raw pgtype.DriverBytes
		_, err = pgx.ForEachRow(result, []any{&ref.Stream, &ref.Sequence, &ref.ReceivedAt, &ref.PayloadSHA256, &raw}, func() error {
			if err := ctx.Err(); err != nil {
				return err
			}
			obs, e := evidence.DecodeRetainedObservation[evidence.ProbeEvidence](h.head.Node, s.epoch, h.head.Resource, ref, raw)
			if e != nil {
				return e
			}
			if _, e = evidence.TelemetrySampleIdentity(obs); e != nil {
				return e
			}
			h.add(obs)
			return nil
		})
		if err != nil {
			return err
		}
		h.project(&rows[h.row].Checks[h.index])
	}
	return results.Close()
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
	if len(h.ties) > 0 && h.ties[0].observed.UnixMicro() != o.ObservedAt.UnixMicro() {
		h.flush()
	}
	h.ties = append(h.ties, checkSample{o.RuntimeOrder.Sequence, o.ObservedAt, signal})
}

// PostgreSQL timestamps have microsecond precision. Within each tie,
// restore descending acquisition order and verify the exact source times.
// Across groups the same series must agree with the index order. Never
// infer a recovery from receipt order, duplicate positions or a clock jump.
func (h *checkHistory) flush() {
	slices.SortFunc(h.ties, func(a, b checkSample) int { return cmp.Compare(b.sequence, a.sequence) })
	for _, v := range h.ties {
		prev := h.previous
		if prev.sequence == 0 {
			if v.sequence != h.head.RuntimeOrder.Sequence {
				h.invalid = true
			}
		} else if v.sequence >= prev.sequence || v.observed.After(prev.observed) {
			h.invalid = true
		}
		if prev.signal == "changed" {
			// Ignore the earlier definition, but reject positions crossing
			// back into the current suffix after a source clock regression.
			continue
		}
		h.previous = v
		if !h.failure.IsZero() {
			continue
		}
		switch v.signal {
		case "response_observed":
			h.success = v.observed
		case "response_issue_observed":
			h.failure = v.observed
		}
	}
	h.ties = h.ties[:0]
}

func (h *checkHistory) project(c *ConnectionCheck) {
	h.flush()
	if h.invalid || h.failure.IsZero() {
		return
	}
	failure := h.failure
	c.LastFailureAt = &failure
	if checkSignal(*c) == "observed" && !h.success.IsZero() {
		success := h.success
		c.RecoveredAt = &success
	}
}
