package controller

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"time"

	"github.com/AChWorks/nodrix/internal/evidence"
)

// IncidentRun is compact provenance for a contiguous confirmation run.
// Endpoints address exact publications. ChainSHA256 commits to every
// ordered endpoint pair; the raw observations remain in telemetry history.
// After raw pruning this is a record of the decision, not a second
// reconstructable measurement history.
type IncidentRun struct {
	Condition   string
	First, Last evidence.IncidentEndpoint
	Intervals   int64
	ChainSHA256 string
}

func appendIncidentString(dst []byte, s string) []byte {
	dst = binary.BigEndian.AppendUint64(dst, uint64(len(s)))
	return append(dst, s...)
}
func appendIncidentEndpoint(dst []byte, e evidence.IncidentEndpoint) []byte {
	dst = appendIncidentString(dst, e.Reference.Stream)
	dst = appendIncidentString(dst, e.Reference.PayloadSHA256)
	dst = appendIncidentString(dst, e.NativeSeries)
	dst = binary.BigEndian.AppendUint64(dst, e.NativeSequence)
	for _, n := range []int64{e.Reference.Sequence, e.Reference.ReceivedAt.Unix(),
		int64(e.Reference.ReceivedAt.Nanosecond()), e.Window.StartNS, e.Window.EndNS} {
		dst = binary.BigEndian.AppendUint64(dst, uint64(n))
	}
	return dst
}
func incidentDigest(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func extendIncidentRun(run *IncidentRun, e evidence.IncidentEdge) *IncidentRun {
	if run == nil || run.Condition != e.State || !run.Last.Same(e.From) {
		run = &IncidentRun{Condition: e.State, First: e.From}
	}
	// Stack scratch covers ordinary identities; append grows for larger
	// identities without limiting their length or changing the digest.
	var scratch [1024]byte
	data := appendIncidentString(scratch[:0], "nodrix-incident-run-v1")
	data = appendIncidentString(data, run.ChainSHA256)
	data = appendIncidentString(data, run.Condition)
	data = appendIncidentEndpoint(data, e.From)
	data = appendIncidentEndpoint(data, e.To)
	run.Last = e.To
	run.Intervals++
	run.ChainSHA256 = incidentDigest(data)
	return run
}
func (r *IncidentRun) confirms(duration time.Duration) bool {
	if r == nil {
		return false
	}
	elapsed := evidence.IncidentElapsed(r.First, r.Last)
	return elapsed != nil && elapsed.MinNS >= int64(duration)
}
func (r IncidentRun) same(other IncidentRun) bool {
	return r.Condition == other.Condition && r.First.Same(other.First) &&
		r.Last.Same(other.Last) && r.Intervals == other.Intervals && r.ChainSHA256 == other.ChainSHA256
}

// IncidentTransition records historical interval or sampled observation
// decisions, neither eligible for live delivery. Its sequence is allocated under the per-domain checkpoint
// lock and committed atomically with state, not a global commit cursor.
// Opened/resolved carry the exact confirmation proof.
type IncidentTransition struct {
	Path                      *PathIncidentEvidence `json:",omitempty"`
	Sequence                  int64                 `json:"-"`
	IncidentID, State, Reason string
	EvidenceMode              string
	SnapshotAt                time.Time
	Run                       *IncidentRun               `json:",omitempty"`
	Edge                      *evidence.IncidentEdge     `json:",omitempty"`
	Previous                  *evidence.IncidentEndpoint `json:",omitempty"`
	Probe                     *ProbeHealthRun            `json:",omitempty"`
	ProbePrevious             *ProbeHealthEndpoint       `json:",omitempty"`
}

type IncidentCheckpoint struct {
	Last                  *evidence.IncidentEdge `json:",omitempty"`
	AnchorLost            bool
	Pending               *IncidentRun `json:",omitempty"`
	ActiveID, ActiveState string
	EventSequence         int64
	Probe                 *ProbeHealthCheckpoint `json:",omitempty"`
}

type incidentEvidenceView interface {
	Len() int
	Edge(int) evidence.IncidentEdge
	AnchorStatus(context.Context, evidence.IncidentEdge) (string, error)
}

// Pending duration is not a committed condition. Requalify its exact
// chain against the current retained snapshot before extending it. If
// late evidence or pruning changed the chain, only a fresh confirmed
// span can establish the next transition.
func requalifyPending(ctx context.Context, v incidentEvidenceView, pending *IncidentRun) (*IncidentRun, error) {
	if pending == nil {
		return nil, nil
	}
	var run *IncidentRun
	for i := 0; i < v.Len(); i++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		e := v.Edge(i)
		// Do not backfill earlier time or extend the pending span
		// beyond the previously committed endpoint. Only an eligible
		// suffix ending at that exact endpoint can still contribute.
		if e.From.Window.StartNS < pending.First.Window.StartNS {
			continue
		}
		if e.To.Window.EndNS > pending.Last.Window.EndNS {
			break
		}
		if !e.IdentityKnown || e.State != pending.Condition {
			run = nil
			continue
		}
		run = extendIncidentRun(run, e)
		if e.To.Same(pending.Last) {
			return run, nil
		}
	}
	return nil, ctx.Err()
}

type incidentAdvance struct {
	Checkpoint                                 IncidentCheckpoint
	Transitions                                []IncidentTransition
	Processed, ReplayedOrOlder, IgnoredOverlap int
	AnchorStatus                               string
	PendingInvalidated                         bool
}

// Advance from a committed native watermark, not from receipt or wall
// clock order. Older publications cannot rewrite committed historical
// decisions or create duplicates after prefix pruning. New qualified
// runs can open separately; only exact anchored continuation can resolve.
func advanceIncidents(ctx context.Context, c IncidentCheckpoint, v incidentEvidenceView, p evidence.ThresholdPolicy,
	snapshot time.Time, makeID func(IncidentRun) string) (incidentAdvance, error) {
	out := incidentAdvance{Checkpoint: c, Transitions: []IncidentTransition{}, AnchorStatus: "no_anchor"}
	// A previous checkpoint is a detached input; no alias may mutate it.
	if c.Pending != nil {
		copy := *c.Pending
		c.Pending = &copy
	}
	emit := func(state, reason string, edge *evidence.IncidentEdge, run *IncidentRun) {
		c.EventSequence++
		event := IncidentTransition{Sequence: c.EventSequence, IncidentID: c.ActiveID, State: state, Reason: reason, EvidenceMode: "historical",
			SnapshotAt: snapshot, Edge: edge, Run: run}
		if c.Last != nil {
			prev := c.Last.To
			event.Previous = &prev
		}
		out.Transitions = append(out.Transitions, event)
		c.ActiveState = state
	}
	lose := func(reason string, e *evidence.IncidentEdge) {
		c.Pending = nil
		if c.ActiveID != "" {
			emit("unresolved", reason, e, nil)
			c.ActiveID, c.ActiveState = "", ""
		}
		c.AnchorLost = true
	}
	if c.Last != nil && !c.AnchorLost {
		status, err := v.AnchorStatus(ctx, *c.Last)
		if err != nil {
			return incidentAdvance{}, err
		}
		out.AnchorStatus = status
		switch status {
		case "retained", "prefix_not_retained":
		default:
			lose(status, nil)
		}
	} else if c.AnchorLost {
		out.AnchorStatus = "continuity_lost"
	}
	if c.Pending != nil {
		run, err := requalifyPending(ctx, v, c.Pending)
		if err != nil {
			return incidentAdvance{}, err
		}
		if run == nil || !run.same(*c.Pending) {
			c.Pending = run
			out.PendingInvalidated = true
		}
	}
	for i := 0; i < v.Len(); i++ {
		if err := ctx.Err(); err != nil {
			return incidentAdvance{}, err
		}
		e := v.Edge(i)
		if c.Last != nil {
			if e.To.Window.EndNS <= c.Last.To.Window.EndNS {
				out.ReplayedOrOlder++
				continue
			}
			if !c.Last.To.Same(e.From) {
				// This edge spans previously committed native time.
				// It is not new forward evidence. Do not bridge it.
				if e.From.Window.StartNS < c.Last.To.Window.EndNS {
					lose("late_overlap", &e)
					out.IgnoredOverlap++
					continue
				}
				lose("acquisition_gap", &e)
			}
		}
		out.Processed++
		if !e.IdentityKnown {
			lose("metric_unqualified", &e)
			c.Last = &e
			continue
		}
		c.AnchorLost = false
		switch e.State {
		case "breach":
			if c.ActiveID == "" {
				c.Pending = extendIncidentRun(c.Pending, e)
				if c.Pending.confirms(p.OpenFor) {
					c.ActiveID = makeID(*c.Pending)
					emit("open", "condition_confirmed", nil, c.Pending)
					c.Pending = nil
				}
			} else {
				c.Pending = nil
				if c.ActiveState == "unconfirmed" {
					emit("open", "condition_reconfirmed", &e, nil)
				}
			}
		case "clear":
			if c.ActiveID == "" {
				c.Pending = nil
				break
			}
			c.Pending = extendIncidentRun(c.Pending, e)
			if c.Pending.confirms(p.RecoverFor) {
				emit("resolved", "recovery_confirmed", nil, c.Pending)
				c.Pending = nil
				c.ActiveID, c.ActiveState = "", ""
			}
		case "hold":
			c.Pending = nil
		case "unknown":
			c.Pending = nil
			if c.ActiveID != "" && c.ActiveState != "unconfirmed" {
				emit("unconfirmed", e.Reason, &e, nil)
			}
		default:
			return incidentAdvance{}, errors.New("unknown qualified incident classification")
		}
		c.Last = &e
	}
	out.Checkpoint = c
	return out, ctx.Err()
}
