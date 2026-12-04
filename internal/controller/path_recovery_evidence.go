package controller

import (
	"context"
	"errors"
	"time"

	"github.com/AChWorks/nodrix/internal/protocol"
)

// A recovery candidate is an independently selected immutable workload
// scope, not an endpoint derived from the current active path. The run ID
// and window are admission details; Expected's exact scope binds the
// revisions, endpoints, direction membership, workload and dependencies.
// This is internal evidence input, not an admitted effect policy.
type RecoveryPathSelection struct {
	ID       string           `json:"id"`
	Expected protocol.PathRun `json:"expected"`
	RunIDs   []string         `json:"run_ids"`
}
type RecoveryPathEvidenceQuery struct {
	Candidates     []RecoveryPathSelection `json:"candidates"`
	MaxAge         time.Duration           `json:"max_age_ns"`
	MinimumSamples uint                    `json:"minimum_samples"`
	Constraints    []PathRankingConstraint `json:"constraints,omitempty"`
}
type RecoveryPathEvidence struct {
	ID, ScopeSHA256      string
	State, Reason, RunID string
	Evidence             *PathRankingCandidate `json:",omitempty"`
}
type RecoveryPathEvidenceResult struct {
	AsOf                    time.Time
	Epoch, WriterGeneration string
	Candidates              []RecoveryPathEvidence
}

func (q RecoveryPathEvidenceQuery) validate() error {
	if len(q.Candidates) == 0 || q.MaxAge <= 0 || q.MinimumSamples == 0 {
		return errors.New("select recovery scopes and explicit positive evidence freshness and sample count")
	}
	ids, runs, scopes := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, c := range q.Candidates {
		scope := pathRankingScope(c.Expected)
		expected := c.Expected
		if expected.ID == "" {
			expected.ID = "recovery-template"
		}
		if !protocol.ValidID(c.ID) || ids[c.ID] || expected.Validate() != nil || scopes[scope] {
			return errors.New("select distinct valid candidate identities and exact workload scopes")
		}
		ids[c.ID], scopes[scope] = true, true
		for _, id := range c.RunIDs {
			if !protocol.ValidID(id) || runs[id] {
				return errors.New("select each run once across recovery candidates")
			}
			runs[id] = true
		}
		// Reuse metric constraint validation, including when no runs have yet
		// been retained. Unknown evidence is not invalid configuration.
		check := PathRankingQuery{ReferenceRunID: expected.ID, Candidates: []PathRankingSelection{{ID: c.ID, RunIDs: []string{expected.ID}}}, Constraints: q.Constraints}
		if err := check.Validate(); err != nil {
			return err
		}
	}
	return nil
}

// AssessRecoveryPaths qualifies each candidate against its OWN exact
// selected runs. A failed, stale or missing primary never makes an
// otherwise qualified alternative incomparable with itself. This does
// not prove current health, an active route, cross-node workload
// equivalence, service compatibility or permission to activate.
func (s *Store) AssessRecoveryPaths(ctx context.Context, q RecoveryPathEvidenceQuery) (RecoveryPathEvidenceResult, error) {
	if err := q.validate(); err != nil {
		return RecoveryPathEvidenceResult{}, err
	}
	tx, at, err := beginBrowse(ctx, s)
	if err != nil {
		return RecoveryPathEvidenceResult{}, err
	}
	defer tx.Rollback(ctx)
	groups := make([]PathRankingSelection, 0, len(q.Candidates))
	for _, c := range q.Candidates {
		groups = append(groups, PathRankingSelection{ID: c.ID, RunIDs: c.RunIDs})
	}
	reads, err := s.readRankingRuns(ctx, tx, groups)
	if err != nil {
		return RecoveryPathEvidenceResult{}, err
	}
	return assessRecoveryPaths(q, reads, at, s.epoch, s.writerGeneration), nil
}

func assessRecoveryPaths(q RecoveryPathEvidenceQuery, reads map[string]pathRankingRead, at time.Time, epoch, writer string) RecoveryPathEvidenceResult {
	out := RecoveryPathEvidenceResult{AsOf: at, Epoch: epoch, WriterGeneration: writer, Candidates: make([]RecoveryPathEvidence, 0, len(q.Candidates))}
	captures := map[string]int{}
	for _, r := range reads {
		for _, d := range r.View.Directions {
			if d.Receiver != nil && d.Receiver.ReportSHA256 != "" {
				captures[d.Receiver.ReportSHA256]++
			}
		}
	}
	age := q.MaxAge.Seconds()
	for _, c := range q.Candidates {
		v := RecoveryPathEvidence{ID: c.ID, ScopeSHA256: pathRankingScope(c.Expected), State: "unqualified", Reason: "no_selected_runs"}
		if len(c.RunIDs) == 0 {
			out.Candidates = append(out.Candidates, v)
			continue
		}
		selected := make(map[string]pathRankingRead, len(c.RunIDs))
		v.Reason = ""
		for _, id := range c.RunIDs {
			r, ok := reads[id]
			if ok {
				selected[id] = r
			}
			reason := ""
			switch {
			case !ok:
				reason = "run_not_found"
			case pathRankingScope(r.View.Intent) != v.ScopeSHA256:
				reason = "selected_scope_changed"
			// Controller admission is a conservative lower bound on acquisition
			// for a unique, correlated run. Recent receipt of an old run is not
			// recent measurement; no comparison of independent Agent wall clocks.
			case r.View.CreatedAt.IsZero() || r.View.CreatedAt.After(at):
				reason = "admission_time_unknown"
			case at.Sub(r.View.CreatedAt) > q.MaxAge:
				reason = "acquisition_window_stale"
			default:
				for _, d := range r.View.Directions {
					o := rankingObservation(r.View, d)
					switch {
					case o.Receiver == nil || o.Receiver.Bytes == 0 || o.Receiver.GoodputBPS <= 0:
						reason = "positive_receiver_payload_unqualified"
					case !protocol.ValidDigest(o.Receiver.ReportSHA256) || captures[o.Receiver.ReportSHA256] != 1:
						reason = "receiver_capture_not_unique"
					case o.OldestReceiptAt == nil || o.OldestReceiptAt.Before(r.View.CreatedAt):
						reason = "receipt_precedes_admission_or_unknown"
					}
					if reason != "" {
						break
					}
				}
			}
			if v.Reason == "" && reason != "" {
				v.Reason, v.RunID = reason, id
			}
		}
		// Apply the existing attachment, receipt, repeat, metric and parameter
		// semantics within each exact candidate; never pretend candidate-local
		// frontiers are a comparison across distinct service endpoints.
		ranked := rankRetainedPathSamples(PathRankingQuery{ReferenceRunID: c.RunIDs[0], Candidates: []PathRankingSelection{{ID: c.ID, RunIDs: c.RunIDs}}, ReceiptMaxAgeSeconds: &age, MinimumSamples: q.MinimumSamples, Constraints: q.Constraints}, selected, at, epoch, writer, true)
		candidate := ranked.Candidates[0]
		candidate.ParetoFront = nil
		for i := range candidate.Directions {
			candidate.Directions[i].ParetoFront = nil
		}
		v.Evidence = &candidate
		if v.Reason == "" {
			if candidate.State == "qualified" {
				v.State, v.Reason = "payload_qualified", "independent_retained_payload"
			} else {
				v.Reason = candidate.State
			}
		}
		out.Candidates = append(out.Candidates, v)
	}
	return out
}
