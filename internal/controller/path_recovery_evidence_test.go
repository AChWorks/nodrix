package controller

import (
	"testing"
	"time"
)

func recoveryFixture(id, plan string, at time.Time) pathRankingRead {
	r := rankFixture(id, plan, 100, 100, at)
	for i := range r.View.Directions {
		r.View.Directions[i].Receiver.Bytes = 25
	}
	return r
}

func TestRecoveryEvidenceIndependentScopes(t *testing.T) {
	at := time.Now().UTC()
	primary := recoveryFixture("primary-run", "baseline", at)
	active := recoveryFixture("active-run", "active", at)
	alt := recoveryFixture("replacement-run", "replacement", at)
	// Future node replacement: independently qualify an actual different
	// declared node. This is NOT cross-node service equivalence or a plan.
	for i := range alt.View.Intent.Directions {
		d := &alt.View.Intent.Directions[i]
		if d.Sender.Node == "node-a" {
			d.Sender.Node = "node-c"
			alt.View.Directions[i].Receiver.Sender.Node = "node-c"
		}
		if d.Receiver.Node == "node-a" {
			d.Receiver.Node = "node-c"
			alt.View.Directions[i].Receiver.Receiver.Node = "node-c"
		}
	}
	for i := range alt.View.Children {
		task := alt.View.Children[i].Command.Path
		for _, d := range alt.View.Intent.Directions {
			if d.Direction == task.Direction.Direction {
				task.Direction = d
			}
		}
	}
	q := RecoveryPathEvidenceQuery{Candidates: []RecoveryPathSelection{
		{ID: "primary", Expected: primary.View.Intent, RunIDs: []string{"primary-run"}},
		{ID: "active", Expected: active.View.Intent, RunIDs: []string{"active-run"}},
		{ID: "replacement", Expected: alt.View.Intent, RunIDs: []string{"replacement-run"}},
	}, MaxAge: time.Minute, MinimumSamples: 1}
	if err := q.validate(); err != nil {
		t.Fatal(err)
	}
	got := assessRecoveryPaths(q, map[string]pathRankingRead{"active-run": active, "replacement-run": alt}, at, "epoch", "writer")
	if got.Candidates[0].Reason != "run_not_found" || got.Candidates[1].State != "payload_qualified" || got.Candidates[2].State != "payload_qualified" {
		t.Fatal(got)
	}
	if got.Candidates[2].Evidence.ParetoFront != nil || got.Candidates[2].Evidence.Directions[0].ParetoFront != nil {
		t.Fatal("manufactured cross-candidate ranking")
	}
	// A primary with a response in one direction cannot borrow the active
	// or replacement's positive receiver outcome in the other direction.
	primary.View.Directions[1].Receiver = nil
	primary.View.Directions[1].State = "partial"
	got = assessRecoveryPaths(q, map[string]pathRankingRead{"primary-run": primary, "active-run": active, "replacement-run": alt}, at, "epoch", "writer")
	if got.Candidates[0].State != "unqualified" || got.Candidates[1].State != "payload_qualified" || got.Candidates[2].State != "payload_qualified" {
		t.Fatal(got)
	}
	q.Candidates[0].RunIDs = nil
	got = assessRecoveryPaths(q, map[string]pathRankingRead{"active-run": active, "replacement-run": alt}, at, "epoch", "writer")
	if got.Candidates[0].Reason != "no_selected_runs" || got.Candidates[0].Evidence != nil {
		t.Fatal(got)
	}
}

func TestRecoveryEvidenceExactFreshPositiveScope(t *testing.T) {
	at := time.Now().UTC()
	for _, tc := range []struct {
		name, reason string
		change       func(*pathRankingRead)
	}{
		{"recent_receipt_old_admission", "acquisition_window_stale", func(r *pathRankingRead) { r.View.CreatedAt = at.Add(-2 * time.Minute) }},
		{"future_admission", "admission_time_unknown", func(r *pathRankingRead) { r.View.CreatedAt = at.Add(time.Second) }},
		{"zero_receiver_bytes", "positive_receiver_payload_unqualified", func(r *pathRankingRead) { r.View.Directions[0].Receiver.Bytes = 0 }},
		{"zero_goodput", "positive_receiver_payload_unqualified", func(r *pathRankingRead) { r.View.Directions[0].Receiver.GoodputBPS = 0 }},
		{"changed_scope", "selected_scope_changed", func(r *pathRankingRead) { r.View.Intent.Revision++ }},
		{"receipt_before_admission", "receipt_precedes_admission_or_unknown", func(r *pathRankingRead) { r.View.Children[0].FinishedAt = rankPtr(at.Add(-10 * time.Second)) }},
		{"revoked_node", "partial_or_incomparable", func(r *pathRankingRead) { r.Scope = "node_not_current" }},
		{"unknown_attachment", "partial_or_incomparable", func(r *pathRankingRead) { r.View.Children[0].Command.Path.Direction.Receiver.Interface = "lo" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := recoveryFixture("run", "baseline", at)
			q := RecoveryPathEvidenceQuery{Candidates: []RecoveryPathSelection{{ID: "candidate", Expected: r.View.Intent, RunIDs: []string{"run"}}}, MaxAge: time.Minute, MinimumSamples: 1}
			tc.change(&r)
			got := assessRecoveryPaths(q, map[string]pathRankingRead{"run": r}, at, "epoch", "writer").Candidates[0]
			if got.State != "unqualified" || got.Reason != tc.reason {
				t.Fatalf("%+v", got)
			}
		})
	}
}

func TestRecoveryEvidenceRepeatAndPolicy(t *testing.T) {
	at := time.Now().UTC()
	a := recoveryFixture("a", "baseline", at)
	b := recoveryFixture("b", "baseline", at)
	other := recoveryFixture("other", "other", at)
	q := RecoveryPathEvidenceQuery{Candidates: []RecoveryPathSelection{{ID: "a", Expected: a.View.Intent, RunIDs: []string{"a", "b"}}, {ID: "other", Expected: other.View.Intent, RunIDs: []string{"other"}}}, MaxAge: time.Minute, MinimumSamples: 2}
	reads := map[string]pathRankingRead{"a": a, "b": b, "other": other}
	got := assessRecoveryPaths(q, reads, at, "epoch", "writer")
	if got.Candidates[0].State != "payload_qualified" || got.Candidates[1].Reason != "insufficient_selected_samples" {
		t.Fatal(got)
	}
	q.MinimumSamples = 1
	q.Constraints = []PathRankingConstraint{{PathRankingMetric: PathRankingMetric{"a_to_b", "goodput_min_bps"}, Minimum: rankPtr(float64(101))}}
	got = assessRecoveryPaths(q, reads, at, "epoch", "writer")
	if got.Candidates[0].Reason != "constraint_not_met" || got.Candidates[1].Reason != "constraint_not_met" {
		t.Fatal(got)
	}
	q.Constraints = nil
	other.View.Directions[0].Receiver.ReportSHA256 = a.View.Directions[0].Receiver.ReportSHA256
	got = assessRecoveryPaths(q, reads, at, "epoch", "writer")
	for _, c := range got.Candidates {
		if c.Reason != "receiver_capture_not_unique" {
			t.Fatal(got)
		}
	}
	q.Candidates[1].RunIDs = []string{"a"}
	if q.validate() == nil {
		t.Fatal("same retained run assigned twice")
	}
}
