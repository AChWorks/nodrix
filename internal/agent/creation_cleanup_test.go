package agent

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/protocol"
)

type freshCreationFixture struct {
	*lifecycleFixture
	uncertain bool
}

func (a *freshCreationFixture) EnsureCreated(ctx context.Context, v protocol.Resource) (engine.InstanceObservation, error) {
	before, err := a.ObserveInstance(ctx, v)
	if err != nil || before.Owned {
		return engine.InstanceObservation{}, err
	}
	if err = a.Ensure(ctx, v); err != nil {
		return engine.InstanceObservation{}, err
	}
	return a.ObserveInstance(ctx, v)
}
func (a *freshCreationFixture) RemoveCreated(ctx context.Context, v protocol.Resource, selected engine.InstanceObservation) error {
	before, err := a.ObserveInstance(ctx, v)
	if err != nil || before != selected {
		return engine.NoEffect(engine.ErrForeign)
	}
	if a.uncertain {
		return errors.New("fixture result lost before verified removal")
	}
	return a.Remove(ctx, v)
}

func TestCreationCleanupJournal(t *testing.T) {
	ctx := context.Background()
	a := &freshCreationFixture{lifecycleFixture: &lifecycleFixture{states: map[string]engine.InstanceObservation{}, calls: map[string]int{}}}
	path := filepath.Join(t.TempDir(), "journal.db")
	reopen := func() *Journal {
		j, e := Open(ctx, path, "node-a", "epoch-a", engine.Registry{"backhaul": a})
		if e != nil {
			t.Fatal(e)
		}
		return j
	}
	j := reopen()
	defer func() { j.Close() }()
	v := repairSpec()
	run := func(c protocol.Command, proof bool, want string) protocol.Receipt {
		t.Helper()
		r, e := j.execute(ctx, c, "remote", nil, false, false, proof)
		if e != nil || r.State != want || r.ValidateFor(c, "remote") != nil {
			t.Fatalf("%s: receipt=%+v err=%v want=%s", c.ID, r, e, want)
		}
		return r
	}
	guarded := func(c protocol.Command, r protocol.Receipt) protocol.Command {
		t.Helper()
		g, ok := r.CleanupSelection(c, "pair")
		if !ok {
			t.Fatal("fresh creation proof missing")
		}
		out := cmd(g.OperationID(), "remove", c.Resource, c.Fence)
		out.CreationCleanup = &g
		out.Version = out.WireVersion()
		if err := out.Validate(); err != nil {
			t.Fatal(err)
		}
		if out.ResourceFeatureSupported(nil) || !out.ResourceFeatureSupported(protocol.ResourceFeatures()) {
			t.Fatal("guarded removal feature not negotiated")
		}
		return out
	}
	first := cmd("first", "ensure", v, 0)
	proof := run(first, true, "verified")
	if !proof.HasCreationProof(first) {
		t.Fatal("first native creation not proved")
	}
	if again := run(first, false, "verified"); !again.Equal(proof) {
		t.Fatal("exact replay lost creation proof")
	}
	cleanup := guarded(first, proof)
	reuse := cmd("reuse", "ensure", v, 0)
	if r := run(reuse, true, "verified"); r.HasCreationProof(reuse) || r.CreationNativeIdentity != "" {
		t.Fatal("reused instance mislabeled fresh")
	}
	run(cleanup, true, "rejected")
	if a.calls["remove:"+v.Key()] != 0 {
		t.Fatal("reused instance removed")
	}
	run(cmd("ordinary-remove", "remove", v, 0), true, "verified")
	second := cmd("second", "ensure", v, 0)
	proof = run(second, true, "verified")
	cleanup = guarded(second, proof)
	// A same-spec native replacement invalidates exact original proof.
	if e := a.Ensure(ctx, v); e != nil {
		t.Fatal(e)
	}
	run(cleanup, true, "rejected")
	if a.calls["remove:"+v.Key()] != 1 {
		t.Fatal("native replacement removed")
	}
	run(cmd("ordinary-remove-second", "remove", v, 0), true, "verified")
	third := cmd("third", "ensure", v, 0)
	proof = run(third, true, "verified")
	cleanup = guarded(third, proof)
	a.uncertain = true
	run(cleanup, true, "uncertain")
	run(cmd("blocked-by-pending", "ensure", v, 0), true, "rejected")
	run(cmd("reconcile-cleanup", "reconcile", v, 0), true, "verified")
	run(cleanup, true, "rejected")
	a.uncertain = false
	// Ordinary use and repair remain available after exact reconciliation.
	run(cmd("reuse-after-reconcile", "ensure", v, 0), true, "verified")
	run(cmd("ordinary-remove-third", "remove", v, 0), true, "verified")
	fourth := cmd("fourth", "ensure", v, 0)
	proof = run(fourth, true, "verified")
	cleanup = guarded(fourth, proof)
	j.Close()
	j = reopen()
	r := run(cleanup, true, "verified")
	if r.Observed != "absent" {
		t.Fatal("absence not verified")
	}
	if again := run(cleanup, true, "verified"); !again.Equal(r) {
		t.Fatal("changed replay")
	}
	if a.calls["remove:"+v.Key()] != 4 {
		t.Fatal("unexpected removal count", a.calls)
	}
	var version int
	if e := j.db.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); e != nil || version != journalCreationCleanup {
		t.Fatal("incompatible durable marker", version, e)
	}
	j.Close()
	j = reopen()
	run(cleanup, true, "verified")
	// A peer which did not negotiate proof still gets ordinary Ensure.
	legacy := cmd("legacy", "ensure", v, 0)
	if r := run(legacy, false, "verified"); r.CreationNativeIdentity != "" {
		t.Fatal("legacy receipt changed")
	}
	t.Log("R1_CREATION_CLEANUP_AGENT_PROOF_REPLAY_REUSE_RECONCILE_PASS")
}
