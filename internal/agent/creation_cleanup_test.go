package agent

import (
	"context"
	"errors"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/AChWorks/nodrix/internal/recovery"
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
		r, e := j.execute(ctx, c, "remote", nil, false, false, proof, false)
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

// Qualify the exact guarded command and fresh source receipt across the
// ordinary stopped-agent capture, staging and selected writer binding.
// No remote activation or native effect is performed on restored state.
func TestCreationCleanupOfflineRoundTrip(t *testing.T) {
	ctx := context.Background()
	for _, bound := range []bool{false, true} {
		name := "unbound"
		if bound {
			name = "bound"
		}
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			path := filepath.Join(root, "journal.db")
			a := &freshCreationFixture{lifecycleFixture: &lifecycleFixture{states: map[string]engine.InstanceObservation{}, calls: map[string]int{}}}
			registry := engine.Registry{"backhaul": a}
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			j, err := Open(ctx, path, "node-a", "epoch-a", registry)
			must(err)
			j.Close()
			legacySQLiteReader(t, path, "journal", "")
			generation := ""
			if bound {
				generation = protocol.Digest([]byte("selected-cleanup-writer"))
				_, err = BindWriterGeneration(ctx, path, "node-a", "epoch-a", "", generation)
				must(err)
			}
			j, err = Open(ctx, path, "node-a", "epoch-a", registry)
			must(err)
			origin := cmd("origin", "ensure", repairSpec(), 0)
			origin.WriterGeneration = generation
			proof, err := j.execute(ctx, origin, "remote", nil, false, false, true, false)
			must(err)
			guard, ok := proof.CleanupSelection(origin, "terminal-fixture")
			if !ok {
				t.Fatal("missing original proof")
			}
			c := cmd(guard.OperationID(), "remove", origin.Resource, 0)
			c.WriterGeneration = generation
			c.CreationCleanup = &guard
			c.Version = c.WireVersion()
			r, err := j.execute(ctx, c, "remote", nil, false, false, true, false)
			must(err)
			if r.State != "verified" || r.Observed != "absent" {
				t.Fatal("guarded remove did not settle", r.State, r.Detail)
			}
			expected := journalCreationCleanup
			if bound {
				expected = journalCreationCleanupBound
			}
			assertSQLiteVersion(t, j.db, expected)
			before, err := j.Outbox(ctx)
			must(err)
			if len(before) != 2 {
				t.Fatal("missing exact origin or cleanup evidence")
			}
			j.Close()
			sourceHash := fileDigest(t, path)
			legacySQLiteReader(t, path, "journal", "unsupported SQLite schema")
			if fileDigest(t, path) != sourceHash {
				t.Fatal("legacy reader changed guarded state")
			}
			backup := filepath.Join(root, "backup")
			manifest, err := BackupOfflineState(ctx, path, "node-a", "epoch-a", backup)
			must(err)
			if manifest.Components[0].SchemaVersion != expected {
				t.Fatal("backup lost reader boundary")
			}
			stage := filepath.Join(root, "stage")
			view, err := StageOfflineManagement(ctx, backup, stage, manifest)
			must(err)
			if view.Evidence == nil || view.Evidence.WriterGeneration != generation || len(view.Evidence.Operations) != 2 {
				t.Fatal("staging lost management evidence")
			}
			staged := filepath.Join(stage, recovery.AgentJournalMember)
			j, err = Open(ctx, staged, "node-a", "epoch-a", registry)
			must(err)
			got, err := j.Outbox(ctx)
			must(err)
			if !reflect.DeepEqual(got, before) {
				t.Fatal("staging changed exact saved operations or receipts")
			}
			replay, err := j.execute(ctx, c, "remote", nil, false, false, true, false)
			must(err)
			if !replay.Equal(r) || a.calls["remove:"+origin.Resource.Key()] != 1 {
				t.Fatal("restored exact replay caused a second native effect")
			}
			j.Close()
			successor := protocol.Digest([]byte("selected-cleanup-successor"))
			boundBackup := filepath.Join(root, "bound-backup")
			binding, boundManifest, err := BindAndBackupWriterGeneration(ctx, staged, "node-a", "epoch-a", boundBackup, generation, successor)
			must(err)
			if binding.Generation != successor || boundManifest.Components[0].SchemaVersion != journalCreationCleanupBound {
				t.Fatal("selected binding lost compatibility marker")
			}
			handover, err := StageWriterHandover(ctx, boundBackup, filepath.Join(root, "handover"), boundManifest)
			must(err)
			if handover.Generation != successor || handover.PreviousGeneration != generation || len(handover.Operations) != 2 {
				t.Fatal("handover lost retained history")
			}
			if fileDigest(t, path) != sourceHash {
				t.Fatal("capture or restore changed source")
			}
			t.Log("R1_CREATION_CLEANUP_AGENT_OFFLINE_ROUNDTRIP_PASS", name)
		})
	}
}

func TestRetainedEnsureContinuity(t *testing.T) {
	ctx := context.Background()
	a := &freshCreationFixture{lifecycleFixture: &lifecycleFixture{states: map[string]engine.InstanceObservation{}, calls: map[string]int{}}}
	path := filepath.Join(t.TempDir(), "journal.db")
	j, err := Open(ctx, path, "node-a", "epoch-a", engine.Registry{"backhaul": a})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { j.Close() }()
	v := repairSpec()
	run := func(id string, continuity bool) (protocol.Command, protocol.Receipt) {
		t.Helper()
		c := cmd(id, "ensure", v, 0)
		r, e := j.execute(ctx, c, "remote", nil, false, false, true, continuity)
		if e != nil || r.State != "verified" || r.ValidateFor(c, "remote") != nil {
			t.Fatalf("%s: %+v %v", id, r, e)
		}
		return c, r
	}
	origin, proof := run("origin", true)
	if !proof.HasCreationProof(origin) || proof.EnsureContinuity != protocol.EnsureContinuityUnqualified {
		t.Fatal("fresh creation proof", proof)
	}
	_, refresh := run("refresh", true)
	if refresh.EnsureContinuity != origin.Fingerprint() || refresh.CreationNativeIdentity != "" || a.calls["ensure:"+v.Key()] != 1 {
		t.Fatal("refresh proof or native effect changed", refresh)
	}
	j.Close()
	j, err = Open(ctx, path, "node-a", "epoch-a", engine.Registry{"backhaul": a})
	if err != nil {
		t.Fatal(err)
	}
	_, again := run("refresh-again", true)
	if again.EnsureContinuity != origin.Fingerprint() || a.calls["ensure:"+v.Key()] != 1 {
		t.Fatal("origin lost across reopen", again)
	}
	// A same-spec native replacement is not the original incarnation.
	if err = a.Ensure(ctx, v); err != nil {
		t.Fatal(err)
	}
	_, changed := run("after-replacement", true)
	if changed.EnsureContinuity != protocol.EnsureContinuityUnqualified {
		t.Fatal("replacement mislabeled retained", changed)
	}
	if err = a.Remove(ctx, v); err != nil {
		t.Fatal(err)
	}
	_, recreated := run("after-absence", true)
	if recreated.EnsureContinuity != protocol.EnsureContinuityUnqualified || a.calls["ensure:"+v.Key()] != 3 {
		t.Fatal("native Ensure mislabeled retained", recreated)
	}
	_, legacy := run("legacy-peer", false)
	if legacy.EnsureContinuity != "" {
		t.Fatal("unnegotiated receipt shape", legacy)
	}
	t.Log("R1_AGENT_ENSURE_CONTINUITY_PASS")
}
