package agent

import (
	"context"
	"os"
	"reflect"
	"testing"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/protocol"
)

func writerProtectedMode() bool { return os.Getenv("NODRIX_TEST_RECOVERY_WRITER_STL_PROTECTED") == "1" }
func writerTuningMode() bool {
	return os.Getenv("NODRIX_TEST_RECOVERY_WRITER_STL_TUNING") == "1" || writerProtectedMode()
}
func writerTuningResource() protocol.Resource {
	v := writerPlainResource()
	if writerProtectedMode() {
		return ipsecFixtureResource(v)
	}
	return v
}

// The ordinary recovery fixtures retain their existing failure semantics.
// Only the selected tuning resource uses the synthetic native adapter.
// Installed native effects are qualified separately.
type writerTuningFixture struct {
	*fakeEngine
	native *tuningFixture
}

func (a writerTuningFixture) Inspect(ctx context.Context, v protocol.Resource) (engine.Observation, error) {
	if v.Key() == writerTuningResource().Key() {
		return a.native.Inspect(ctx, v)
	}
	return a.fakeEngine.Inspect(ctx, v)
}
func (a writerTuningFixture) Ensure(ctx context.Context, v protocol.Resource) error {
	if v.Key() == writerTuningResource().Key() {
		return a.native.Ensure(ctx, v)
	}
	return a.fakeEngine.Ensure(ctx, v)
}
func (a writerTuningFixture) Remove(ctx context.Context, v protocol.Resource) error {
	if v.Key() == writerTuningResource().Key() {
		return a.native.Remove(ctx, v)
	}
	return a.fakeEngine.Remove(ctx, v)
}
func (a writerTuningFixture) ObserveInstance(ctx context.Context, v protocol.Resource) (engine.InstanceObservation, error) {
	if v.Key() != writerTuningResource().Key() {
		return engine.InstanceObservation{}, engine.ErrForeign
	}
	return a.native.ObserveInstance(ctx, v)
}
func (a writerTuningFixture) ChangeInstance(ctx context.Context, v protocol.Resource, action string, selected engine.InstanceObservation) error {
	if v.Key() != writerTuningResource().Key() {
		return engine.NoEffect(engine.ErrForeign)
	}
	return a.native.ChangeInstance(ctx, v, action, selected)
}
func (a writerTuningFixture) TuneSTL(ctx context.Context, c protocol.Command, selected engine.InstanceObservation) error {
	if c.Resource.Key() != writerTuningResource().Key() {
		return engine.NoEffect(engine.ErrForeign)
	}
	return a.native.TuneSTL(ctx, c, selected)
}

func writerTuningAdapter(t *testing.T, dir string, base *fakeEngine, restore bool) writerTuningFixture {
	t.Helper()
	a := writerTuningFixture{base, newTuningFixture()}
	if restore {
		var saved writerPlainEvidence
		readManagementFixture(t, dir, "writer-stl-tuning.json", &saved)
		v, err := saved.Command.STLTuningTarget()
		if err != nil || saved.Receipt.ValidateFor(saved.Command, "remote") != nil || saved.Receipt.DesiredLifecycle != protocol.InstanceStopped {
			t.Fatal("invalid synthetic native evidence", err)
		}
		a.native.specs[v.Key()] = v
		a.native.states[v.Key()] = engine.InstanceObservation{State: saved.Receipt.NativeLifecycle, Owned: true, Identity: saved.Receipt.NativeInstanceIdentity, Revision: saved.Receipt.NativeInstanceRevision}
		a.native.serial = 2
	}
	return a
}
func captureWriterTuningHistory(t *testing.T, dir string, a writerTuningFixture, submit func(protocol.Command) (protocol.Command, protocol.Receipt)) {
	t.Helper()
	v := writerTuningResource()
	read := func(id string) (protocol.Command, protocol.Receipt) {
		c := cmd(id, "inspect", v, 0)
		c.InstanceLifecycle = &protocol.InstanceLifecycleSelection{}
		c.Version = c.WireVersion()
		return submit(c)
	}
	if writerProtectedMode() {
		if err := a.native.Ensure(context.Background(), v); err != nil {
			t.Fatal(err)
		}
		x, r := read("writer-protected-pair-read")
		adopt, err := protocol.InstanceActionFromInspection(x, r, "writer-protected-adopt", "adopt")
		if err != nil {
			t.Fatal(err)
		}
		submit(adopt)
	} else {
		c := cmd("writer-tuning-ensure", "ensure", v, 0)
		c.Version = c.WireVersion()
		submit(c)
	}
	c, r := read("writer-tuning-stop-read")
	stop, err := protocol.InstanceActionFromInspection(c, r, "writer-tuning-stop", "stop")
	if err != nil {
		t.Fatal(err)
	}
	submit(stop)
	c, r = read("writer-tuning-read")
	next, err := protocol.STLTuningFromInspection(c, r, "writer-tuning-zero", protocol.STLTuning{TXQueue: &protocol.STLTXQueuePolicy{Managed: true}})
	if err != nil {
		t.Fatal(err)
	}
	next, r = submit(next)
	if r.DesiredLifecycle != protocol.InstanceStopped || a.native.writes != 1 {
		t.Fatal("capture tuning not exact", r)
	}
	writeManagementFixture(t, dir, "writer-stl-tuning.json", writerPlainEvidence{next, r})
	t.Log("WRITER_STL_TUNING_CAPTURE_PASS stopped=true managed_zero=true")
}
func testRestoredWriterTuning(t *testing.T, ctx context.Context, dir string, s *controller.Store, j *Journal, syncer *Syncer, a writerTuningFixture, compact bool) {
	t.Helper()
	var saved writerPlainEvidence
	readManagementFixture(t, dir, "writer-stl-tuning.json", &saved)
	v, err := saved.Command.STLTuningTarget()
	if err != nil {
		t.Fatal(err)
	}
	historical := func() {
		t.Helper()
		got, e := s.Job(ctx, saved.Command.ID)
		if e != nil || got.State != "verified" || got.Receipt == nil || !got.Receipt.Equal(saved.Receipt) || got.Command.Fingerprint() != saved.Command.Fingerprint() {
			t.Fatal("tuning history lost", got, e)
		}
	}
	checkState := func(field string, want protocol.Resource) {
		t.Helper()
		out, e := s.Authority(ctx, "node-a", want.Key())
		d, ok := out[field].(map[string]any)
		if e != nil || !ok || d["present"] != true || d["desired_lifecycle"] != protocol.InstanceStopped || !reflect.DeepEqual(d["spec"], want) {
			t.Fatal("restored tuning projection differs", field, out, e)
		}
	}
	checkNative := func(want protocol.Resource, writes int) {
		t.Helper()
		state, e := j.Status(ctx, want.Key())
		o, oe := a.native.ObserveInstance(ctx, want)
		if e != nil || oe != nil || state["managed"] != true || state["desired_lifecycle"] != protocol.InstanceStopped || !reflect.DeepEqual(state["spec"], want) || o.State != protocol.InstanceStopped || a.native.writes != writes || a.count != 0 {
			t.Fatal("native tuning state changed unexpectedly", state, e, o, oe, a.native.writes)
		}
	}
	cycle := func() {
		t.Helper()
		if e := syncer.cycle(ctx); e != nil {
			t.Fatal(e)
		}
	}
	historical()
	checkNative(v, 0)
	if _, e := j.Execute(ctx, saved.Command, "remote", nil); e == nil {
		t.Fatal("retired tuning writer accepted")
	}
	fence := int64(0)
	if compact {
		out, e := s.Authority(ctx, "node-a", v.Key())
		if e != nil || out["central_desired"] != nil {
			t.Fatal("invented central desired", out, e)
		}
		take := cmd("restore-tune-take", "takeover", v, 0)
		take.Version = take.WireVersion()
		r := execute(t, j, take, "local", "verified")
		if !r.LocalAuthority || r.CurrentFence != 1 {
			t.Fatal(r)
		}
		read := cmd("restore-tune-inspect", "inspect", v, 1)
		read.InstanceLifecycle = &protocol.InstanceLifecycleSelection{}
		read.Version = read.WireVersion()
		r = execute(t, j, read, "local", "verified")
		release, e := protocol.InstanceActionFromInspection(read, r, "restore-tune-release", "release")
		if e != nil {
			t.Fatal(e)
		}
		r = execute(t, j, release, "local", "verified")
		if r.LocalAuthority || r.CurrentFence != 2 || r.DesiredLifecycle != protocol.InstanceStopped {
			t.Fatal(r)
		}
		fence = r.CurrentFence
		cycle()
		checkState("returned_state", v)
		t.Log("RESTORED_POST_SNAPSHOT_STL_TUNING_PASS stopped_preserved=true")
	} else {
		checkState("central_desired", v)
	}
	checkNative(v, 0)
	read := cmd("restored-tuning-current-read", "inspect", v, fence)
	read.WriterGeneration = j.writerGeneration
	read.InstanceLifecycle = &protocol.InstanceLifecycleSelection{}
	read.Version = read.WireVersion()
	if e := s.Enqueue(ctx, read, read.Actor); e != nil {
		t.Fatal(e)
	}
	cycle()
	got, e := s.Job(ctx, read.ID)
	if e != nil || got.State != "verified" || got.Receipt == nil || got.Receipt.DesiredLifecycle != protocol.InstanceStopped {
		t.Fatal("current writer selection", got, e)
	}
	next, e := protocol.STLTuningFromInspection(got.Command, *got.Receipt, "restored-tuning-new", protocol.STLTuning{MTU: &protocol.STLMTUPolicy{Mode: "manual", Bytes: 1360}})
	if e != nil {
		t.Fatal(e)
	}
	if e = s.Enqueue(ctx, next, next.Actor); e != nil {
		t.Fatal(e)
	}
	cycle()
	got, e = s.Job(ctx, next.ID)
	if e != nil || got.State != "verified" || got.Receipt == nil || got.Receipt.DesiredLifecycle != protocol.InstanceStopped || got.Receipt.ValidateFor(got.Command, "remote") != nil {
		t.Fatal("new tune failed", got, e)
	}
	target, e := next.STLTuningTarget()
	if e != nil {
		t.Fatal(e)
	}
	cycle()
	historical()
	checkNative(target, 1)
	checkState("central_desired", target)
	if writerProtectedMode() {
		assertSQLiteVersion(t, j.db, journalSTLProtectedBound)
		t.Log("STL_PROTECTED_WRITER_HANDOVER_PASS")
	} else {
		assertSQLiteVersion(t, j.db, journalSTLTuningBound)
	}
	t.Log("STL_TUNING_WRITER_HANDOVER_PASS exact_history=true old_writer_rejected=true new_effect_once=true stopped_preserved=true")
}
