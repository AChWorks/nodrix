package agent

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/protocol"
)

type tuningFixture struct {
	*lifecycleFixture
	specs       map[string]protocol.Resource
	writes      int
	fault       string
	unavailable bool
}

func newTuningFixture() *tuningFixture {
	return &tuningFixture{lifecycleFixture: &lifecycleFixture{states: map[string]engine.InstanceObservation{}, calls: map[string]int{}}, specs: map[string]protocol.Resource{}}
}
func (a *tuningFixture) Ensure(ctx context.Context, v protocol.Resource) error {
	if err := a.lifecycleFixture.Ensure(ctx, v); err != nil {
		return err
	}
	a.specs[v.Key()] = v
	return nil
}
func (a *tuningFixture) ObserveInstance(ctx context.Context, v protocol.Resource) (engine.InstanceObservation, error) {
	if a.unavailable {
		return engine.InstanceObservation{}, errors.New("fixture observation unavailable")
	}
	o, err := a.lifecycleFixture.ObserveInstance(ctx, v)
	if o.Owned && !reflect.DeepEqual(a.specs[v.Key()], v) {
		return engine.InstanceObservation{}, engine.ErrForeign
	}
	return o, err
}
func (a *tuningFixture) Inspect(ctx context.Context, v protocol.Resource) (engine.Observation, error) {
	o, e := a.ObserveInstance(ctx, v)
	return engine.Observation{Present: o.Owned, Owned: o.Owned, Exact: e == nil && (!o.Owned || o.State == protocol.InstanceActive)}, e
}
func (a *tuningFixture) TuneSTL(ctx context.Context, c protocol.Command, sel engine.InstanceObservation) error {
	o, err := a.ObserveInstance(ctx, c.Resource)
	if err != nil || o != sel {
		return engine.NoEffect(engine.ErrForeign)
	}
	switch a.fault {
	case "no-effect":
		return engine.NoEffect(errors.New("fixture precondition failed"))
	case "retained":
		return errors.New("fixture provider rolled back")
	}
	target, err := c.STLTuningTarget()
	if err != nil {
		return engine.NoEffect(err)
	}
	a.writes++
	o.Revision = protocol.Digest([]byte(fmt.Sprintf("tune-%d", a.writes)))
	a.specs[target.Key()] = target
	a.states[target.Key()] = o
	if a.fault == "lost-readback" {
		a.unavailable = true
		return errors.New("lost acknowledgement")
	}
	return nil
}

func TestSTLTuningJournal(t *testing.T) {
	ctx := context.Background()
	a := newTuningFixture()
	path := filepath.Join(t.TempDir(), "journal.db")
	reopen := func() *Journal { return open(t, path, a) }
	j := reopen()
	defer func() { j.Close() }()
	v := plainFixtureResource()
	other := v
	other.Instance = "lnk_77777777777777777777777777777777"
	otherLink := *v.Link
	otherLink.Local, otherLink.Peer = "10.0.7.1/30", "10.0.7.2/30"
	other.Link = &otherLink
	run := func(c protocol.Command, state string) protocol.Receipt {
		t.Helper()
		r := execute(t, j, c, "remote", state)
		if err := r.ValidateFor(c, "remote"); err != nil {
			t.Fatal(err, r)
		}
		return r
	}
	prepare := func(id string, req protocol.STLTuning) protocol.Command {
		t.Helper()
		x := cmd(id+"-read", "inspect", v, 0)
		x.InstanceLifecycle = &protocol.InstanceLifecycleSelection{}
		x.Version = x.WireVersion()
		r := run(x, "verified")
		c, err := protocol.STLTuningFromInspection(x, r, id, req)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	check := func(activation string) {
		t.Helper()
		status, err := j.Status(ctx, v.Key())
		if err != nil || status["managed"] != true || status["desired_lifecycle"] != activation || !reflect.DeepEqual(status["spec"], v) {
			t.Fatal(status, err)
		}
		var n int
		if err = j.db.QueryRowContext(ctx, "SELECT count(*) FROM claims WHERE resource=?", v.Key()).Scan(&n); err != nil || n != 1 {
			t.Fatal("claim lost", n, err)
		}
	}
	for _, r := range []protocol.Resource{v, other} {
		c := cmd("ensure-"+r.Instance, "ensure", r, 0)
		c.Version = c.WireVersion()
		run(c, "verified")
	}
	sibling := a.states[other.Key()]
	c := prepare("active-mtu", protocol.STLTuning{MTU: &protocol.STLMTUPolicy{Mode: "manual", Bytes: 1340}})
	r := run(c, "verified")
	if run(c, "verified") != r || a.writes != 1 {
		t.Fatal("tuning replayed")
	}
	v, _ = c.STLTuningTarget()
	check(protocol.InstanceActive)
	stale := c
	stale.ID = "stale-selection"
	run(stale, "rejected")
	for _, fault := range []string{"no-effect", "retained"} {
		c = prepare(fault, protocol.STLTuning{TXQueue: &protocol.STLTXQueuePolicy{Managed: true, Packets: 12}})
		a.fault = fault
		run(c, "rejected")
		a.fault = ""
		check(protocol.InstanceActive)
	}
	x := cmd("pause-read", "inspect", v, 0)
	x.InstanceLifecycle = &protocol.InstanceLifecycleSelection{}
	x.Version = x.WireVersion()
	stop, err := protocol.InstanceActionFromInspection(x, run(x, "verified"), "pause", "stop")
	if err != nil {
		t.Fatal(err)
	}
	run(stop, "verified")
	check(protocol.InstanceStopped)
	c = prepare("paused-queue-zero", protocol.STLTuning{TXQueue: &protocol.STLTXQueuePolicy{Managed: true}})
	a.fault = "lost-readback"
	run(c, "uncertain")
	blocked := cmd("blocked-start", "ensure", v, 0)
	blocked.Version = blocked.WireVersion()
	run(blocked, "rejected")
	j.Close()
	j = reopen()
	a.unavailable = false
	a.fault = ""
	reconcile := cmd("reconcile-tuning", "reconcile", v, 0)
	reconcile.Version = reconcile.WireVersion()
	run(reconcile, "verified")
	r = run(c, "verified")
	if r.DesiredLifecycle != protocol.InstanceStopped || a.writes != 2 {
		t.Fatal("reconcile replayed or activated", r, a.writes)
	}
	v, _ = c.STLTuningTarget()
	check(protocol.InstanceStopped)
	if a.states[other.Key()] != sibling {
		t.Fatal("sibling changed")
	}
	assertSQLiteVersion(t, j.db, journalSTLTuning)
	j.Close()
	gen := protocol.Digest([]byte("tuning-bound-writer"))
	backup := filepath.Join(filepath.Dir(path), "bound-backup")
	b, m, err := BindAndBackupWriterGeneration(ctx, path, "node-a", "epoch-a", backup, "", gen)
	if err != nil || b.Generation != gen || m.Components[0].SchemaVersion != journalSTLTuningBound {
		t.Fatal(b, m, err)
	}
	h, err := StageWriterHandover(ctx, backup, filepath.Join(filepath.Dir(path), "handover"), m)
	if err != nil || h.Generation != gen {
		t.Fatal(err)
	}
	j = reopen()
	assertSQLiteVersion(t, j.db, journalSTLTuningBound)
	check(protocol.InstanceStopped)
	if _, err = j.Execute(ctx, c, "remote", nil); err == nil {
		t.Fatal("retired writer accepted")
	}
	t.Log("STL_TUNING_JOURNAL_PASS active, paused, zero, stale, no effect, source readback, uncertain recovery, exact history, no replay, sibling")
}
