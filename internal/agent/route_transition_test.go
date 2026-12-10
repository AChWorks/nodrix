package agent

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/protocol"
)

type routeTransitionFixture struct {
	routeFixtureEngine
	removes                              int
	failRemove, failVerify, foreignGuard bool
}

func (a *routeTransitionFixture) Remove(ctx context.Context, v protocol.Resource) error {
	a.removes++
	err := a.routeFixtureEngine.Remove(ctx, v)
	if a.failRemove {
		return errors.New("injected lost native removal acknowledgement")
	}
	return err
}
func (a *routeTransitionFixture) CheckRouteTransition(_ context.Context, v protocol.Resource, t protocol.RouteTransition) (bool, string, string, error) {
	if a.foreignGuard || !a.state[t.Guard.Key()] || t.Mode == "restore" && a.state[v.Key()] {
		return false, "", "", errors.New("guard or target not qualified")
	}
	if a.state[v.Key()] {
		return true, "target", "lo", nil
	}
	return false, "guard", "lo", nil
}
func (a *routeTransitionFixture) VerifyRouteTransition(_ context.Context, v protocol.Resource, t protocol.RouteTransition) (string, error) {
	if a.failVerify || !a.state[t.Guard.Key()] || a.state[v.Key()] != (t.Mode == "restore") {
		return "", errors.New("FIB unqualified")
	}
	return "lo", nil
}
func fixtureRouteTransition(id, mode string, p, g protocol.Resource) protocol.Command {
	c := cmd(id, protocol.RoutePrepareAction, p, 0)
	c.RouteTransition = &protocol.RouteTransition{Mode: mode, Guard: g}
	return c
}
func switchFromPreparation(id string, c protocol.Command, r protocol.Receipt) protocol.Command {
	t := *c.RouteTransition
	t.PreparationID = c.ID
	t.TargetRevision = r.RouteTransition.TargetRevision
	t.GuardRevision = r.RouteTransition.GuardRevision
	c.ID = id
	c.Action = protocol.RouteSwitchAction
	c.RouteTransition = &t
	return c
}
func TestRouteTransitionJournalLifecycle(t *testing.T) {
	ctx := context.Background()
	a := &routeTransitionFixture{routeFixtureEngine: routeFixtureEngine{state: map[string]bool{}}}
	p := fixtureBinding("primary", "lnk_11111111111111111111111111111111", 20)
	g := fixtureBinding("guard", "lnk_22222222222222222222222222222222", 100)
	path := filepath.Join(t.TempDir(), "journal.db")
	open := func() *Journal {
		t.Helper()
		j, e := Open(ctx, path, "node-a", "epoch-a", engine.Registry{"route": a})
		if e != nil {
			t.Fatal(e)
		}
		return j
	}
	j := open()
	defer func() { j.Close() }()
	execute(t, j, cmd("primary-create", "ensure", p, 0), "remote", "verified")
	prep := fixtureRouteTransition("missing-guard", "withdraw", p, g)
	execute(t, j, prep, "remote", "rejected")
	execute(t, j, cmd("guard-create", "ensure", g, 0), "remote", "verified")
	prepare := func(id, mode string) (protocol.Command, protocol.Receipt) {
		c := fixtureRouteTransition(id, mode, p, g)
		r := execute(t, j, c, "remote", "verified")
		if r.ValidateFor(c, "remote") != nil || r.RouteTransition == nil {
			t.Fatal(r)
		}
		return c, r
	}
	prep, r := prepare("initial-prepare", "withdraw")
	// Same-spec replacement of the standby invalidates the previously
	// prepared action, even though authority fence and spec are unchanged.
	execute(t, j, cmd("guard-remove", "remove", g, 0), "remote", "verified")
	execute(t, j, cmd("guard-recreate", "ensure", g, 0), "remote", "verified")
	stale := switchFromPreparation("stale-switch", prep, r)
	execute(t, j, stale, "remote", "rejected")
	if !a.state[p.Key()] || a.removes != 1 {
		t.Fatal("stale switch removed primary")
	}
	prep, r = prepare("current-prepare", "withdraw")
	c := switchFromPreparation("foreign-guard", prep, r)
	a.foreignGuard = true
	execute(t, j, c, "remote", "rejected")
	a.foreignGuard = false
	c = switchFromPreparation("withdraw", prep, r)
	r = execute(t, j, c, "remote", "verified")
	if r.Observed != "absent" || r.RouteTransition == nil || r.RouteTransition.Selected != "guard" || r.ValidateFor(c, "remote") != nil || a.state[p.Key()] || !a.state[g.Key()] {
		t.Fatal("withdrawal", r)
	}
	if again := execute(t, j, c, "remote", "verified"); !again.Equal(r) || a.removes != 2 {
		t.Fatal("effect replayed")
	}
	if err := j.RestoreNetwork(ctx, 0, nil); err == nil {
		t.Fatal("invalid boot budget")
	}
	// Reopen and boot restoration must preserve retirement.
	j.Close()
	j = open()
	if err := j.RestoreNetwork(ctx, 1000000000, nil); err != nil {
		t.Fatal(err)
	}
	if a.state[p.Key()] || !a.state[g.Key()] {
		t.Fatal("boot restoration resurrected retired primary")
	}
	prep, r = prepare("restore-prepare", "restore")
	c = switchFromPreparation("restore", prep, r)
	a.failVerify = true
	r = execute(t, j, c, "remote", "verified")
	if r.RouteTransition == nil || r.RouteTransition.Selected != "unverified" || r.Observed != "present" || r.ValidateFor(c, "remote") != nil {
		t.Fatal("effect/selection conflated", r)
	}
	a.failVerify = false
	prep, r = prepare("lost-prepare", "withdraw")
	c = switchFromPreparation("lost", prep, r)
	a.failRemove = true
	execute(t, j, c, "remote", "uncertain")
	if a.state[p.Key()] || !a.state[g.Key()] {
		t.Fatal("fixture did not inject uncertain removal")
	}
	j.Close()
	j = open()
	execute(t, j, c, "remote", "uncertain")
	execute(t, j, cmd("reconcile", "reconcile", p, 0), "local", "verified")
	r = execute(t, j, c, "remote", "verified")
	if r.Observed != "absent" || r.RouteTransition != nil || r.ValidateFor(c, "remote") != nil {
		t.Fatal("reconciliation invented FIB evidence", r)
	}
	prep, r = prepare("final-restore-prepare", "restore")
	c = switchFromPreparation("final-restore", prep, r)
	r = execute(t, j, c, "remote", "verified")
	if r.RouteTransition == nil || r.RouteTransition.Selected != "target" || !a.state[p.Key()] || !a.state[g.Key()] {
		t.Fatal("failback", r)
	}
	// Local grant for the target alone does not authorize reading another
	// resource through a transition preparation.
	local := fixtureRouteTransition("local-guard-denied", "withdraw", p, g)
	_, err := j.Execute(ctx, local, "local", func(c protocol.Command) error {
		if c.Resource.Key() == g.Key() {
			return ErrLocalDenied
		}
		return nil
	})
	if !errors.Is(err, ErrLocalDenied) {
		t.Fatal("guard scope not checked", err)
	}
	t.Log("ROUTE_TRANSITION_JOURNAL_PASS stale guard, native recheck, replay, boot retirement, uncertain reconciliation, explicit failback")
}

func TestRouteTransitionLocksOnlySelectionBoundary(t *testing.T) {
	j := &Journal{locks: map[string]*held{}}
	p := fixtureBinding("primary", "lnk_11111111111111111111111111111111", 20)
	g := fixtureBinding("guard", "lnk_22222222222222222222222222222222", 100)
	alt := fixtureBinding("alternate", "lnk_33333333333333333333333333333333", 200)
	other := fixtureBinding("other", alt.Route.LinkID, 200)
	other.Route.Destination = "192.0.2.3"
	unlock := j.lockCommand(fixtureRouteTransition("prep", "withdraw", p, g))
	defer unlock()
	j.locksMu.Lock()
	h := j.locks["route-destination:"+p.Route.Destination]
	j.locksMu.Unlock()
	if h == nil || h.mu.TryRLock() {
		t.Fatal("transition did not exclusively lock selected destination")
	}
	if release, ok := j.tryReadOperation(alt); ok {
		release()
		t.Fatal("competing slot admitted during selection")
	}
	if release, ok := j.tryReadOperation(other); ok {
		release()
	} else {
		t.Fatal("unrelated destination blocked")
	}
}

func TestRouteTransitionManagedDependencyRevision(t *testing.T) {
	ctx := context.Background()
	a := &routeTransitionFixture{routeFixtureEngine: routeFixtureEngine{state: map[string]bool{}}}
	addr := &addressFixtureEngine{routeFixtureEngine{state: map[string]bool{}}}
	j, err := Open(ctx, filepath.Join(t.TempDir(), "journal.db"), "node-a", "epoch-a", engine.Registry{"route": a, "address": addr})
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	p := fixtureBinding("primary", "lnk_11111111111111111111111111111111", 20)
	g := fixtureBinding("guard", "lnk_22222222222222222222222222222222", 100)
	source := protocol.Resource{Engine: "address", Instance: "source", Address: &protocol.LogicalAddress{IP: p.Route.Source}}
	execute(t, j, cmd("address-create", "ensure", source, 0), "remote", "verified")
	execute(t, j, cmd("primary-create", "ensure", p, 0), "remote", "verified")
	execute(t, j, cmd("guard-create", "ensure", g, 0), "remote", "verified")
	prep := fixtureRouteTransition("prep", "withdraw", p, g)
	r := execute(t, j, prep, "remote", "verified")
	// A fresh ownership-affecting ensure changes the recorded dependency
	// incarnation even if its desired specification is unchanged.
	execute(t, j, cmd("address-confirm", "ensure", source, 0), "remote", "verified")
	execute(t, j, switchFromPreparation("stale", prep, r), "remote", "rejected")
	if !a.state[p.Key()] || a.removes != 0 {
		t.Fatal("stale dependency removed primary")
	}
}

func TestRouteCancellationPreservesJournalOutcome(t *testing.T) {
	ctx := context.Background()
	a := &routeTransitionFixture{routeFixtureEngine: routeFixtureEngine{state: map[string]bool{}}}
	p := fixtureBinding("cancel-primary", "lnk_11111111111111111111111111111111", 20)
	g := fixtureBinding("cancel-guard", "lnk_22222222222222222222222222222222", 100)
	path := filepath.Join(t.TempDir(), "journal.db")
	open := func() *Journal {
		j, err := Open(ctx, path, "node-a", "epoch-a", engine.Registry{"route": a})
		if err != nil {
			t.Fatal(err)
		}
		return j
	}
	j := open()
	defer func() { j.Close() }()
	execute(t, j, cmd("cancel-create-primary", "ensure", p, 0), "remote", "verified")
	execute(t, j, cmd("cancel-create-guard", "ensure", g, 0), "remote", "verified")
	prepare := fixtureRouteTransition("cancel-prepare", "withdraw", p, g)
	r := execute(t, j, prepare, "remote", "verified")
	canceled := switchFromPreparation("cancel-switch", prepare, r)
	receipt, err := j.execute(ctx, canceled, "remote", nil, false, true, false, false)
	if err != nil || receipt.State != "rejected" || !a.state[p.Key()] || a.removes != 0 || receipt.ValidateFor(canceled, "remote") != nil {
		t.Fatal(receipt, err)
	}
	j.Close()
	j = open()
	again := execute(t, j, canceled, "remote", "rejected")
	if !again.Equal(receipt) || a.removes != 0 {
		t.Fatal("canceled command resurrected")
	}
	active := switchFromPreparation("already-admitted", prepare, r)
	a.failRemove = true
	uncertain := execute(t, j, active, "remote", "uncertain")
	j.Close()
	j = open()
	again, err = j.execute(ctx, active, "remote", nil, false, true, false, false)
	if err != nil || !again.Equal(uncertain) || a.removes != 1 {
		t.Fatal("cancel rewrote admitted outcome", again, err)
	}
}

// Controlled native adapter seam for exact attachment and restart tests.
// No kernel interfaces are created or reported as real by this fixture.
type recoveryAttachmentFixture struct {
	routeTransitionFixture
	primaryIndex, guardIndex int
}

func (a *recoveryAttachmentFixture) ObserveRouteAttachments(_ context.Context, _ protocol.Resource, _ protocol.RouteTransition) (*protocol.PathInterfaceObservation, *protocol.PathInterfaceObservation, error) {
	now := time.Now().UTC()
	return &protocol.PathInterfaceObservation{Name: "gre-fixture", Index: a.primaryIndex, MTU: 1400, ObservedAt: now}, &protocol.PathInterfaceObservation{Name: "ipip-fixture", Index: a.guardIndex, MTU: 1400, ObservedAt: now}, nil
}
func (a *recoveryAttachmentFixture) CheckRouteTransition(ctx context.Context, v protocol.Resource, tr protocol.RouteTransition) (bool, string, string, error) {
	present, selected, _, err := a.routeTransitionFixture.CheckRouteTransition(ctx, v, tr)
	device := "ipip-fixture"
	if selected == "target" {
		device = "gre-fixture"
	}
	return present, selected, device, err
}
func (a *recoveryAttachmentFixture) VerifyRouteTransition(ctx context.Context, v protocol.Resource, tr protocol.RouteTransition) (string, error) {
	_, err := a.routeTransitionFixture.VerifyRouteTransition(ctx, v, tr)
	device := "ipip-fixture"
	if tr.Mode == "restore" {
		device = "gre-fixture"
	}
	return device, err
}
func TestRecoveryRouteAttachmentRecheckedBeforeEffect(t *testing.T) {
	ctx := context.Background()
	a := &recoveryAttachmentFixture{routeTransitionFixture: routeTransitionFixture{routeFixtureEngine: routeFixtureEngine{state: map[string]bool{}}}, primaryIndex: 10, guardIndex: 11}
	p := fixtureBinding("primary", "lnk_11111111111111111111111111111111", 20)
	g := fixtureBinding("standby", "lnk_22222222222222222222222222222222", 100)
	j, err := Open(ctx, filepath.Join(t.TempDir(), "journal.db"), "node-a", "epoch-a", engine.Registry{"route": a})
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	execute(t, j, cmd("initial-primary", "ensure", p, 0), "remote", "verified")
	execute(t, j, cmd("initial-guard", "ensure", g, 0), "remote", "verified")
	c := fixtureRouteTransition("recovery-prepare", "withdraw", p, g)
	c.RouteTransition.PlanID = "bound-plan"
	c.RouteTransition.PlanSHA256 = protocol.Digest([]byte("plan"))
	c.RouteTransition.PeerNode = "node-b"
	c.RouteTransition.RecoverySHA256 = protocol.Digest([]byte("decision"))
	r := execute(t, j, c, "remote", "verified")
	if r.RouteTransition == nil || r.RouteTransition.GuardAttachment == nil || r.RouteTransition.GuardAttachment.Index != 11 {
		t.Fatal(r)
	}
	a.guardIndex = 12
	switchC := switchFromPreparation("recovery-stale-effect", c, r)
	execute(t, j, switchC, "remote", "rejected")
	if a.removes != 0 || !a.state[p.Key()] {
		t.Fatal("attachment drift crossed effect boundary")
	}
	a.guardIndex = 11
	c.ID = "recovery-fresh-prepare"
	r = execute(t, j, c, "remote", "verified")
	switchC = switchFromPreparation("recovery-exact-effect", c, r)
	r = execute(t, j, switchC, "remote", "verified")
	if a.removes != 1 || a.state[p.Key()] || r.RouteTransition.SelectedDevice != "ipip-fixture" {
		t.Fatal(r, a.removes)
	}
	execute(t, j, switchC, "remote", "verified")
	if a.removes != 1 {
		t.Fatal("replay repeated effect")
	}
}
