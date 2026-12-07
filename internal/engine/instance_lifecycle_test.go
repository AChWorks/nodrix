package engine

import (
	"context"
	"errors"
	"testing"

	"github.com/AChWorks/nodrix/internal/protocol"
)

func TestNativeActivationClassification(t *testing.T) {
	cases := []struct {
		present, exact, owned, config bool
		active, unit, pid, want       string
		failure                       bool
	}{
		{false, true, false, false, "inactive", "disabled", "0", protocol.InstanceAbsent, false},
		{true, true, true, true, "active", "enabled", "123", protocol.InstanceActive, false},
		{true, false, true, true, "inactive", "disabled", "0", protocol.InstanceStopped, false},
		{true, false, true, true, "failed", "enabled", "0", protocol.InstanceDrifted, false},
		{true, false, true, true, "deactivating", "disabled", "123", protocol.InstanceDrifted, false},
		{true, false, false, true, "active", "enabled", "123", "", true},
		{true, false, true, false, "inactive", "disabled", "0", "", true},
	}
	for _, c := range cases {
		o, err := nativeServiceActivation(Observation{Present: c.present, Exact: c.exact, Owned: c.owned}, c.config, map[string]string{"ActiveState": c.active, "UnitFileState": c.unit, "MainPID": c.pid})
		if (err != nil) != c.failure || o.State != c.want {
			t.Fatalf("%+v: got %+v %v", c, o, err)
		}
	}
}
func TestSelectedNativeRestart(t *testing.T) {
	ctx := context.Background()
	original := InstanceObservation{State: protocol.InstanceActive, Owned: true, Identity: "owned", Revision: "selected"}
	state := original
	stops, starts := 0, 0
	observe := func(context.Context) (InstanceObservation, error) { return state, nil }
	stop := func(context.Context) error { stops++; state.State = protocol.InstanceStopped; return nil }
	start := func(context.Context) error { starts++; state.State = protocol.InstanceActive; return nil }
	if err := changeNativeActivation(ctx, "restart", original, observe, stop, start); err != nil || stops != 1 || starts != 1 {
		t.Fatal(err, stops, starts)
	}
	state.Revision = "external-change"
	if err := changeNativeActivation(ctx, "stop", original, observe, stop, start); !IsNoEffect(err) || stops != 1 {
		t.Fatal("stale selection", err, stops)
	}
	state = original
	replacingStop := func(context.Context) error {
		state.Identity = "replacement"
		state.State = protocol.InstanceStopped
		return nil
	}
	if err := changeNativeActivation(ctx, "restart", original, observe, replacingStop, start); err == nil || IsNoEffect(err) || starts != 1 {
		t.Fatal("replacement started or partial effect hidden", err, starts)
	}
	state = original
	deniedStart := func(context.Context) error { return NoEffect(errors.New("fixture precondition")) }
	if err := changeNativeActivation(ctx, "restart", original, observe, stop, deniedStart); err == nil || IsNoEffect(err) {
		t.Fatal("partial restart misclassified", err)
	}
}

// Used by the opt-in dedicated native systemd tests only. The caller
// provisions and retires uniquely owned fixture instances.
func qualifyNativeActivation(t *testing.T, ctx context.Context, a InstanceLifecycleAdapter, v protocol.Resource, payload, sibling func()) {
	t.Helper()
	observe := func(want string) InstanceObservation {
		t.Helper()
		o, err := a.ObserveInstance(ctx, v)
		if err != nil || !o.Owned || o.State != want || o.Identity == "" || o.Revision == "" {
			t.Fatal("native activation observation", want, o, err)
		}
		return o
	}
	active := observe(protocol.InstanceActive)
	if err := a.ChangeInstance(ctx, v, "stop", active); err != nil {
		t.Fatal("native stop", err)
	}
	stopped := observe(protocol.InstanceStopped)
	if stopped.Identity != active.Identity || stopped.Revision == active.Revision {
		t.Fatal("stop changed ownership or failed to revise activation", stopped)
	}
	sibling()
	if err := a.ChangeInstance(ctx, v, "start", active); !IsNoEffect(err) {
		t.Fatal("stale native activation accepted", err)
	}
	if observe(protocol.InstanceStopped) != stopped {
		t.Fatal("stale selection changed stopped native activation")
	}
	if err := a.ChangeInstance(ctx, v, "start", stopped); err != nil {
		t.Fatal("native start", err)
	}
	started := observe(protocol.InstanceActive)
	if started.Identity != active.Identity {
		t.Fatal("start changed native ownership", started)
	}
	payload()
	sibling()
	if err := a.ChangeInstance(ctx, v, "restart", started); err != nil {
		t.Fatal("native restart", err)
	}
	restarted := observe(protocol.InstanceActive)
	if restarted.Identity != active.Identity || restarted.Revision == started.Revision {
		t.Fatal("restart changed ownership or failed to revise activation", restarted)
	}
	payload()
	sibling()
	t.Log("NATIVE_INSTANCE_ACTIVATION_PASS", v.Engine)
}

func TestSTLActivationRevisionBindsNativeObservation(t *testing.T) {
	id := stlProviderIdentity{Incarnation: providerIncarnation, Revision: providerRevision}
	a := stlLocalActivation{State: "up", IfIndex: 17}
	revision := stlActivationRevision(id, a, protocol.InstanceActive)
	if !protocol.ValidDigest(revision) || revision != stlActivationRevision(id, a, protocol.InstanceActive) {
		t.Fatal("unstable exact activation revision")
	}
	// An external admin change or replacement must not use the old
	// selected native activation even with identical saved provider State.
	for _, tc := range []struct {
		activation stlLocalActivation
		state      string
	}{
		{stlLocalActivation{State: "down", IfIndex: 17}, protocol.InstanceDrifted},
		{stlLocalActivation{State: "up", IfIndex: 18}, protocol.InstanceActive},
		{stlLocalActivation{State: "absent"}, protocol.InstanceDrifted},
		{a, protocol.InstanceDrifted},
	} {
		if stlActivationRevision(id, tc.activation, tc.state) == revision {
			t.Fatal("different actual activation reused revision", tc)
		}
	}
	id.Revision = "r1:33333333333333333333333333333333"
	if stlActivationRevision(id, a, protocol.InstanceActive) == revision {
		t.Fatal("different saved provider revision reused native selection")
	}
}
