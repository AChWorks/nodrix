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
