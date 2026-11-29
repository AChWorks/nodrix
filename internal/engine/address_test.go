package engine

import (
	"context"
	"errors"
	"reflect"
	"testing"

	"github.com/AChWorks/nodrix/internal/protocol"
)

const addressFixtureIP = "192.0.2.1"
const addressFixtureAbsent = `[{"ifname":"lo","flags":["LOOPBACK"],"addr_info":[]}]`
const addressFixtureExact = `[{"ifname":"lo","flags":["LOOPBACK"],"addr_info":[{"family":"inet","local":"192.0.2.1","prefixlen":32,"scope":"global","label":"lo","valid_life_time":4294967295,"preferred_life_time":4294967295}]}]`
const addressFixtureLocalRoute = `{"type":"2","dst":"192.0.2.1","dev":"lo","table":"255","protocol":"2","scope":"254","prefsrc":"192.0.2.1","flags":[]}`

func TestLogicalAddressNativeLifecycle(t *testing.T) {
	ctx := context.Background()
	v := protocol.Resource{Engine: "address", Instance: "logical", Address: &protocol.LogicalAddress{IP: addressFixtureIP}}
	inventory := addressFixtureAbsent
	routes := "[" + addressFixtureLocalRoute + "]"
	exactRoutes := "[]"
	var mutations []string
	a := LogicalAddress{runIP: func(_ context.Context, args ...string) ([]byte, error) {
		if reflect.DeepEqual(args, []string{"-j", "-4", "address", "show"}) {
			return []byte(inventory), nil
		}
		if reflect.DeepEqual(args, []string{"-j", "-d", "-N", "-4", "route", "show", "table", "all"}) {
			return []byte(routes), nil
		}
		if reflect.DeepEqual(args, []string{"-j", "-d", "-N", "-4", "route", "show", "table", "all", "exact", addressFixtureIP + "/32"}) {
			return []byte(exactRoutes), nil
		}
		if len(args) != 8 || !reflect.DeepEqual(args, []string{"-4", "address", args[2], addressFixtureIP + "/32", "dev", "lo", "scope", "global"}) {
			t.Fatalf("unexpected mutation %v", args)
		}
		mutations = append(mutations, args[2])
		switch args[2] {
		case "add":
			inventory = addressFixtureExact
		case "del":
			inventory = addressFixtureAbsent
		default:
			t.Fatalf("unexpected operation %v", args)
		}
		return nil, nil
	}}
	if o, e := a.Inspect(ctx, v); e != nil || !o.Exact || o.Present {
		t.Fatal(o, e)
	}
	exactRoutes = "[{\"dst\":\"192.0.2.1\",\"dev\":\"other\"}]"
	if e := a.Ensure(ctx, v); e == nil || len(mutations) != 0 {
		t.Fatal("existing host route silently shadowed", e, mutations)
	}
	exactRoutes = "[]"
	if e := a.Ensure(ctx, v); e != nil {
		t.Fatal(e)
	}
	if o, e := a.Inspect(ctx, v); e != nil || !o.Exact || !o.Present {
		t.Fatal(o, e)
	}
	if e := a.Ensure(ctx, v); !errors.Is(e, ErrForeign) {
		t.Fatal("implicit adoption", e)
	}
	routes = "[" + addressFixtureLocalRoute + `,{"type":"1","dst":"192.0.2.2","dev":"stl0","protocol":"4","scope":"253","prefsrc":"192.0.2.1"}]`
	if e := a.Remove(ctx, v); e == nil || len(mutations) != 1 {
		t.Fatal("foreign dependent route removed", e, mutations)
	}
	routes = "[" + addressFixtureLocalRoute + "]"
	if e := a.Remove(ctx, v); e != nil {
		t.Fatal(e)
	}
	if o, e := a.Inspect(ctx, v); e != nil || !o.Exact || o.Present {
		t.Fatal(o, e)
	}
	if e := a.Remove(ctx, v); e != nil || !reflect.DeepEqual(mutations, []string{"add", "del"}) {
		t.Fatal("absent removal mutated", e, mutations)
	}
}

func TestLogicalAddressInventoryDistinguishesExternalSource(t *testing.T) {
	for _, tc := range []struct {
		raw                    string
		present, exact, usable bool
	}{
		{addressFixtureExact, true, true, true},
		{`[{"ifname":"lo","flags":["LOOPBACK"],"addr_info":[{"family":"inet","local":"192.0.2.1","prefixlen":32,"scope":"global","label":"lo:other","valid_life_time":100,"preferred_life_time":100}]}]`, true, false, true},
		{`[{"ifname":"lo","flags":["LOOPBACK"],"addr_info":[]},{"ifname":"eth0","addr_info":[{"family":"inet","local":"192.0.2.1","prefixlen":32}]}]`, true, false, false},
		{addressFixtureExact[:len(addressFixtureExact)-1] + `,{"ifname":"eth0","addr_info":[{"family":"inet","local":"192.0.2.1","prefixlen":32}]}]`, true, false, false},
		{addressFixtureAbsent, false, true, false},
	} {
		o, usable, e := addressInventory([]byte(tc.raw), addressFixtureIP)
		if e != nil || o.Present != tc.present || o.Exact != tc.exact || usable != tc.usable {
			t.Fatalf("%s: %+v usable=%t err=%v", tc.raw, o, usable, e)
		}
	}
	if _, _, e := addressInventory([]byte("null"), addressFixtureIP); e == nil {
		t.Fatal("invalid inventory treated as absence")
	}
}
