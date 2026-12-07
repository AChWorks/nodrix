package engine

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/AChWorks/nodrix/internal/protocol"
)

func routeFixture(metric uint32) protocol.Resource {
	return protocol.Resource{Engine: "route", Instance: "path-a", Route: &protocol.RouteBinding{
		LinkID: "lnk_11111111111111111111111111111111", Source: "192.0.2.1",
		Destination: "192.0.2.2", Metric: &metric,
	}}
}

func TestNativeRouteLifecycleAndForeignSlot(t *testing.T) {
	ctx := context.Background()
	v := routeFixture(20)
	var mutations [][]string
	var rows = []map[string]any{
		{"type": "1", "dst": "192.0.2.2", "dev": "other", "protocol": "4", "scope": "253", "prefsrc": "192.0.2.1", "metric": 100, "flags": []string{}},
	}
	hasSource := false
	localPeer := false
	a := RouteBinding{
		resolveAttachment: func(_ context.Context, ref protocol.AttachmentRef) (string, error) {
			if ref != v.Route.Attachment() {
				t.Fatalf("incorrect attachment %+v", ref)
			}
			return "stltest", nil
		},
		runIP: func(_ context.Context, args ...string) ([]byte, error) {
			if reflect.DeepEqual(args, []string{"-j", "-d", "-N", "-4", "route", "show", "table", "main", "exact", "192.0.2.2/32"}) {
				return json.Marshal(rows)
			}
			if reflect.DeepEqual(args, []string{"-j", "-4", "address", "show"}) {
				if localPeer {
					return []byte(`[{"ifname":"lo","flags":["LOOPBACK"],"addr_info":[{"family":"inet","local":"192.0.2.1","prefixlen":32}]},{"ifname":"other","addr_info":[{"family":"inet","local":"192.0.2.2","prefixlen":32}]}]`), nil
				}
				if hasSource {
					return []byte(`[{"ifname":"lo","flags":["LOOPBACK"],"addr_info":[{"family":"inet","local":"192.0.2.1","prefixlen":32}]}]`), nil
				}
				return []byte(`[{"ifname":"lo","flags":["LOOPBACK"],"addr_info":[]}]`), nil
			}
			mutations = append(mutations, append([]string(nil), args...))
			want := []string{"-4", "route", args[2], "192.0.2.2/32", "table", "main", "dev", "stltest", "src", "192.0.2.1", "proto", "static", "scope", "link", "metric", "20"}
			if !reflect.DeepEqual(args, want) {
				t.Fatalf("unscoped mutation %v", args)
			}
			switch args[2] {
			case "add":
				rows = append(rows, map[string]any{"type": "1", "dst": "192.0.2.2", "dev": "stltest", "protocol": "4", "scope": "253", "prefsrc": "192.0.2.1", "metric": 20, "flags": []string{}})
			case "del":
				rows = rows[:1]
			default:
				t.Fatalf("unexpected mutation %v", args)
			}
			return nil, nil
		},
	}
	if o, e := a.Inspect(ctx, v); e != nil || o.Present || !o.Exact {
		t.Fatal(o, e)
	}
	if e := a.Ensure(ctx, v); !IsNoEffect(e) || len(mutations) != 0 {
		t.Fatal("missing logical source admitted", e)
	}
	hasSource = true
	localPeer = true
	if e := a.Ensure(ctx, v); !IsNoEffect(e) || len(mutations) != 0 {
		t.Fatal("local peer destination admitted", e)
	}
	localPeer = false
	if e := a.Ensure(ctx, v); e != nil {
		t.Fatal(e)
	}
	if o, e := a.Inspect(ctx, v); e != nil || !o.Present || !o.Exact {
		t.Fatal(o, e)
	}
	if e := a.Ensure(ctx, v); !errors.Is(e, ErrForeign) || len(mutations) != 1 {
		t.Fatal("direct ensure implicitly adopted", e)
	}
	// A matching metric does not authorize touching a different gateway or
	// a route with extra attributes, even if its remaining fields match.
	rows[1]["gateway"] = "192.0.2.9"
	if o, e := a.Inspect(ctx, v); e != nil || !o.Present || o.Exact || o.Owned {
		t.Fatal(o, e)
	}
	if e := a.Remove(ctx, v); !errors.Is(e, ErrForeign) || len(mutations) != 1 {
		t.Fatal("foreign route removed", e)
	}
	delete(rows[1], "gateway")
	rows = append(rows, rows[1])
	if o, e := a.Inspect(ctx, v); e != nil || !o.Present || o.Exact {
		t.Fatal("ambiguous slot", o, e)
	}
	rows = rows[:2]
	hasSource = false
	if o, e := a.Inspect(ctx, v); e != nil || !o.Present || o.Exact || !o.Owned {
		t.Fatal("partial source", o, e)
	}
	if e := a.Remove(ctx, v); e != nil {
		t.Fatal(e)
	}
	if len(rows) != 1 || rows[0]["dev"] != "other" || len(mutations) != 2 {
		t.Fatal("alternate route modified", rows, mutations)
	}
	if e := a.Remove(ctx, v); e != nil || len(mutations) != 2 {
		t.Fatal("absent remove mutated", e)
	}
	if claim := a.Claims(v); len(claim) != 1 || !strings.HasSuffix(claim[0], ":20") {
		t.Fatal(claim)
	}
}

func TestNativeRouteZeroMetricAndInvalidInventory(t *testing.T) {
	ctx := context.Background()
	v := routeFixture(0)
	a := RouteBinding{runIP: func(context.Context, ...string) ([]byte, error) {
		return []byte(`[{"type":"1","dst":"192.0.2.2/32","dev":"stltest","protocol":"4","scope":"253","prefsrc":"192.0.2.1","flags":[]}]`), nil
	}}
	row, exact, err := a.slot(ctx, v.Route, false)
	if err != nil || row == nil || !exact || row.Metric != 0 {
		t.Fatal(row, exact, err)
	}
	a.runIP = func(context.Context, ...string) ([]byte, error) { return []byte("null"), nil }
	if _, _, err = a.slot(ctx, v.Route, false); err == nil {
		t.Fatal("invalid inventory treated as absence")
	}
}

// Exercise the actual registry dispatch independently of the legacy wire.
// The fixture implements only the readback capability; no host mutation.
type routeResolverFixture struct {
	unreportedAdapter
	resolve func(context.Context, string) (string, error)
}

func (r routeResolverFixture) ResolveRouteAttachment(ctx context.Context, id string) (string, error) {
	return r.resolve(ctx, id)
}

func TestRouteAttachmentRegistryDispatch(t *testing.T) {
	ctx := context.Background()
	v := routeFixture(20)
	calls := 0
	resolver := routeResolverFixture{resolve: func(_ context.Context, id string) (string, error) {
		calls++
		if id != v.Route.LinkID {
			t.Fatal("wrong provider resource", id)
		}
		return "fixture-verified-device", nil
	}}
	reg := Registry{"stl": resolver, "unrelated": unreportedAdapter{}}
	r := NewRouteBinding("/selected/ip", reg)
	if name, err := r.attachment(ctx, v.Route); err != nil || name != "fixture-verified-device" || calls != 1 || r.ipPath != "/selected/ip" {
		t.Fatal("selected provider and independent ip executable", name, err, calls)
	}
	for _, ref := range []protocol.AttachmentRef{{Engine: "missing", Instance: v.Route.LinkID}, {Engine: "unrelated", Instance: v.Route.LinkID}} {
		if name, err := reg.ResolveRouteAttachment(ctx, ref); err == nil || name != "" || calls != 1 {
			t.Fatal("unsupported provider fell back to another engine", ref, name, err)
		}
	}
	reg["stl"] = routeResolverFixture{resolve: func(context.Context, string) (string, error) { return "", nil }}
	if name, err := r.attachment(ctx, v.Route); err == nil || name != "" {
		t.Fatal("missing native identity qualified", name, err)
	}
	denied := errors.New("unqualified fixture attachment")
	reg["stl"] = routeResolverFixture{resolve: func(context.Context, string) (string, error) { return "", denied }}
	if name, err := r.attachment(ctx, v.Route); !errors.Is(err, denied) || name != "" {
		t.Fatal("provider error lost", name, err)
	}
}
