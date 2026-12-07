package engine

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/AChWorks/nodrix/internal/protocol"
)

func TestRouteTransitionNativeSelectionGuard(t *testing.T) {
	ctx := context.Background()
	p := routeFixture(20)
	g := routeFixture(100)
	g.Instance = "guard"
	g.Route.LinkID = "lnk_22222222222222222222222222222222"
	tr := protocol.RouteTransition{Mode: "withdraw", Guard: g}
	makeRow := func(v protocol.Resource, dev string) map[string]any {
		return map[string]any{"type": "1", "dst": v.Route.Destination, "dev": dev, "protocol": "4", "scope": "253", "prefsrc": v.Route.Source, "metric": *v.Route.Metric, "flags": []string{}}
	}
	primary, guard := makeRow(p, "gre-test"), makeRow(g, "ipip-test")
	rows := []map[string]any{primary, guard}
	selected := primary
	a := RouteBinding{resolveAttachment: func(_ context.Context, ref protocol.AttachmentRef) (string, error) {
		if ref == p.Route.Attachment() {
			return "gre-test", nil
		}
		return "ipip-test", nil
	}, runIP: func(_ context.Context, args ...string) ([]byte, error) {
		if args[3] == "-4" && args[4] == "route" && args[5] == "show" {
			return json.Marshal(rows)
		}
		if len(args) > 5 && args[3] == "-4" && args[4] == "route" && args[5] == "get" {
			v := map[string]any{}
			for k, x := range selected {
				v[k] = x
			}
			v["table"] = "254"
			return json.Marshal([]any{v})
		}
		if args[2] == "address" {
			return []byte(`[{"ifname":"lo","flags":["LOOPBACK"],"addr_info":[{"family":"inet","local":"192.0.2.1","prefixlen":32}]}]`), nil
		}
		t.Fatalf("unexpected native read or mutation %v", args)
		return nil, nil
	}}
	check := func(wantPresent bool, want string, ok bool) {
		t.Helper()
		p, s, _, e := a.CheckRouteTransition(ctx, p, tr)
		if (e == nil) != ok || ok && (p != wantPresent || s != want) {
			t.Fatal(p, s, e)
		}
	}
	check(true, "target", true)
	// A third higher-cost candidate is permitted, but another
	// eligible successor must not be silently selected on withdrawal.
	third := routeFixture(200)
	rows = append(rows, makeRow(third, "third"))
	check(true, "target", true)
	rows[2]["metric"] = uint32(50)
	check(false, "", false)
	rows = rows[:2]
	guard["flags"] = []string{"linkdown"}
	check(false, "", false)
	guard["flags"] = []string{}
	guard["gateway"] = "192.0.2.9"
	check(false, "", false)
	delete(guard, "gateway")
	rows = []map[string]any{guard}
	selected = guard
	check(false, "guard", true)
	if dev, e := a.VerifyRouteTransition(ctx, p, tr); e != nil || dev != "ipip-test" {
		t.Fatal(dev, e)
	}
	tr.Mode = "restore"
	check(false, "guard", true)
	rows = []map[string]any{primary, guard}
	selected = primary
	check(false, "", false)
	if dev, e := a.VerifyRouteTransition(ctx, p, tr); e != nil || dev != "gre-test" {
		t.Fatal(dev, e)
	}
	selected = guard
	if _, e := a.VerifyRouteTransition(ctx, p, tr); e == nil {
		t.Fatal("verified presence promoted to FIB selection")
	}
}
