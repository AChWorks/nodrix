//go:build linux

package agent

import (
	"context"
	"encoding/json"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// Opt-in, isolated guest-only proof using the existing verified STL link.
// A journal-owned logical source and both routes are exercised together.
// No Controller credentials, Backhaul, public listener or remote effects.
func TestNativeRouteBindingLifecycle(t *testing.T) {
	if os.Getenv("NODRIX_TEST_NATIVE_ROUTE") != "1" {
		t.Skip("requires explicitly authorized dedicated Stage B guest")
	}
	marker, err := os.ReadFile("/root/nodrix-stage-b/SCOPE")
	if os.Geteuid() != 0 || err != nil || strings.TrimSpace(string(marker)) != "NODRIX Issue 1 Stage B task-owned guest" {
		t.Fatal("requires root inside dedicated Stage B guest")
	}
	source, dest := os.Getenv("NODRIX_TEST_ROUTE_SOURCE"), os.Getenv("NODRIX_TEST_ROUTE_DESTINATION")
	for _, s := range []string{source, dest} {
		a, e := netip.ParseAddr(s)
		if e != nil || !a.Is4() || !a.IsPrivate() {
			t.Fatal("explicit private fixture addresses required")
		}
	}
	dir := os.Getenv("NODRIX_TEST_ROUTE_STATE")
	if !filepath.IsAbs(dir) || filepath.Dir(dir) != "/root/nodrix-stage-b" {
		t.Fatal("explicit new task-owned state directory required")
	}
	linkID := os.Getenv("NODRIX_TEST_ROUTE_LINK_ID")
	p := fixtureBinding("native-primary", linkID, 20)
	p.Route.Source, p.Route.Destination = source, dest
	alt := fixtureBinding("native-alternate", linkID, 100)
	alt.Route.Source, alt.Route.Destination = source, dest
	for _, v := range []protocol.Resource{p, alt} {
		if e := v.Validate(); e != nil {
			t.Fatal(e)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	ip := func(args ...string) ([]byte, error) {
		return exec.CommandContext(ctx, "/usr/sbin/ip", args...).CombinedOutput()
	}
	run := func(args ...string) []byte {
		t.Helper()
		out, e := ip(args...)
		if e != nil {
			t.Fatalf("ip %v: %v %s", args, e, out)
		}
		return out
	}
	var addresses []struct {
		Addresses []struct {
			Local string `json:"local"`
		} `json:"addr_info"`
	}
	if e := json.Unmarshal(run("-j", "-4", "address", "show"), &addresses); e != nil {
		t.Fatal(e)
	}
	for _, row := range addresses {
		for _, addr := range row.Addresses {
			if addr.Local == source || addr.Local == dest {
				t.Fatal("fixture address already assigned")
			}
		}
	}
	for _, addr := range []string{source, dest} {
		var rows []json.RawMessage
		if e := json.Unmarshal(run("-j", "-4", "route", "show", "table", "all", "exact", addr+"/32"), &rows); e != nil || rows == nil || len(rows) != 0 {
			t.Fatal("fixture host route already present or inventory unreadable", addr, e)
		}
	}
	if e := os.Mkdir(dir, 0700); e != nil {
		t.Fatal(e)
	}
	t.Log("retained fixture journal", dir)
	stl := engine.STL{Binary: "/usr/local/bin/stl", IP: "/usr/sbin/ip", Digest: "6410cac65c2acd57bfa7e8b34c84dfb984fd05999155b690b05e198aa08e53f0"}
	adapter := engine.NewRouteBinding(stl.IP, engine.Registry{"stl": stl})
	for _, v := range []protocol.Resource{p, alt} {
		o, e := adapter.Inspect(ctx, v)
		if e != nil || o.Present || !o.Exact {
			t.Fatal(o, e)
		}
	}
	address := protocol.Resource{Engine: "address", Instance: "logical-source", Address: &protocol.LogicalAddress{IP: source}}
	addressAdapter := engine.LogicalAddress{IP: "/usr/sbin/ip"}
	// If any effect fails, retain the exact fixture address and journal for
	// safe reconciliation rather than deleting potentially unknown state.
	clean := false
	defer func() {
		if !clean {
			t.Log("fixture retained on failure; inspect exact journal and route before cleanup")
		}
	}()
	registry := engine.Registry{"route": adapter, "address": addressAdapter}
	path := filepath.Join(dir, "journal.db")
	j, e := Open(ctx, path, "route-fixture", "stage-b", registry)
	if e != nil {
		t.Fatal(e)
	}
	defer func() {
		if j != nil {
			j.Close()
		}
	}()
	do := func(id, action string, v protocol.Resource, fence int64) {
		t.Helper()
		c := protocol.Command{Version: protocol.Version, ID: id, Node: "route-fixture", Epoch: "stage-b", Actor: "local-uid:0", Action: action, Resource: v, Fence: fence}
		r, e := j.Execute(ctx, c, "local", nil)
		if e != nil || r.State != "verified" {
			t.Fatalf("%s: %+v %v", id, r, e)
		}
		t.Logf("%s: %s %s", id, r.State, r.Detail)
	}
	do("address-take", "takeover", address, 0)
	do("address-add", "ensure", address, 1)
	t.Log("actual logical source:", string(run("-j", "-4", "address", "show", "dev", "lo")))
	do("primary-take", "takeover", p, 0)
	do("primary-add", "ensure", p, 1)
	do("primary-reapply", "ensure", p, 1)
	do("alternate-take", "takeover", alt, 0)
	do("alternate-add", "ensure", alt, 1)
	t.Log("actual two metric slots:", string(run("-j", "-d", "-N", "-4", "route", "show", "table", "main", "exact", dest+"/32")))
	// The address is shared by both paths; its removal must not erase
	// active routes. Simulate volatile kernel state loss, not a real reboot.
	c := protocol.Command{Version: protocol.Version, ID: "address-dependency", Node: "route-fixture", Epoch: "stage-b", Actor: "local-uid:0", Action: "remove", Resource: address, Fence: 1}
	if r, err := j.Execute(ctx, c, "local", nil); err != nil || r.State != "rejected" {
		t.Fatal("dependent logical address removal admitted", r, err)
	}
	for _, v := range []protocol.Resource{p, alt} {
		if e = adapter.Remove(ctx, v); e != nil {
			t.Fatal(e)
		}
	}
	if e = addressAdapter.Remove(ctx, address); e != nil {
		t.Fatal(e)
	}
	j.Close()
	j = nil
	j, e = Open(ctx, path, "route-fixture", "stage-b", registry)
	if e != nil {
		t.Fatal(e)
	}
	if e = j.RestoreNetwork(ctx, 10*time.Second, func(r protocol.Receipt) {
		t.Logf("boot restore %s: %s %s", r.Resource, r.State, r.Detail)
	}); e != nil {
		t.Fatal(e)
	}
	do("primary-remove", "remove", p, 1)
	o, e := adapter.Inspect(ctx, alt)
	if e != nil || !o.Present || !o.Exact {
		t.Fatal("alternate not preserved", o, e)
	}
	do("alternate-remove", "remove", alt, 1)
	for _, v := range []protocol.Resource{p, alt} {
		o, e := adapter.Inspect(ctx, v)
		if e != nil || o.Present || !o.Exact {
			t.Fatal(o, e)
		}
	}
	do("address-remove", "remove", address, 1)
	if o, err := addressAdapter.Inspect(ctx, address); err != nil || o.Present || !o.Exact {
		t.Fatal("logical address not absent", o, err)
	}
	clean = true
	t.Log("exact native routes and managed logical address removed; journal retained")
}
