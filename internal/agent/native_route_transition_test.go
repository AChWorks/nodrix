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

// Explicitly selected dedicated guest, fresh fixture-owned logical /32s,
// existing verified links, isolated Journal. Each phase opens the same
// durable Journal, without replacing the installed Agent or Controller.
func TestNativeRouteTransitionGuest(t *testing.T) {
	host := os.Getenv("NODRIX_TEST_ROUTE_TRANSITION_HOST")
	if host == "" {
		t.Skip("requires explicitly selected dedicated native lab guest")
	}
	actual, err := os.Hostname()
	if err != nil || host != actual || os.Geteuid() != 0 {
		t.Fatal("exact authorized guest identity required")
	}
	dir := os.Getenv("NODRIX_TEST_ROUTE_TRANSITION_DIR")
	if !filepath.IsAbs(dir) || filepath.Dir(dir) != "/var/tmp" || !strings.HasPrefix(filepath.Base(dir), "nodrix-route-transition-") {
		t.Fatal("select isolated existing fixture directory")
	}
	st, err := os.Lstat(dir)
	if err != nil || !st.IsDir() || st.Mode().Perm() != 0700 {
		t.Fatal("private fixture directory required", err)
	}
	source, dest := os.Getenv("NODRIX_TEST_ROUTE_TRANSITION_SOURCE"), os.Getenv("NODRIX_TEST_ROUTE_TRANSITION_DEST")
	for _, ip := range []string{source, dest} {
		a, e := netip.ParseAddr(ip)
		if e != nil || !a.Is4() || !a.IsPrivate() {
			t.Fatal("explicit private fixture endpoints required")
		}
	}
	digest := os.Getenv("NODRIX_TEST_ROUTE_TRANSITION_STL_SHA256")
	if !protocol.ValidDigest(digest) {
		t.Fatal("exact installed STL artifact digest required")
	}
	p := fixtureBinding("transition-primary", os.Getenv("NODRIX_TEST_ROUTE_TRANSITION_PRIMARY"), 20)
	g := fixtureBinding("transition-standby", os.Getenv("NODRIX_TEST_ROUTE_TRANSITION_STANDBY"), 100)
	for _, r := range []protocol.Resource{p, g} {
		r.Route.Source, r.Route.Destination = source, dest
		if r.Validate() != nil {
			t.Fatal("invalid fixture route", r.Key())
		}
	}
	if p.Route.LinkID == g.Route.LinkID {
		t.Fatal("distinct verified native links required")
	}
	addr := protocol.Resource{Engine: "address", Instance: "transition-address", Address: &protocol.LogicalAddress{IP: source}}
	stl := engine.STL{Binary: "/usr/local/bin/stl", IP: "/usr/sbin/ip", Digest: digest}
	adapter := engine.NewRouteBinding(stl.IP, engine.Registry{"stl": stl})
	address := engine.LogicalAddress{IP: "/usr/sbin/ip"}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	phase := os.Getenv("NODRIX_TEST_ROUTE_TRANSITION_PHASE")
	path := filepath.Join(dir, "journal.db")
	if phase == "stage" {
		if _, err = os.Lstat(path); !os.IsNotExist(err) {
			t.Fatal("new fixture journal required")
		}
		// An empty main-table slot alone does not establish that the
		// fixture addresses are unused in other routing domains.
		for _, ip := range []string{source, dest} {
			raw, e := exec.CommandContext(ctx, "/usr/sbin/ip", "-j", "-4", "route", "show", "table", "all", "exact", ip+"/32").Output()
			must(e)
			var rows []json.RawMessage
			if json.Unmarshal(raw, &rows) != nil || rows == nil || len(rows) != 0 {
				t.Fatal("fixture address/route occupied", ip)
			}
		}
		o, e := address.Inspect(ctx, addr)
		must(e)
		if o.Present || !o.Exact {
			t.Fatal("fixture local source not independently absent")
		}
		for _, v := range []protocol.Resource{p, g} {
			o, e = adapter.Inspect(ctx, v)
			must(e)
			if o.Present || !o.Exact {
				t.Fatal("fixture route not independently absent", v.Key())
			}
		}
	} else if _, err = os.Stat(path); err != nil {
		t.Fatal("existing exact fixture journal required", err)
	}
	j, err := Open(ctx, path, host, "transition-fixture", engine.Registry{"route": adapter, "address": address})
	must(err)
	defer j.Close()
	command := func(id, action string, v protocol.Resource) protocol.Command {
		return protocol.Command{Version: protocol.Version, ID: id, Node: host, Epoch: "transition-fixture", Actor: "native-fixture", Action: action, Resource: v}
	}
	do := func(c protocol.Command, want string) protocol.Receipt {
		t.Helper()
		r, e := j.Execute(ctx, c, "remote", nil)
		if e != nil || r.State != want || r.ValidateFor(c, "remote") != nil {
			t.Fatal(c.ID, want, r, e)
		}
		return r
	}
	observe := func(v protocol.Resource, want string) {
		t.Helper()
		o, e := adapter.ObserveRouteSelection(ctx, v)
		must(e)
		if o.SlotState != "verified" || o.Selection == nil || o.Selection.State != want {
			t.Fatal("native FIB", v.Key(), o)
		}
		t.Logf("FIB %s slot=%s selection=%s actual_device=%s", v.Key(), o.SlotState, o.Selection.State, o.Selection.Device)
	}
	switch phase {
	case "stage":
		do(command("stage-address", "ensure", addr), "verified")
		do(command("stage-standby", "ensure", g), "verified")
		do(command("stage-primary", "ensure", p), "verified")
		observe(p, "selected")
		observe(g, "different")
	case "withdraw", "restore":
		c := command(phase+"-prepare", protocol.RoutePrepareAction, p)
		c.RouteTransition = &protocol.RouteTransition{Mode: phase, Guard: g}
		recoveryBound := os.Getenv("NODRIX_TEST_ROUTE_RECOVERY_BINDING") == "1"
		if recoveryBound {
			peer := os.Getenv("NODRIX_TEST_ROUTE_RECOVERY_PEER")
			if !protocol.ValidID(peer) || peer == host {
				t.Fatal("exact dedicated recovery peer required")
			}
			c.RouteTransition.PlanID = "native-recovery-" + phase
			c.RouteTransition.PlanSHA256 = protocol.Digest([]byte("isolated-native-plan-" + phase))
			c.RouteTransition.RecoverySHA256 = protocol.Digest([]byte("isolated-native-recovery-" + phase))
			c.RouteTransition.PeerNode = peer
		}
		r := do(c, "verified")
		if r.RouteTransition == nil {
			t.Fatal("preparation lacks native evidence")
		}
		if recoveryBound {
			x := r.RouteTransition
			if x.TargetAttachment == nil || x.GuardAttachment == nil || x.TargetAttachment.Name == x.GuardAttachment.Name || x.TargetAttachment.Index == x.GuardAttachment.Index {
				t.Fatal("independent native attachment unavailable", x)
			}
			t.Logf("NATIVE_RECOVERY_ATTACHMENT_PASS target=%s/%d/%d guard=%s/%d/%d", x.TargetAttachment.Name, x.TargetAttachment.Index, x.TargetAttachment.MTU, x.GuardAttachment.Name, x.GuardAttachment.Index, x.GuardAttachment.MTU)
		}
		effect := switchFromPreparation(phase+"-effect", c, r)
		r = do(effect, "verified")
		want := "target"
		selected := p
		if phase == "withdraw" {
			want = "guard"
			selected = g
		}
		if r.RouteTransition == nil || r.RouteTransition.Selected != want {
			t.Fatal("local FIB unqualified", r)
		}
		if again := do(effect, "verified"); !again.Equal(r) {
			t.Fatal("native transition replay diverged")
		}
		observe(selected, "selected")
		t.Logf("NATIVE_ROUTE_TRANSITION_EFFECT phase=%s selected=%s device=%s receipt=%s", phase, want, r.RouteTransition.SelectedDevice, r.Fingerprint)
	case "cleanup":
		// Scope of cleanup is the two exact fixture slots and address;
		// never touch a link or an unrelated route. Unknown ownership
		// retains the journal for explicit reconciliation.
		for _, v := range []protocol.Resource{p, g, addr} {
			s, e := j.Status(ctx, v.Key())
			must(e)
			if s["pending"] != "" {
				t.Fatal("unresolved fixture effect; retain journal", v.Key())
			}
			if s["managed"] == true {
				do(command("cleanup-"+v.Instance, "remove", v), "verified")
			}
			a := engine.Adapter(adapter)
			if v.Address != nil {
				a = address
			}
			o, e := a.Inspect(ctx, v)
			must(e)
			if o.Present || !o.Exact {
				t.Fatal("fixture absence not verified", v.Key())
			}
		}
		t.Log("NATIVE_ROUTE_TRANSITION_CLEANUP_PASS")
	default:
		t.Fatal("select stage, withdraw, restore or cleanup")
	}
}
