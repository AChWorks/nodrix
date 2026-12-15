package agent

import (
	"context"
	"encoding/json"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// Explicit private fixture, executed in the two already-authorized lab
// guests. Uses the production Agent journal and actual installed STL, not
// the installed Agent service or its database. No external peers.
func TestNativeGREFouLab(t *testing.T) {
	phase := os.Getenv("NODRIX_TEST_FOU_PHASE")
	if phase == "" {
		t.Skip("select explicit dedicated guest fixture")
	}
	scope, err := os.ReadFile("/root/nodrix-lab/SCOPE")
	if os.Geteuid() != 0 || err != nil || strings.TrimSpace(string(scope)) != "AChWorks/nodrix#1 dedicated lab" {
		t.Fatal("dedicated guest scope required")
	}
	dir := os.Getenv("NODRIX_TEST_FOU_STATE")
	if filepath.Dir(dir) != "/root/nodrix-lab" || !strings.HasPrefix(filepath.Base(dir), "r1-fou-") {
		t.Fatal("explicit dedicated fixture state required")
	}
	var c struct {
		Link        protocol.Resource `json:"link"`
		Source      string            `json:"source"`
		Destination string            `json:"destination"`
		STLBinary   string            `json:"stl_binary"`
		STLDigest   string            `json:"stl_digest"`
	}
	raw, err := os.ReadFile(filepath.Join(dir, "fixture.json"))
	if err != nil || json.Unmarshal(raw, &c) != nil || c.Link.Validate() != nil || c.Link.Link == nil || c.Link.Link.Backend != protocol.STLModeGREFou || !protocol.ValidDigest(c.STLDigest) || !filepath.IsAbs(c.STLBinary) {
		t.Fatal("invalid explicit native FOU fixture", err)
	}
	for _, s := range []string{c.Source, c.Destination, c.Link.Link.UnderlayLocal, c.Link.Link.UnderlayPeer} {
		a, e := netip.ParseAddr(s)
		if e != nil || !a.Is4() || !a.IsPrivate() {
			t.Fatal("private IPv4 fixture required")
		}
	}
	for _, s := range []string{c.Link.Link.Local, c.Link.Link.Peer} {
		p, e := netip.ParsePrefix(s)
		if e != nil || !p.Addr().IsPrivate() {
			t.Fatal("private overlay required")
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	ip := func(args ...string) []byte {
		t.Helper()
		out, e := exec.CommandContext(ctx, "/usr/sbin/ip", args...).CombinedOutput()
		if e != nil {
			t.Fatalf("ip %v: %v %s", args, e, out)
		}
		return out
	}
	stl := engine.STL{Binary: c.STLBinary, IP: "/usr/sbin/ip", Digest: c.STLDigest}
	address := protocol.Resource{Engine: "address", Instance: "fou-source", Address: &protocol.LogicalAddress{IP: c.Source}}
	route := fixtureBinding("fou-route", c.Link.Instance, 20)
	route.Route.Source, route.Route.Destination = c.Source, c.Destination
	ref := route.Route.Attachment()
	route.Route.LinkID = ""
	route.Route.AttachmentRef = &ref
	registry := engine.Registry{"stl": stl, "address": engine.LogicalAddress{IP: stl.IP}}
	registry["route"] = engine.NewRouteBinding(stl.IP, registry)
	path := filepath.Join(dir, "journal.db")
	if phase == "create" {
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			t.Fatal("fixture journal exists")
		}
		for _, v := range []protocol.Resource{c.Link, address, route} {
			o, e := registry[v.Engine].Inspect(ctx, v)
			if e != nil || o.Present || !o.Exact {
				t.Fatal("fixture not absent", v.Key(), o, e)
			}
		}
	} else if _, err := os.Stat(path); err != nil {
		t.Fatal("fixture state missing", err)
	}
	j, err := Open(ctx, path, "fou-fixture", "r1", registry)
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	do := func(id, action string, v protocol.Resource, fence int64, want string) {
		t.Helper()
		command := protocol.Command{Version: protocol.Version, ID: id, Node: "fou-fixture", Epoch: "r1", Fence: fence, Actor: "local-uid:0", Action: action, Resource: v}
		r, e := j.Execute(ctx, command, "local", nil)
		if e != nil || r.State != want || !r.Match(command) {
			t.Fatalf("%s: %+v %v", id, r, e)
		}
		t.Logf("%s %s %s", id, r.State, r.Detail)
	}
	verified := func() {
		t.Helper()
		o, e := stl.Inspect(ctx, c.Link)
		if e != nil || !o.Present || !o.Exact || !o.Owned || o.PassiveLink == nil {
			t.Fatal("native link not verified", o, e)
		}
		routeEvidence, e := j.ObserveManagedRoute(ctx, route)
		if e != nil || routeEvidence.Reading == nil || routeEvidence.Reading.SlotState != "verified" || routeEvidence.Reading.Selection == nil || routeEvidence.Reading.Selection.State != "selected" || routeEvidence.Reading.ExpectedDevice != o.PassiveLink.Interface {
			t.Fatal("route attachment/selection not verified", routeEvidence, e)
		}
		t.Logf("FOU_NATIVE_SELECTED device=%s ifindex=%d source=%s destination=%s", o.PassiveLink.Interface, o.PassiveLink.IfIndex, c.Source, c.Destination)
	}
	switch phase {
	case "create":
		for _, v := range []protocol.Resource{c.Link, address, route} {
			do(v.Engine+"-takeover", "takeover", v, 0, "verified")
			do(v.Engine+"-ensure", "ensure", v, 1, "verified")
		}
		do("link-reapply", "ensure", c.Link, 1, "verified")
		do("link-dependent", "remove", c.Link, 1, "rejected")
		do("address-dependent", "remove", address, 1, "rejected")
		assertSQLiteVersion(t, j.db, journalCurrent)
		verified()
	case "reconcile-absent":
		o, e := stl.Inspect(ctx, c.Link)
		if e != nil || o.Present || !o.Exact {
			t.Fatal("cannot reconcile uncertain fixture to absent state", o, e)
		}
		do("link-reconcile-absent", "reconcile", c.Link, 1, "verified")
		state, e := j.Status(ctx, c.Link.Key())
		if e != nil || state["managed"] != false || state["pending"] != "" {
			t.Fatal("fixture reconciliation not terminal", state, e)
		}
		out, e := j.Outbox(ctx)
		if e != nil {
			t.Fatal(e)
		}
		for _, v := range out {
			if v.Command.ID == "stl-ensure" && v.Receipt.State != "rejected" {
				t.Fatal("prior effect not reconciled", v.Receipt)
			}
		}
	case "inspect":
		verified()
	case "repair":
		verified()
		l := c.Link.Link
		var rows []struct {
			Device string `json:"dev"`
			From   string `json:"from"`
		}
		if err = json.Unmarshal(ip("-4", "-json", "route", "get", l.UnderlayPeer, "from", l.UnderlayLocal), &rows); err != nil || len(rows) != 1 || rows[0].From != l.UnderlayLocal || rows[0].Device == "" {
			t.Fatal("underlay unresolved", err)
		}
		port := strconv.Itoa(int(l.UDPPort))
		// Fault injection touches only the exact independently verified
		// private fixture mapping; keep its interface and dependent route.
		ip("fou", "del", "port", port, "local", l.UnderlayLocal, "peer", l.UnderlayPeer, "peer_port", port, "dev", rows[0].Device)
		o, e := stl.Inspect(ctx, c.Link)
		if e != nil || !o.Present || o.Exact || !o.Owned || o.PassiveLink != nil {
			t.Fatal("missing receiver not distinguished", o, e)
		}
		if _, e = stl.ResolveRouteAttachment(ctx, c.Link.Instance); e == nil {
			t.Fatal("missing receiver accepted as attachment")
		}
		do("link-recover-mapping", "ensure", c.Link, 1, "verified")
		verified()
	case "remove":
		verified()
		do("route-remove", "remove", route, 1, "verified")
		do("address-remove", "remove", address, 1, "verified")
		do("link-remove", "remove", c.Link, 1, "verified")
		for _, v := range []protocol.Resource{c.Link, address, route} {
			o, e := registry[v.Engine].Inspect(ctx, v)
			if e != nil || o.Present || !o.Exact {
				t.Fatal("fixture retained", v.Key(), o, e)
			}
		}
		var mappings []struct {
			Port uint16 `json:"port"`
		}
		if err = json.Unmarshal(ip("-json", "fou", "show"), &mappings); err != nil || mappings == nil {
			t.Fatal("receiver inventory unavailable", err)
		}
		for _, m := range mappings {
			if m.Port == c.Link.Link.UDPPort {
				t.Fatal("fixture receiver retained")
			}
		}
	default:
		t.Fatal("unknown phase")
	}
	t.Log("FOU_NATIVE_LAB_PASS", phase)
}
