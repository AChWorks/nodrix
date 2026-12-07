package agent

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// Actual published STL in a dedicated guest, with a private network and
// mount namespace per endpoint. The installed state and units are untouched.
func TestNativeSTLPlainLab(t *testing.T) {
	phase := os.Getenv("NODRIX_TEST_STL_PLAIN_PHASE")
	if phase == "" {
		t.Skip("select isolated dedicated guest fixture")
	}
	scope, err := os.ReadFile("/root/nodrix-lab/SCOPE")
	if os.Geteuid() != 0 || err != nil || strings.TrimSpace(string(scope)) != "AChWorks/nodrix#1 dedicated lab" {
		t.Fatal("dedicated guest required")
	}
	n, e := os.Readlink("/proc/self/ns/net")
	host, he := os.Readlink("/proc/1/ns/net")
	if e != nil || he != nil || n == host {
		t.Fatal("private network namespace required")
	}
	dir := os.Getenv("NODRIX_TEST_STL_PLAIN_STATE")
	if !strings.HasPrefix(dir, "/root/nodrix-lab/r1-plain-") || filepath.Base(dir) != "a" && filepath.Base(dir) != "b" {
		t.Fatal("selected fixture state required")
	}
	a, e := os.Stat(filepath.Join(dir, "stl-state"))
	b, be := os.Stat("/var/lib/simple-tun-link")
	if e != nil || be != nil || !os.SameFile(a, b) {
		t.Fatal("private provider state mount required", e, be)
	}
	if _, e = os.Stat("/run/systemd/system"); !os.IsNotExist(e) {
		t.Fatal("isolated systemd runtime required")
	}
	var cfg struct {
		Link           protocol.Resource
		Binary, Digest string
	}
	raw, e := os.ReadFile(filepath.Join(dir, "fixture.json"))
	if e != nil || json.Unmarshal(raw, &cfg) != nil || cfg.Link.Validate() != nil || cfg.Link.Link == nil || !cfg.Link.Link.UsesPlainNativeConfig() || !protocol.ValidDigest(cfg.Digest) {
		t.Fatal("invalid fixture", e)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	stl := engine.STL{Binary: cfg.Binary, IP: "/usr/sbin/ip", Digest: cfg.Digest}
	j, e := Open(ctx, filepath.Join(dir, "journal.db"), "plain-fixture", "r1", engine.Registry{"stl": stl})
	if e != nil {
		t.Fatal(e)
	}
	defer j.Close()
	c := func(id, action string) protocol.Command {
		x := protocol.Command{Version: protocol.CommandSTLPlainVersion, ID: id, Node: "plain-fixture", Epoch: "r1", Actor: "fixture", Action: action, Resource: cfg.Link}
		return x
	}
	run := func(x protocol.Command) protocol.Receipt {
		t.Helper()
		r, e := j.Execute(ctx, x, "remote", nil)
		if e != nil || r.State != "verified" || r.ValidateFor(x, "remote") != nil {
			t.Fatalf("%s receipt: %+v %v", x.Action, r, e)
		}
		t.Logf("%s %s %s", cfg.Link.Link.Backend, x.Action, r.Detail)
		return r
	}
	check := func() {
		t.Helper()
		o, e := stl.Inspect(ctx, cfg.Link)
		if e != nil || !o.Exact || !o.Present || !o.Owned || o.PassiveLink == nil || o.PassiveLink.MTUBytes == nil || *o.PassiveLink.MTUBytes != 1280 {
			t.Fatalf("native readback %+v %v", o, e)
		}
		d, e := stl.ResolveRouteAttachment(ctx, cfg.Link.Instance)
		if e != nil || d != o.PassiveLink.Interface {
			t.Fatal("route selection", d, e)
		}
		t.Log("NATIVE_READBACK", o.PassiveLink.Interface, *o.PassiveLink.MTUBytes)
	}
	switch phase {
	case "ensure":
		o, e := stl.Inspect(ctx, cfg.Link)
		if e != nil || o.Present || !o.Exact {
			t.Fatal("fixture not absent", o, e)
		}
		x := c("ensure", "ensure")
		run(x)
		run(x)
		check()
	case "check":
		check()
	case "stop", "start":
		x := c("inspect-"+phase, "inspect")
		x.InstanceLifecycle = &protocol.InstanceLifecycleSelection{}
		r := run(x)
		y, e := protocol.InstanceActionFromInspection(x, r, phase, phase)
		if e != nil {
			t.Fatal(e)
		}
		r = run(y)
		run(y)
		if phase == "stop" && r.NativeLifecycle != protocol.InstanceStopped || phase == "start" && r.NativeLifecycle != protocol.InstanceActive {
			t.Fatal(r)
		}
		if phase == "start" {
			check()
		}
	case "remove":
		run(c("remove", "remove"))
		o, e := stl.Inspect(ctx, cfg.Link)
		if e != nil || o.Present || !o.Exact {
			t.Fatal("native removal not verified", o, e)
		}
	default:
		t.Fatal("unknown phase")
	}
	assertSQLiteVersion(t, j.db, journalSTLPlain)
	t.Log("STL_PLAIN_NATIVE_PASS", cfg.Link.Link.Backend, phase)
}
