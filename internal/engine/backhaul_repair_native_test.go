//go:build linux

package engine_test

import (
	"context"
	"crypto/rand"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/agent"
	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// Actual existing Backhaul adapter, systemd, SQLite and independent
// loopback application payload. Explicit opt-in on the selected dedicated
// lab guest. Unique owned fixtures only; no installed Agent/Controller
// service replacement, route modifications, or external traffic.
func TestNativeBackhaulRepairPayload(t *testing.T) {
	host := os.Getenv("NODRIX_TEST_REPAIR_NATIVE_HOST")
	if host == "" {
		t.Skip("requires explicitly selected dedicated systemd lab guest")
	}
	actual, err := os.Hostname()
	if err != nil || host != actual || os.Geteuid() != 0 {
		t.Fatal("exact dedicated native lab identity required")
	}
	digest := os.Getenv("NODRIX_TEST_REPAIR_NATIVE_ARTIFACT_SHA256")
	templateDigest := os.Getenv("NODRIX_TEST_REPAIR_NATIVE_TEMPLATE_SHA256")
	if !protocol.ValidDigest(digest) || !protocol.ValidDigest(templateDigest) {
		t.Fatal("exact installed artifact and template digests required")
	}
	u, err := user.Lookup("nodrix-backhaul")
	if err != nil {
		t.Fatal(err)
	}
	uid, err := strconv.Atoi(u.Uid)
	if err != nil {
		t.Fatal(err)
	}
	gid, err := strconv.Atoi(u.Gid)
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	credential := []byte(rand.Text())
	if err = os.WriteFile(filepath.Join(root, "fixture"), credential, 0600); err != nil {
		t.Fatal(err)
	}
	b := engine.Backhaul{Binary: "/usr/local/bin/backhaul", Digest: digest, Root: "/var/lib/nodrix/backhaul", Credentials: root, Systemctl: "/usr/bin/systemctl", SS: "/usr/bin/ss", Template: "/etc/systemd/system/nodrix-backhaul@.service", TemplateDigest: templateDigest, EngineUID: uid, EngineGID: gid, ObserveInterval: 50 * time.Millisecond}
	ctx, cancel := context.WithTimeout(context.Background(), 75*time.Second)
	defer cancel()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	backend, err := net.Listen("tcp4", "127.0.0.1:0")
	must(err)
	defer backend.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			c, e := backend.Accept()
			if e != nil {
				return
			}
			_ = c.SetDeadline(time.Now().Add(2 * time.Second))
			buf := make([]byte, 32)
			if _, e = io.ReadFull(c, buf); e == nil {
				_, _ = c.Write(buf)
			}
			_ = c.Close()
		}
	}()
	defer func() { _ = backend.Close(); <-done }()
	control, err := net.Listen("tcp4", "127.0.0.1:0")
	must(err)
	entry, err := net.Listen("tcp4", "127.0.0.1:0")
	must(err)
	tunnel, entryAddr := control.Addr().String(), entry.Addr().String()
	must(control.Close())
	must(entry.Close())
	prefix := "repair-" + protocol.Digest([]byte(root))[:20]
	server := protocol.Resource{Engine: "backhaul", Instance: prefix + "-server", Backhaul: &protocol.Backhaul{Role: "server", Transport: "tcp", Tunnel: tunnel, Entry: entryAddr, Backend: backend.Addr().String(), Credential: "fixture"}}
	client := protocol.Resource{Engine: "backhaul", Instance: prefix + "-client", Backhaul: &protocol.Backhaul{Role: "client", Transport: "tcp", Tunnel: tunnel, Credential: "fixture"}}
	for _, v := range []protocol.Resource{server, client} {
		o, e := b.Inspect(ctx, v)
		if e != nil || o.Present || !o.Exact {
			t.Fatal("native fixture not independently absent", v.Key(), o, e)
		}
		t.Cleanup(func() {
			c, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			if e := b.Remove(c, v); e != nil {
				t.Errorf("fixture cleanup %s: %v", v.Key(), e)
				return
			}
			o, e := b.Inspect(c, v)
			if e != nil || o.Present || !o.Exact {
				t.Errorf("fixture absence unqualified %s: %+v %v", v.Key(), o, e)
			}
		})
	}
	j, err := agent.Open(ctx, filepath.Join(root, "journal.db"), "repair-lab", "repair-epoch", engine.Registry{"backhaul": b})
	must(err)
	defer j.Close()
	command := func(id, action, revision string, v protocol.Resource) protocol.Command {
		return protocol.Command{Version: protocol.Version, ID: id, Node: "repair-lab", Epoch: "repair-epoch", Actor: "native-fixture", Action: action, Resource: v, RepairRevision: revision}
	}
	execute := func(c protocol.Command, want string) protocol.Receipt {
		t.Helper()
		r, e := j.Execute(ctx, c, "remote", nil)
		if e != nil || r.State != want || r.ValidateFor(c, "remote") != nil {
			t.Fatal(c.ID, want, r, e)
		}
		return r
	}
	token := func(v protocol.Resource) string {
		t.Helper()
		s, e := j.Status(ctx, v.Key())
		must(e)
		x, _ := s["repair_revision"].(string)
		if !protocol.ValidDigest(x) {
			t.Fatal("missing exact managed revision")
		}
		return x
	}
	payloadAttempt := func() bool {
		message := []byte(protocol.Digest([]byte(rand.Text()))[:32])
		c, e := net.DialTimeout("tcp4", entryAddr, 300*time.Millisecond)
		if e != nil {
			return false
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(time.Second))
		_, e = c.Write(message)
		out := make([]byte, len(message))
		if e == nil {
			_, e = io.ReadFull(c, out)
		}
		return e == nil && string(out) == string(message)
	}
	payload := func() {
		t.Helper()
		deadline := time.Now().Add(12 * time.Second)
		for time.Now().Before(deadline) && ctx.Err() == nil {
			if payloadAttempt() {
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
		t.Fatal("independent application payload unavailable")
	}
	pid := func(v protocol.Resource) int {
		t.Helper()
		r, e := b.ObserveBackhaulRuntime(ctx, v)
		must(e)
		if r.MainPID == nil || *r.MainPID <= 0 || r.ProcessState != "verified" {
			t.Fatal("native process identity unavailable", v.Key(), r.ProcessState)
		}
		return *r.MainPID
	}
	execute(command("server-create", "ensure", "", server), "verified")
	execute(command("client-create", "ensure", "", client), "verified")
	payload()
	siblingPID := pid(server)
	// Existing owned configuration remains the exact native snapshot after
	// the original provisioning reference is retired.
	must(os.Remove(filepath.Join(root, "fixture")))
	rev := token(client)
	unit := "nodrix-backhaul@" + protocol.Digest([]byte(client.Key())) + ".service"
	stop := func() {
		t.Helper()
		if out, e := exec.CommandContext(ctx, b.Systemctl, "stop", unit).CombinedOutput(); e != nil {
			t.Fatal("fixture stop", e, string(out))
		}
		r, e := j.ObserveManagedBackhaul(ctx, client)
		must(e)
		if r.RepairRevision != token(client) || r.Reading == nil || r.Reading.ConfigurationState != "verified" || r.Reading.UnitActiveState != "inactive" || r.Reading.MainPID == nil || *r.Reading.MainPID != 0 {
			t.Fatal("stopped owned client not verified")
		}
	}
	stop()
	if payloadAttempt() {
		t.Fatal("payload unexpectedly survived stopped sole client")
	}
	c := command("client-repair", "repair", rev, client)
	r := execute(c, "verified")
	payload()
	repairedPID := pid(client)
	if execute(c, "verified").Fingerprint != r.Fingerprint {
		t.Fatal("receipt replay changed")
	}
	execute(command("client-healthy", "repair", rev, client), "verified")
	if pid(client) != repairedPID || pid(server) != siblingPID {
		t.Fatal("healthy repair restarted a process or changed sibling")
	}
	execute(command("client-remove", "remove", "", client), "verified")
	execute(command("client-old-removed", "repair", rev, client), "rejected")
	// Intentional recreation, unlike repair, requires provisioned material.
	must(os.WriteFile(filepath.Join(root, "fixture"), credential, 0600))
	execute(command("client-recreate", "ensure", "", client), "verified")
	newRev := token(client)
	if newRev == rev {
		t.Fatal("same-spec recreation reused revision")
	}
	stop()
	execute(command("client-old-recreated", "repair", rev, client), "rejected")
	stopped, e := j.ObserveManagedBackhaul(ctx, client)
	must(e)
	if stopped.Reading == nil || stopped.Reading.UnitActiveState != "inactive" {
		t.Fatal("stale repair started service")
	}
	execute(command("client-new-repair", "repair", newRev, client), "verified")
	payload()
	if pid(server) != siblingPID {
		t.Fatal("independent server restarted")
	}
	execute(command("client-clean", "remove", "", client), "verified")
	execute(command("server-clean", "remove", "", server), "verified")
	fmt.Printf("NATIVE_BACKHAUL_REPAIR_PAYLOAD_PASS fixture=%s exact owned stopped client, payload before/after, unchanged server PID, idempotent healthy repair, stale incarnation rejected, native cleanup\n", prefix)
}
