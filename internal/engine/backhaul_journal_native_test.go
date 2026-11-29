//go:build linux

package engine_test

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/agent"
	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// Actual adapter + actual systemd + actual SQLite, using temporary local
// loopback-only instances in the existing dedicated Stage B guest. The
// callback interrupts the real production deletion sequence, not a model
// of it. No deployment trust or inter-node data-plane assertion.
func TestNativeBackhaulRemovalJournalFaults(t *testing.T) {
	if os.Getenv("NODRIX_TEST_NATIVE_SYSTEMD") != "1" {
		t.Skip("requires dedicated explicitly authorized Stage B VM")
	}
	if os.Geteuid() != 0 {
		t.Fatal("requires root inside dedicated VM")
	}
	scope, err := os.ReadFile("/root/nodrix-stage-b/SCOPE")
	if err != nil || strings.TrimSpace(string(scope)) != "NODRIX Issue 1 Stage B task-owned guest" {
		t.Fatal("dedicated lab scope marker required")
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
	template := "/etc/systemd/system/nodrix-backhaul@.service"
	data, err := os.ReadFile(template)
	if err != nil {
		t.Fatal(err)
	}
	temp := t.TempDir()
	if err = os.WriteFile(filepath.Join(temp, "fixture"), []byte("nodrix-removal-test-only"), 0600); err != nil {
		t.Fatal(err)
	}
	b := engine.Backhaul{
		Binary: "/usr/local/bin/backhaul", Digest: "7f1b1439d7fe1d15ae0b376e15614fe13d8a12f6e07a90263e310ea2a9d601fb",
		Root: "/var/lib/nodrix/backhaul", Credentials: temp, Systemctl: "/usr/bin/systemctl", SS: "/usr/bin/ss",
		Template: template, TemplateDigest: protocol.Digest(data), EngineUID: uid, EngineGID: gid,
		ObserveInterval: 100 * time.Millisecond,
	}
	oldUmask := syscall.Umask(0077)
	defer syscall.Umask(oldUmask)
	backend, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	prefix := "removal-" + protocol.Digest([]byte(temp))[:20]
	for _, boundary := range []string{"before-config", "after-config", "after-owner", "after-directory", "after-proof", "final-sync-failure"} {
		t.Run(boundary, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
			defer cancel()
			// Reserve four distinct candidate loopback ports until all
			// addresses have been chosen; no wildcard or external listener.
			var ports []net.Listener
			for range 4 {
				l, err := net.Listen("tcp4", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				ports = append(ports, l)
				defer l.Close()
			}
			makeResource := func(id, ctl, entry string) protocol.Resource {
				return protocol.Resource{Engine: "backhaul", Instance: prefix + "-" + boundary + "-" + id,
					Backhaul: &protocol.Backhaul{Role: "server", Transport: "tcp", Tunnel: ctl, Entry: entry, Backend: backend.Addr().String(), Credential: "fixture"}}
			}
			v := makeResource("target", ports[0].Addr().String(), ports[1].Addr().String())
			sibling := makeResource("sibling", ports[2].Addr().String(), ports[3].Addr().String())
			replacement := makeResource("replacement", v.Backhaul.Tunnel, v.Backhaul.Entry)
			for _, l := range ports {
				l.Close()
			}
			for _, r := range []protocol.Resource{v, sibling, replacement} {
				o, err := b.Inspect(ctx, r)
				if err != nil || o.Present || !o.Exact {
					t.Fatalf("fixture not independently absent: %+v %v", o, err)
				}
				t.Cleanup(func() {
					ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
					defer cancel()
					if err := b.Remove(ctx, r); err != nil {
						t.Errorf("fixture cleanup %s: %v", r.Key(), err)
					}
				})
			}
			path := filepath.Join(t.TempDir(), "journal.db")
			count := 0
			fault := errors.New("injected deletion interruption")
			syncFailure := errors.New("injected directory synchronization failure")
			failSync := boundary == "final-sync-failure"
			durableBoundary := boundary == "after-proof" || boundary == "final-sync-failure"
			syncFailures := 0
			faulted := engine.BackhaulRemovalFaultFixtureForTest(b, func(p string) error {
				count++
				if boundary == "before-config" && count == 1 {
					return fault
				}
				if err := os.Remove(p); err != nil {
					return err
				}
				if boundary == "after-config" && count == 1 || boundary == "after-owner" && count == 2 ||
					boundary == "after-directory" && count == 3 || boundary == "after-proof" && count == 4 {
					return fault
				}
				return nil
			}, func(p string) error {
				// Fail only after the actual removal proof has been unlinked.
				// The callback is process-local and never changes host fsync policy.
				if failSync && count == 4 && p == b.Root {
					syncFailures++
					return syncFailure
				}
				f, err := os.Open(p)
				if err != nil {
					return err
				}
				defer f.Close()
				return f.Sync()
			})
			open := func(a engine.Adapter) *agent.Journal {
				t.Helper()
				j, err := agent.Open(ctx, path, "node-a", "epoch-a", engine.Registry{"backhaul": a})
				if err != nil {
					t.Fatal(err)
				}
				return j
			}
			j := open(faulted)
			defer func() { j.Close() }()
			cmd := func(id, action string, r protocol.Resource) protocol.Command {
				return protocol.Command{Version: protocol.Version, ID: id, Node: "node-a", Epoch: "epoch-a", Actor: "fixture", Action: action, Resource: r}
			}
			execute := func(c protocol.Command, source, state string) protocol.Receipt {
				t.Helper()
				r, err := j.Execute(ctx, c, source, nil)
				if err != nil || r.State != state || !r.Match(c) {
					t.Fatalf("%s wanted %s: %+v %v", c.ID, state, r, err)
				}
				return r
			}
			execute(cmd("target", "ensure", v), "remote", "verified")
			execute(cmd("sibling", "ensure", sibling), "remote", "verified")
			interrupted := cmd("interrupted", "remove", v)
			r := execute(interrupted, "remote", "uncertain")
			expectedFailure := fault
			if boundary == "final-sync-failure" {
				expectedFailure = syncFailure
			}
			if !strings.Contains(r.Detail, expectedFailure.Error()) {
				t.Fatal("did not reach intended deletion boundary", r)
			}
			j.Close()
			if durableBoundary {
				// The unlink is visible but its durability was not confirmed.
				// Reopen the same Journal with a failing absence confirmation.
				failSync = true
				j = open(faulted)
				before := syncFailures
				execute(interrupted, "remote", "uncertain")
				execute(cmd("reconcile-unsynced", "reconcile", v), "local", "rejected")
				if syncFailures != before+1 {
					t.Fatalf("reconciliation did not attempt directory sync: %d -> %d", before, syncFailures)
				}
				execute(interrupted, "remote", "uncertain")
				status, err := j.Status(ctx, v.Key())
				if err != nil || status["managed"] != true || status["pending"] == "" {
					t.Fatal("failed durability confirmation released ownership or pending state", status, err)
				}
				j.Close()
			}
			// Restore real synchronization, but claims must still be reserved
			// until explicit reconciliation succeeds.
			j = open(b)
			execute(interrupted, "remote", "uncertain")
			expectConflict := func(id string) {
				t.Helper()
				r := execute(cmd(id, "ensure", replacement), "remote", "rejected")
				if !strings.Contains(r.Detail, "claim:") {
					t.Fatal("claim did not survive interruption", r)
				}
			}
			expectConflict("before-reconcile")
			execute(cmd("reconcile", "reconcile", v), "local", "verified")
			if durableBoundary {
				if r := execute(interrupted, "remote", "verified"); r.Observed != "absent" {
					t.Fatal("completed removal not reconciled", r)
				}
			} else {
				execute(interrupted, "remote", "rejected")
				expectConflict("after-reconcile")
				execute(cmd("ensure-partial", "ensure", v), "remote", "rejected")
				if r := execute(cmd("finish-remove", "remove", v), "remote", "verified"); r.Observed != "absent" {
					t.Fatal("actual absence not verified", r)
				}
			}
			status, err := j.Status(ctx, v.Key())
			if err != nil || status["managed"] != false || status["pending"] != "" {
				t.Fatal("resource not released", status, err)
			}
			execute(cmd("reuse-claims", "ensure", replacement), "remote", "verified")
			execute(cmd("remove-replacement", "remove", replacement), "remote", "verified")
			if durableBoundary {
				// Recreate the same identity, not only a replacement using
				// its claims. A stale proof must not strand that identity.
				execute(cmd("recreate-target", "ensure", v), "remote", "verified")
				execute(cmd("remove-recreated", "remove", v), "remote", "verified")
			}
			o, err := b.Inspect(ctx, sibling)
			if err != nil || !o.Present || !o.Owned || !o.Exact {
				t.Fatal("independent sibling affected", o, err)
			}
			execute(cmd("remove-sibling", "remove", sibling), "remote", "verified")
			t.Log(fmt.Sprintf("native deletion boundary %s: recovered same journal, released claims only after absence, sibling preserved", boundary))
		})
	}
}
