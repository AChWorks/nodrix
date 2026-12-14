//go:build linux

package engine

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"io"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/protocol"
)

// Root-only test for the existing dedicated Stage B VM, not a general
// provisioning command. Only synthetic loopback listeners and uniquely
// named instance directories are created. No deployed PKI or credentials.
func TestBackhaulNativeSystemdLifecycle(t *testing.T) {
	if os.Getenv("NODRIX_TEST_NATIVE_SYSTEMD") != "1" {
		t.Skip("requires dedicated, explicitly authorized Stage B VM")
	}
	if os.Geteuid() != 0 {
		t.Fatal("requires root inside dedicated VM")
	}
	marker, e := os.ReadFile("/root/nodrix-stage-b/SCOPE")
	if e != nil || strings.TrimSpace(string(marker)) != "NODRIX Issue 1 Stage B task-owned guest" {
		t.Fatal("dedicated lab scope marker required")
	}
	userInfo, e := user.Lookup("nodrix-backhaul")
	if e != nil {
		t.Fatal(e)
	}
	uid, e := strconv.Atoi(userInfo.Uid)
	if e != nil {
		t.Fatal(e)
	}
	gid, e := strconv.Atoi(userInfo.Gid)
	if e != nil {
		t.Fatal(e)
	}
	template := "/etc/systemd/system/nodrix-backhaul@.service"
	data, e := os.ReadFile(template)
	if e != nil {
		t.Fatal(e)
	}
	digest := protocol.Digest(data)
	temp := t.TempDir()
	var random [32]byte
	if _, e = rand.Read(random[:]); e != nil {
		t.Fatal(e)
	}
	fixture := hex.EncodeToString(random[:])
	if e = os.WriteFile(filepath.Join(temp, "fixture"), []byte(fixture), 0600); e != nil {
		t.Fatal(e)
	}
	b := Backhaul{Binary: "/usr/local/bin/backhaul", Digest: "7f1b1439d7fe1d15ae0b376e15614fe13d8a12f6e07a90263e310ea2a9d601fb", Root: "/var/lib/nodrix/backhaul", Credentials: temp, Systemctl: "/usr/bin/systemctl", SS: "/usr/bin/ss", Template: template, TemplateDigest: digest, EngineUID: uid, EngineGID: gid, ObserveInterval: 100 * time.Millisecond}
	// The packaged Agent sets restrictive umask; reproduce it here.
	old := syscall.Umask(0077)
	defer syscall.Umask(old)
	backend, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer backend.Close()
	go func() {
		for {
			c, e := backend.Accept()
			if e != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				_, _ = io.Copy(c, c)
			}(c)
		}
	}()
	ctl, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	entry, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		ctl.Close()
		t.Fatal(e)
	}
	controlAddr, entryAddr := ctl.Addr().String(), entry.Addr().String()
	ctl.Close()
	entry.Close()
	prefix := "native-" + protocol.Digest(random[:])[:16]
	srv := protocol.Resource{Engine: "backhaul", Instance: prefix + "-server", Backhaul: &protocol.Backhaul{Role: "server", Transport: "tcp", Tunnel: controlAddr, Entry: entryAddr, Backend: backend.Addr().String(), Credential: "fixture"}}
	cli := protocol.Resource{Engine: "backhaul", Instance: prefix + "-client", Backhaul: &protocol.Backhaul{Role: "client", Transport: "tcp", Tunnel: controlAddr, Credential: "fixture"}}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	for _, v := range []protocol.Resource{srv, cli} {
		o, e := b.Inspect(ctx, v)
		if e != nil || o.Present || !o.Exact {
			t.Fatalf("foreign or unreadable fixture instance: %+v %v", o, e)
		}
		r, e := b.ObserveBackhaulRuntime(ctx, v)
		if e != nil || r.ConfigurationState != "absent" || r.ProcessState != "no_main_pid" || r.Listeners != nil {
			t.Fatalf("advisory visible absence: %+v %v", r, e)
		}
		v := v
		t.Cleanup(func() {
			c, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			if e := b.Remove(c, v); e != nil {
				_, unit := b.instance(v)
				t.Errorf("owned fixture cleanup %s: %v", unit, e)
			}
		})
		if e = b.Ensure(ctx, v); e != nil {
			t.Fatal(e)
		}
		dir, _ := b.instance(v)
		st, e := os.Stat(dir)
		if e != nil || st.Mode().Perm() != 0750 {
			t.Fatal("engine directory traversal not preserved", e)
		}
		o, e = b.Inspect(ctx, v)
		if e != nil || !o.Exact || !o.Owned {
			t.Fatal(o, e)
		}
	}
	echo := func(addr string) {
		t.Helper()
		payload := []byte("NODRIX synthetic loopback application payload")
		for ctx.Err() == nil {
			c, e := net.DialTimeout("tcp4", addr, 300*time.Millisecond)
			if e == nil {
				_ = c.SetDeadline(time.Now().Add(time.Second))
				_, e = c.Write(payload)
				got := make([]byte, len(payload))
				if e == nil {
					_, e = io.ReadFull(c, got)
				}
				c.Close()
				if e == nil && bytes.Equal(got, payload) {
					return
				}
			}
			time.Sleep(100 * time.Millisecond)
		}
		t.Fatal("synthetic payload not verified")
	}
	echo(entryAddr)
	for _, v := range []protocol.Resource{srv, cli} {
		r, err := b.ObserveBackhaulRuntime(ctx, v)
		if err != nil || r.ConfigurationState != "verified" || r.ProcessState != "verified" ||
			r.MainPID == nil || *r.MainPID <= 0 || r.UnitActiveState != "active" {
			t.Fatalf("native runtime evidence: %+v %v", r, err)
		}
		if v.Backhaul.Role == "server" {
			if r.Listeners == nil || !r.Listeners.Complete || r.Listeners.Control.State != "verified" ||
				r.Listeners.EntryTCP.State != "verified" || r.Listeners.EntryUDP.State != "not_applicable" {
				t.Fatalf("native server socket evidence: %+v", r)
			}
		} else if r.Listeners != nil {
			t.Fatal("client was assessed against server listener requirements")
		}
	}
	t.Log("real systemd Backhaul server/client run under independent service UID; payload verified")
	sibling, e := b.ObserveInstance(ctx, srv)
	if e != nil || !sibling.Owned || sibling.State != protocol.InstanceActive {
		t.Fatal("server lifecycle evidence", sibling, e)
	}
	qualifyNativeActivation(t, ctx, b, cli, func() {
		echo(entryAddr)
	}, func() {
		got, err := b.ObserveInstance(ctx, srv)
		if err != nil || got != sibling {
			t.Fatal("unrelated server activation changed", got, err)
		}
	})
	_, unit := b.instance(cli)
	if _, e = b.control(ctx, "stop", unit); e != nil {
		t.Fatal(e)
	}
	o, e := b.Inspect(ctx, cli)
	if e != nil || !o.Present || !o.Owned || o.Exact {
		t.Fatal("stopped owned instance not distinguished", o, e)
	}
	r, e := b.ObserveBackhaulRuntime(ctx, cli)
	if e != nil || r.ConfigurationState != "verified" || r.ProcessState != "no_main_pid" || r.Listeners != nil {
		t.Fatalf("stopped runtime evidence: %+v %v", r, e)
	}
	if e = b.Ensure(ctx, cli); e != nil {
		t.Fatal("repair", e)
	}
	echo(entryAddr)
	active, e := b.ObserveInstance(ctx, cli)
	if e != nil {
		t.Fatal(e)
	}
	if e = b.ChangeInstance(ctx, cli, "stop", active); e != nil {
		t.Fatal(e)
	}
	stopped, e := b.ObserveInstance(ctx, cli)
	if e != nil || stopped.State != protocol.InstanceStopped {
		t.Fatal("stopped selection", stopped, e)
	}
	if e = b.RemoveInstance(ctx, cli, active); !IsNoEffect(e) {
		t.Fatal("stale removal selection was not refused", e)
	}
	if e = b.RemoveInstance(ctx, cli, stopped); e != nil {
		t.Fatal("remove selected stopped owned instance", e)
	}
	o, e = b.Inspect(ctx, cli)
	if e != nil || o.Present || !o.Exact {
		t.Fatal(o, e)
	}
	r, e = b.ObserveBackhaulRuntime(ctx, cli)
	if e != nil || r.ConfigurationState != "absent" || r.ProcessState != "no_main_pid" {
		t.Fatalf("removed runtime evidence: %+v %v", r, e)
	}
	o, e = b.Inspect(ctx, srv)
	if e != nil || !o.Owned {
		t.Fatal("server sibling lost ownership", o, e)
	}
	echo(backend.Addr().String())
	t.Log("stopped service repair and removal verified; independent sibling and backend retained")
}
