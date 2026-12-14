package engine

import (
	"context"
	"crypto/rand"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/protocol"
)

// Exact installed native instance lifecycle in an explicitly selected
// dedicated lab guest, using fixture-only pinned role templates/artifacts.
// This exercises the typed FRP adapter and its native supervisor, not
// Controller/Journal registration policy. No production unit is changed.
func TestFRPNativeSystemdLifecycle(t *testing.T) {
	host := os.Getenv("NODRIX_TEST_FRP_NATIVE_HOST")
	if host == "" {
		t.Skip("requires dedicated explicitly selected systemd lab guest")
	}
	actual, err := os.Hostname()
	if err != nil || host != actual || os.Geteuid() != 0 {
		t.Fatal("exact root lab guest identity required")
	}
	scope, err := os.ReadFile("/root/nodrix-lab/SCOPE")
	if err != nil || strings.TrimSpace(string(scope)) != "AChWorks/nodrix#1 dedicated lab" {
		t.Fatal("dedicated lab scope marker required")
	}
	root := os.Getenv("NODRIX_TEST_FRP_NATIVE_ROOT")
	if !filepath.IsAbs(root) {
		t.Fatal("exact fixture instance root required")
	}
	if err = ownedDir(root); err != nil {
		t.Fatal(err)
	}
	u, err := user.Lookup(os.Getenv("NODRIX_TEST_FRP_NATIVE_USER"))
	if err != nil {
		t.Fatal(err)
	}
	uid, err := strconv.Atoi(u.Uid)
	if err != nil || uid <= 0 {
		t.Fatal("unprivileged service UID required", err)
	}
	gid, err := strconv.Atoi(u.Gid)
	if err != nil || gid <= 0 {
		t.Fatal("unprivileged service GID required", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	unit := func(role, binVar, shaVar, templateSHA string) nativeUnit {
		t.Helper()
		name := "/etc/systemd/system/nodrix-frp-" + role + "@.service"
		b := nativeUnit{Binary: os.Getenv(binVar), Digest: os.Getenv(shaVar), Systemctl: "/usr/bin/systemctl", Template: name, TemplateDigest: os.Getenv(templateSHA), ConfigName: "config.json", EngineUID: uid, EngineGID: gid}
		if err := verifyBinary(ctx, b.Binary, b.Digest); err != nil {
			t.Fatal(err)
		}
		if err := b.verifyTemplate(); err != nil {
			t.Fatal(err)
		}
		return b
	}
	serverUnit := unit("server", "NODRIX_TEST_FRPS_BINARY", "NODRIX_TEST_FRPS_SHA256", "NODRIX_TEST_FRPS_TEMPLATE_SHA256")
	clientUnit := unit("client", "NODRIX_TEST_FRPC_BINARY", "NODRIX_TEST_FRPC_SHA256", "NODRIX_TEST_FRPC_TEMPLATE_SHA256")
	credentials := t.TempDir()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	inspect := func(i frpNativeInstance, present, exact bool) frpLocalState {
		t.Helper()
		o, s, err := i.inspect(ctx)
		if err != nil || o.Present != present || o.Exact != exact || present && !o.Owned {
			t.Fatal(i.role, "unexpected local instance state", o, err)
		}
		return s
	}
	type pair struct {
		server, client frpNativeInstance
		network        frpLoopbackEndpoints
		source         frpMaterialRefs
		resource       protocol.Resource
		adapter        FRP
	}
	makePair := func(label string, reserved bool) pair {
		t.Helper()
		source, clientRefs := frpFixtureMaterial(t, credentials, label)
		n := frpFixtureNetwork(t)
		prefix := "native-" + protocol.Digest([]byte(rand.Text()))[:20] + "-" + label
		srv, cli := n.resources(prefix, source, clientRefs, reserved, false)
		roleRuntime := func(u nativeUnit) *FRPRoleRuntime {
			return &FRPRoleRuntime{Binary: u.Binary, Digest: u.Digest, Root: root, Credentials: credentials, Systemctl: u.Systemctl, SS: "/usr/bin/ss", Template: u.Template, TemplateDigest: u.TemplateDigest, EngineUID: uid, EngineGID: gid, ObserveInterval: 50 * time.Millisecond}
		}
		adapter := FRP{Server: roleRuntime(serverUnit), Client: roleRuntime(clientUnit)}
		create := func(v protocol.Resource) frpNativeInstance {
			i, err := adapter.instance(v)
			must(err)
			inspect(i, false, true)
			t.Cleanup(func() {
				c, cancel := context.WithTimeout(context.Background(), 15*time.Second)
				defer cancel()
				if err := i.remove(c); err != nil {
					t.Errorf("fixture cleanup %s: %v", i.unit, err)
					return
				}
				o, _, err := i.inspect(c)
				if err != nil || o.Present || !o.Exact {
					t.Errorf("fixture absence %s: %+v %v", i.unit, o, err)
				}
			})
			return i
		}
		return pair{create(srv), create(cli), n, source, cli, adapter}
	}
	a, b := makePair("a", false), makePair("b", true)
	payload := make([]byte, 64*1024)
	_, err = rand.Read(payload)
	must(err)
	echo := func(p pair) {
		t.Helper()
		verifyNativeForwardingEcho(t, ctx, "managed local FRP", "4", p.network.entry.String(), payload)
	}
	for _, p := range []pair{a, b} {
		p.network.release()
		must(p.server.ensure(ctx))
		// A running control listener is not proof of a proxy registration.
		inspect(p.server, true, true)
		must(p.client.ensure(ctx))
		echo(p)
		oldServer, oldClient := inspect(p.server, true, true).pid, inspect(p.client, true, true).pid
		must(p.server.ensure(ctx))
		must(p.client.ensure(ctx))
		if inspect(p.server, true, true).pid != oldServer || inspect(p.client, true, true).pid != oldClient {
			t.Fatal("idempotent ensure restarted an owned process")
		}
		for _, ref := range []string{p.source.Token, p.source.Certificate, p.source.Key} {
			must(os.Remove(filepath.Join(credentials, ref)))
		}
	}
	bServer, bClient := inspect(b.server, true, true).pid, inspect(b.client, true, true).pid
	aServer := inspect(a.server, true, true).pid
	qualifyNativeActivation(t, ctx, a.adapter, a.resource, func() {
		echo(a)
	}, func() {
		echo(b)
		if inspect(a.server, true, true).pid != aServer || inspect(b.server, true, true).pid != bServer || inspect(b.client, true, true).pid != bClient {
			t.Fatal("unrelated FRP native activation changed")
		}
	})
	_, err = a.client.service.control(ctx, "stop", a.client.unit)
	must(err)
	inspect(a.client, true, false)
	inspect(a.server, true, true)
	echo(b)
	must(a.client.repair(ctx))
	echo(a)
	echo(b)
	active, err := a.adapter.ObserveInstance(ctx, a.resource)
	must(err)
	must(a.adapter.ChangeInstance(ctx, a.resource, "stop", active))
	stopped, err := a.adapter.ObserveInstance(ctx, a.resource)
	must(err)
	if stopped.State != protocol.InstanceStopped {
		t.Fatal("stopped FRP selection", stopped)
	}
	if err = a.adapter.RemoveInstance(ctx, a.resource, active); !IsNoEffect(err) {
		t.Fatal("stale FRP removal selection was not refused", err)
	}
	must(a.adapter.RemoveInstance(ctx, a.resource, stopped))
	inspect(a.client, false, true)
	inspect(a.server, true, true)
	must(a.server.remove(ctx))
	inspect(a.server, false, true)
	echo(b)
	if inspect(b.server, true, true).pid != bServer || inspect(b.client, true, true).pid != bClient {
		t.Fatal("unrelated native instances changed")
	}
	must(b.client.remove(ctx))
	must(b.server.remove(ctx))
	inspect(b.client, false, true)
	inspect(b.server, false, true)
	t.Log("real role-specific FRP service identities, local activation, TCP/UDP receiver echo, independent sibling, idempotent ensure, stopped repair after source retirement and durable scoped removal verified")
}
