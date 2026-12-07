package agent

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/protocol"
)

type frpFixtureAdapter struct{ routeFixtureEngine }

func (f *frpFixtureAdapter) Claims(v protocol.Resource) []string { return (engine.FRP{}).Claims(v) }
func frpServerResource(id, ctl, proxy string, ranges ...protocol.FRPPortRange) protocol.Resource {
	return protocol.Resource{Engine: "frp", Instance: id, FRP: &protocol.FRP{Credential: "fixture", Server: &protocol.FRPServer{Control: ctl, ProxyBind: proxy, AllowPorts: ranges, ForceTLS: true}}}
}
func frpClientResource(id, source, backend string) protocol.Resource {
	return protocol.Resource{Engine: "frp", Instance: id, FRP: &protocol.FRP{Credential: "fixture", Client: &protocol.FRPClient{Server: "remote.example:7000", Source: source, EnableTLS: true, Proxies: []protocol.FRPProxy{{Name: "proxy", Protocol: "tcp", Backend: backend}}}}}
}
func TestFRPCompactClaimsAndSharedDependency(t *testing.T) {
	ctx := context.Background()
	f := &frpFixtureAdapter{routeFixtureEngine{state: map[string]bool{}}}
	b := &backhaulAddressFixtureEngine{routeFixtureEngine{state: map[string]bool{}}}
	a := &addressFixtureEngine{routeFixtureEngine{state: map[string]bool{}}}
	registry := engine.Registry{"frp": f, "backhaul": b, "address": a}
	path := filepath.Join(t.TempDir(), "journal.db")
	reopen := func() *Journal {
		t.Helper()
		j, err := Open(ctx, path, "node-a", "epoch-a", registry)
		if err != nil {
			t.Fatal(err)
		}
		return j
	}
	j := reopen()
	defer func() { j.Close() }()
	addr := protocol.Resource{Engine: "address", Instance: "shared", Address: &protocol.LogicalAddress{IP: "10.8.1.1"}}
	create := func(id string, v protocol.Resource) {
		t.Helper()
		execute(t, j, cmd(id, "ensure", v, 0), "remote", "verified")
	}
	remove := func(id string, v protocol.Resource) {
		t.Helper()
		execute(t, j, cmd(id, "remove", v, 0), "remote", "verified")
	}
	reject := func(id, action string, v protocol.Resource, reason string) {
		t.Helper()
		counts := [3]int{f.count, b.count, a.count}
		r := execute(t, j, cmd(id, action, v, 0), "remote", "rejected")
		if !strings.Contains(r.Detail, reason) || counts != [3]int{f.count, b.count, a.count} {
			t.Fatal("unexpected admission or mutation", r)
		}
	}
	create("addr", addr)
	assertSQLiteVersion(t, j.db, 2)
	srv := frpServerResource("reservation", "10.8.1.1:7000", "10.8.1.1", protocol.FRPPortRange{Start: 8000, End: 65535})
	cli := frpClientResource("client", "10.8.1.1", "127.0.0.1:9002")
	disjoint := frpServerResource("unreserved", "127.0.0.1:7001", "10.8.1.1")
	backhaul := func(id, ctl, entry string) protocol.Resource {
		return protocol.Resource{Engine: "backhaul", Instance: id, Backhaul: &protocol.Backhaul{Role: "server", Transport: "tcp", Tunnel: ctl, Entry: entry, Backend: "backend:9002", Credential: "fixture", UDP: true}}
	}
	point := backhaul("point", "10.8.1.1:7999", "10.8.1.1:65535")
	other := backhaul("other", "127.0.0.2:7999", "127.0.0.2:65535")
	wildcard := backhaul("wild", "127.0.0.2:7998", ":8500")
	crossing := frpServerResource("crossing", "127.0.0.3:7003", "10.8.1.1", protocol.FRPPortRange{Start: 7990, End: 8000})
	f.fail = true
	execute(t, j, cmd("frp-lost", "ensure", srv, 0), "remote", "uncertain")
	f.fail = false
	assertSQLiteVersion(t, j.db, journalTyped)
	var claims int
	if err := j.db.QueryRow("SELECT count(*) FROM claims WHERE resource=?", srv.Key()).Scan(&claims); err != nil || claims != 3 {
		t.Fatal("range expansion or lost claim", claims, err)
	}
	j.Close()
	legacySQLiteReader(t, path, "journal", "unsupported journal schema")
	j = reopen()
	reject("point-conflict", "ensure", point, "bind claim")
	reject("wildcard-conflict", "ensure", wildcard, "bind claim")
	reject("crossing-conflict", "ensure", crossing, "bind claim")
	reject("addr-pending", "remove", addr, "dependent managed or unresolved")
	create("other", other)
	execute(t, j, cmd("frp-reconcile", "reconcile", srv, 0), "remote", "verified")
	delete(f.state, srv.Key())
	reject("absent-but-owned", "ensure", point, "bind claim")
	create("unreserved", disjoint)
	create("client", cli)
	reject("addr-dependent", "remove", addr, "dependent managed or unresolved")
	remove("srv-remove", srv)
	create("point", point)
	reject("reverse-range", "ensure", srv, "bind claim")
	remove("point-remove", point)
	remove("unreserved-remove", disjoint)
	reject("addr-client-dependent", "remove", addr, "frp:client")
	remove("client-remove", cli)
	remove("addr-remove", addr)
	if !b.state[other.Key()] {
		t.Fatal("unrelated resource affected")
	}
}
