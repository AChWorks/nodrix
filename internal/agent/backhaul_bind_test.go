package agent

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/protocol"
)

func TestBackhaulWildcardClaimsSurviveAbsenceAndUncertainty(t *testing.T) {
	ctx := context.Background()
	a := &backhaulAddressFixtureEngine{routeFixtureEngine{state: map[string]bool{}}}
	j, err := Open(ctx, filepath.Join(t.TempDir(), "journal.db"), "node-a", "epoch-a", engine.Registry{"backhaul": a})
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	resource := func(id, ctl, entry string) protocol.Resource {
		return protocol.Resource{Engine: "backhaul", Instance: id, Backhaul: &protocol.Backhaul{Role: "server", Transport: "tcp", Tunnel: ctl, Entry: entry, Backend: "backend.internal:9002", Credential: "fixture", UDP: true}}
	}
	wild := resource("wildcard", ":9000", "127.0.0.1:9001")
	exact := resource("exact", "127.0.0.2:9000", "127.0.0.2:9001")
	v6 := resource("ipv6", "[2001:db8::1]:9000", "[2001:db8::1]:9001")
	sibling := resource("sibling", "127.0.0.2:9010", "127.0.0.2:9011")
	conflict := func(id string, v protocol.Resource) {
		t.Helper()
		count := a.count
		r := execute(t, j, cmd(id, "ensure", v, 0), "remote", "rejected")
		if !strings.Contains(r.Detail, "bind claim") || a.count != count {
			t.Fatal(r)
		}
	}
	a.fail = true
	execute(t, j, cmd("wild-uncertain", "ensure", wild, 0), "remote", "uncertain")
	conflict("pending-v4", exact)
	conflict("pending-v6", v6)
	a.fail = false
	execute(t, j, cmd("wild-reconcile", "reconcile", wild, 0), "remote", "verified")
	delete(a.state, wild.Key()) // actual listener absent, persistent ownership retained
	conflict("owned-absent", exact)
	execute(t, j, cmd("sibling-create", "ensure", sibling, 0), "remote", "verified")
	execute(t, j, cmd("wild-remove", "remove", wild, 0), "remote", "verified")
	execute(t, j, cmd("exact-create", "ensure", exact, 0), "remote", "verified")
	execute(t, j, cmd("v6-create", "ensure", v6, 0), "remote", "verified")
	conflict("wildcard-after-specific", wild)
	if !a.state[sibling.Key()] {
		t.Fatal("disjoint instance affected")
	}
}
