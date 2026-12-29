package agent

import (
	"context"
	"encoding/json"
	"path/filepath"
	"slices"
	"testing"

	"github.com/AChWorks/nodrix/internal/protocol"
)

func TestManagedRelayAddressDependency(t *testing.T) {
	ctx := context.Background()
	j, err := Open(ctx, filepath.Join(t.TempDir(), "state.db"), "node", "epoch", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	tx, err := j.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	r := protocol.Resource{Engine: "relay", Instance: "hub", Relay: &protocol.ManagedRelay{Method: protocol.RelayTCP,
		Management: protocol.RelayEndpoint{Listen: "192.0.2.1:7777", Address: "198.51.100.1:7777", Target: "controller.invalid:7790"},
		Enrollment: &protocol.RelayEndpoint{Listen: "192.0.2.2:7788", Address: "198.51.100.2:7788", Target: "controller.invalid:7788"}}}
	exec := func(q string, args ...any) {
		t.Helper()
		if _, e := tx.ExecContext(ctx, q, args...); e != nil {
			t.Fatal(e)
		}
	}
	check := func(ip string, want bool) {
		t.Helper()
		c := protocol.Command{Action: "remove", Resource: protocol.Resource{Engine: "address", Instance: "local", Address: &protocol.LogicalAddress{IP: ip}}}
		reason, err := checkAddressDependencies(ctx, tx, c)
		if err != nil || (reason != "") != want {
			t.Fatalf("address %s blocked=%t: %q %v", ip, want, reason, err)
		}
	}
	raw, _ := json.Marshal(protocol.Command{Resource: r, Action: "ensure"})
	exec("INSERT INTO operations(id,source,fingerprint,command,state) VALUES('pending-relay','remote','fixture',?,'pending')", raw)
	exec("INSERT INTO resources(key,pending) VALUES(?,'pending-relay')", r.Key())
	for _, stage := range []string{"pending", "managed", "removed"} {
		if stage == "managed" {
			spec, _ := json.Marshal(r)
			exec("UPDATE resources SET pending=NULL, managed=1,spec=? WHERE key=?", spec, r.Key())
		}
		if stage == "removed" {
			exec("UPDATE resources SET managed=0 WHERE key=?", r.Key())
		}
		for _, ip := range []string{"192.0.2.1", "192.0.2.2"} {
			check(ip, stage != "removed")
		}
		for _, ip := range []string{"192.0.2.3", "198.51.100.1", "198.51.100.2"} {
			check(ip, false)
		}
	}
	r.Relay.Enrollment.Listen = "192.0.2.1:8888"
	if got := localAddressUses(r); !slices.Equal(got, []string{"192.0.2.1"}) {
		t.Fatal(got)
	}
}
