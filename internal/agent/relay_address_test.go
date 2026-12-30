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
	r := protocol.Resource{Engine: "relay", Instance: "hub", Relay: &protocol.ManagedRelay{Method: protocol.RelayTCP,
		Management: protocol.RelayEndpoint{Listen: "192.0.2.1:7777", Address: "198.51.100.1:7777", Target: "controller.invalid:7790"},
		Enrollment: &protocol.RelayEndpoint{Listen: "192.0.2.2:7788", Address: "198.51.100.2:7788", Target: "controller.invalid:7788"}}}
	testBoundAddressDependencies(t, r)
	r.Relay.Enrollment.Listen = "192.0.2.1:8888"
	if got := localAddressUses(r); !slices.Equal(got, []string{"192.0.2.1"}) {
		t.Fatal(got)
	}
}

func TestSpoofNATAddressDependency(t *testing.T) {
	s := &protocol.STLSpoofConfig{OuterProtocol: "icmp", ListenPort: 4700, BindIPv4: "192.0.2.1", BindAlternates: "192.0.2.2:4701,192.0.2.1:4702", LocalAlternates: "198.51.100.2:4701"}
	r := protocol.Resource{Engine: "stl", Instance: "lnk_11111111111111111111111111111111", Link: &protocol.Link{Backend: protocol.STLModeSpoof, UnderlayLocal: "198.51.100.1", Carrier: &protocol.STLCarrierLink{Spoof: s}}}
	testBoundAddressDependencies(t, r)
	if got := localAddressUses(r); !slices.Equal(got, []string{"192.0.2.1", "192.0.2.2"}) {
		t.Fatal(got)
	}
	s.BindIPv4, s.BindAlternates = "", ""
	if got := localAddressUses(r); !slices.Equal(got, []string{"198.51.100.1"}) {
		t.Fatal(got)
	}
}

func testBoundAddressDependencies(t *testing.T, r protocol.Resource) {
	t.Helper()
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
	raw, _ := json.Marshal(protocol.Command{Resource: r, Action: "adopt"})
	exec("INSERT INTO operations(id,source,fingerprint,command,state) VALUES('pending-consumer','remote','fixture',?,'pending')", raw)
	exec("INSERT INTO resources(key,pending) VALUES(?,'pending-consumer')", r.Key())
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
}
