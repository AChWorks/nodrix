package engine

import (
	"context"
	"os"
	"os/exec"
	"slices"
	"testing"
	"time"
)

func TestConnectionNetworkProjection(t *testing.T) {
	raw := []byte(`[
        {"ifname":"lo","flags":["UP","LOOPBACK"],"addr_info":[{"family":"inet","local":"127.0.0.1","prefixlen":8,"scope":"host"}]},
        {"ifname":"eth0","flags":["UP"],"addr_info":[{"family":"inet","local":"192.0.2.17","prefixlen":24,"scope":"global"},{"family":"inet6","local":"2001:db8::1","prefixlen":64,"scope":"global"},{"family":"inet6","local":"fe80::1","prefixlen":64,"scope":"link"}]},
        {"ifname":"down0","flags":[],"addr_info":[{"family":"inet","local":"10.4.0.2","prefixlen":24,"scope":"global"}]}
    ]`)
	addresses, state := connectionAddresses(raw)
	if state != "observed" || len(addresses) != 5 {
		t.Fatal("unexpected address observation", state, addresses)
	}
	for _, a := range addresses {
		want := a.Prefix == "192.0.2.17/24" || a.Prefix == "2001:db8::1/64"
		if a.Candidate != want {
			t.Fatal("incorrect candidate", a)
		}
	}
	routes, routeState := connectionRoutes([]byte(`[{"dst":"default"},{"dst":"10.8.0.0/24"},{"dst":"192.0.2.17"},{"dst":"10.8.0.0/24"}]`))
	if routeState != "observed" || !slices.Equal(routes, []string{"10.8.0.0/24", "192.0.2.17/32"}) {
		t.Fatal(routes, routeState)
	}
	binds, bindState := connectionListeners("tcp LISTEN 0 128 0.0.0.0:50000 0.0.0.0:*\nudp UNCONN 0 0 *:50001 *:*\n")
	if bindState != "observed" || len(binds) != 2 || !BindClaimsOverlap(binds[0], "tcp:192.0.2.17:50000") || !BindClaimsOverlap(binds[1], "udp:192.0.2.17:50001") {
		t.Fatal(binds, bindState)
	}
	report := ConnectionNetwork{state, addresses, routeState, routes, bindState, binds}
	if !report.Valid() {
		t.Fatal("valid network report rejected")
	}
	copy := report.Clone()
	copy.Addresses[0].Prefix = "bad"
	copy.Routes[0] = "bad"
	copy.Binds[0] = "bad"
	if copy.Valid() || !report.Valid() {
		t.Fatal("projection invalid or aliases original")
	}
	if _, st := connectionAddresses([]byte("[]")); st != "unknown" {
		t.Fatal("missing loopback accepted")
	}
	if _, st := connectionRoutes([]byte(`[{"dst":"invalid"}]`)); st != "partial" {
		t.Fatal("malformed route accepted as complete")
	}
	if _, st := connectionListeners("malformed"); st != "partial" {
		t.Fatal("malformed listener accepted as complete")
	}
}

// Real read-only iproute2 acquisition, no created resources or host changes.
// Output only component states, not the host's network details.
func TestConnectionNetworkNativeRead(t *testing.T) {
	if os.Getenv("NODRIX_TEST_NATIVE_CONNECTION_NETWORK") != "1" {
		t.Skip("requires authorized native Linux fixture")
	}
	for _, name := range []string{"ip", "ss"} {
		if _, err := exec.LookPath(name); err != nil {
			t.Fatal(name, "unavailable")
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	r := Registry{}.ObserveConnectionNetwork(ctx)
	if !r.Valid() || r.AddressState != "observed" || r.RouteState != "observed" || r.BindState != "observed" || len(r.Addresses) == 0 {
		t.Fatalf("network observation states: %s / %s / %s", r.AddressState, r.RouteState, r.BindState)
	}
	t.Log("CONNECTION_NETWORK_NATIVE_READ_PASS")
}
