package engine

import (
	"context"
	"errors"
	"net"
	"strings"
	"syscall"
	"testing"

	"github.com/AChWorks/nodrix/internal/protocol"
)

// Exercise the actual host bind boundary, not a simulated inventory.
// Backhaul's native UDP mode consumes both TCP control and UDP tunnel
// claims at the selected endpoint. FRP reuses the same point probe.
func TestManagerExclusiveBindConflictAndRecovery(t *testing.T) {
	ctx := context.Background()
	for _, network := range []string{"tcp", "udp"} {
		t.Run(network, func(t *testing.T) {
			var endpoint string
			var closeSocket func() error
			if network == "tcp" {
				s, err := net.Listen("tcp4", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				endpoint, closeSocket = s.Addr().String(), s.Close
			} else {
				s, err := net.ListenPacket("udp4", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				endpoint, closeSocket = s.LocalAddr().String(), s.Close
			}
			t.Cleanup(func() { _ = closeSocket() })
			v := protocol.Resource{Engine: "backhaul", Instance: "bind-fixture", Backhaul: &protocol.Backhaul{
				Role: "server", Transport: network, Tunnel: endpoint,
				Credential: "fixture", Native: &protocol.BackhaulNativeConfig{},
			}}
			if err := v.Validate(); err != nil {
				t.Fatal(err)
			}
			if err := probeExclusiveBind(ctx, network, endpoint); !errors.Is(err, syscall.EADDRINUSE) {
				t.Fatalf("point conflict not preserved: %v", err)
			}
			if err := (Backhaul{}).preflight(ctx, v); !errors.Is(err, syscall.EADDRINUSE) {
				t.Fatalf("manager conflict not preserved: %v", err)
			}
			if err := closeSocket(); err != nil {
				t.Fatal(err)
			}
			if err := probeExclusiveBind(ctx, network, endpoint); err != nil {
				t.Fatalf("point retry after release: %v", err)
			}
			if err := (Backhaul{}).preflight(ctx, v); err != nil {
				t.Fatalf("manager retry after release: %v", err)
			}
			canceled, cancel := context.WithCancel(ctx)
			cancel()
			if err := (Backhaul{}).preflight(canceled, v); !errors.Is(err, context.Canceled) {
				t.Fatalf("canceled preflight must not continue binding: %v", err)
			}
		})
	}
}

func TestBackhaulCanonicalBindClaims(t *testing.T) {
	for _, s := range []string{":9000", "0.0.0.0:9000", "[::]:9000"} {
		if got := bindClaim("tcp", s); got != "tcp:[::]:9000" {
			t.Fatalf("%s: %s", s, got)
		}
	}
	if got := bindClaim("tcp", "[::ffff:127.0.0.1]:9000"); got != "tcp:127.0.0.1:9000" {
		t.Fatal(got)
	}
	for _, tc := range []struct {
		a, b    string
		overlap bool
	}{
		{"tcp:[::]:9000", "tcp:127.0.0.1:9000", true},
		{"tcp:127.0.0.1:9000", "tcp:[::]:9000", true},
		{"udp:[::]:9000", "udp:[::1]:9000", true},
		{"tcp:127.0.0.1:9000", "tcp:127.0.0.2:9000", false},
		{"tcp:[::]:9000", "udp:127.0.0.1:9000", false},
		{"tcp:[::]:9000", "tcp:127.0.0.1:9001", false},
	} {
		if got := BindClaimsOverlap(tc.a, tc.b); got != tc.overlap {
			t.Fatalf("%+v: %t", tc, got)
		}
	}
}

func TestBackhaulListenerReadbackScopesAndOwners(t *testing.T) {
	v := protocol.Resource{Engine: "backhaul", Instance: "server", Backhaul: &protocol.Backhaul{Role: "server", Transport: "tcp", Tunnel: ":9000", Entry: "127.0.0.1:9001", Backend: "localhost:9002", Credential: "fixture", UDP: true}}
	control := "tcp LISTEN 0 8 *:9000 *:* users:((\"backhaul\",pid=123,fd=3))\n"
	entry := "tcp LISTEN 0 8 127.0.0.1:9001 0.0.0.0:* users:((\"backhaul\",pid=123,fd=4))\n"
	udp := "udp UNCONN 0 0 127.0.0.1:9001 0.0.0.0:* users:((\"backhaul\",pid=123,fd=5))\n"
	for _, tc := range []struct {
		name, raw string
		ok        bool
		detail    string
	}{
		{"waiting for peer", control, true, "entry listener absent, peer handshake and service reachability not measured"},
		{"fully bound", control + entry + udp, true, "peer payload"},
		{"foreign wildcard overlapping entry", control + "tcp LISTEN 0 8 *:9001 *:* users:((\"other\",pid=456,fd=3))\n", false, "foreign"},
		{"unknown PID", control + "tcp LISTEN 0 8 127.0.0.1:9001 0.0.0.0:*\n", false, "unverified"},
		{"shared socket", strings.Replace(control, "fd=3))", "fd=3),(\"other\",pid=456,fd=6))", 1), false, "foreign"},
		{"scoped owned bind is not exact", strings.Replace(control, "*:9000", "[::]%eth0:9000", 1), false, "scope"},
		{"specific owned instead of wildcard", strings.Replace(control, "*:9000", "127.0.0.1:9000", 1), false, "scope"},
		{"disjoint unrelated socket", control + "tcp LISTEN 0 8 127.0.0.2:9001 0.0.0.0:* users:((\"other\",pid=456,fd=3))\n", true, "entry listener absent, peer handshake and service reachability not measured"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ok, detail := inspectBackhaulListeners(tc.raw, v, 123)
			if ok != tc.ok || !strings.Contains(detail, tc.detail) {
				t.Fatalf("%t %s", ok, detail)
			}
		})
	}
}
