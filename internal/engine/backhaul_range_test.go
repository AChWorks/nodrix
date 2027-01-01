package engine

import (
	"fmt"
	"net"
	"strconv"
	"strings"
	"testing"

	"github.com/AChWorks/nodrix/internal/protocol"
)

// Exercise both comparison paths through their public input shapes. A late
// wildcard overlaps the inclusive end of just the last configured range.
func BenchmarkBackhaulRanges(b *testing.B) {
	for _, n := range []int{1, 128, 2048} {
		v := backhaulRuntimeSpec()
		cfg := &protocol.BackhaulNativeConfig{}
		v.Backhaul.Native, v.Backhaul.UDP = cfg, false
		v.Backhaul.Entry, v.Backhaul.Backend = "", ""
		var inventory strings.Builder
		inventory.WriteString("tcp LISTEN 0 8 127.0.0.1:19000 *:* users:((\"backhaul\",pid=123,fd=3))\n")
		for i := 0; i < n; i++ {
			first := 20000 + i*2
			cfg.Mappings = append(cfg.Mappings, protocol.BackhaulMapping{Bind: fmt.Sprintf("127.0.0.1:%d", first), EndPort: uint16(first + 1)})
			for port := first; port <= first+1; port++ {
				fmt.Fprintf(&inventory, "tcp LISTEN 0 8 127.0.0.1:%d *:* users:((\"backhaul\",pid=123,fd=4))\n", port)
			}
		}
		overlap := protocol.BackhaulMapping{Bind: fmt.Sprint(cfg.Mappings[n-1].EndPort), EndPort: cfg.Mappings[n-1].EndPort + 1}
		b.Run(fmt.Sprintf("validate-overlap/%d", n), func(b *testing.B) {
			cfg.Mappings = append(cfg.Mappings, overlap)
			defer func() { cfg.Mappings = cfg.Mappings[:n] }()
			for b.Loop() {
				if err := v.Backhaul.Validate(); err == nil || !strings.Contains(err.Error(), "binds overlap") {
					b.Fatal(err)
				}
			}
		})
		b.Run(fmt.Sprintf("readback/%d", n), func(b *testing.B) {
			raw := inventory.String()
			for b.Loop() {
				r, ok, detail := readBackhaulListeners(raw, v, 123)
				if !ok || r.EntryTCP.State != "verified" {
					b.Fatal(detail)
				}
			}
		})
	}
}

// Compare validation and the inventory search with the journal's pairwise
// overlap predicate. Ranges may nest on disjoint addresses, and a wildcard
// in either position can conflict with multiple such ranges at once.
func TestBackhaulRangeComparisons(t *testing.T) {
	mappings := []protocol.BackhaulMapping{
		{Bind: "127.0.0.1:19001", EndPort: 65535},
		{Bind: "127.0.0.2:19002", EndPort: 19003},
		{Bind: "[::1]:19003", EndPort: 19004},
		{Bind: "[::ffff:127.0.0.2]:19004"},
		{Bind: "2000", EndPort: 18999},
	}
	v := backhaulRuntimeSpec()
	v.Backhaul.Entry, v.Backhaul.Backend = "", ""
	v.Backhaul.Native = &protocol.BackhaulNativeConfig{Mappings: mappings}
	for _, mode := range []string{"tcp", "udp"} {
		v.Backhaul.Transport, v.Backhaul.UDP = mode, mode == "tcp"
		v.Backhaul.Native.Mappings = mappings
		if err := v.Validate(); err != nil {
			t.Fatal(err)
		}
		claims := (Backhaul{}).Claims(v)
		for _, host := range []string{"", "0.0.0.0", "::", "127.0.0.1", "::ffff:127.0.0.2", "::1", "127.0.0.3"} {
			for _, port := range []int{1999, 2000, 18999, 19000, 19001, 19002, 19003, 19004, 19005, 65535} {
				endpoint := net.JoinHostPort(host, strconv.Itoa(port))
				v.Backhaul.Native.Mappings = append(mappings, protocol.BackhaulMapping{Bind: endpoint})
				all := (Backhaul{}).Claims(v)
				overlap := false
				for i, a := range all {
					for _, b := range all[:i] {
						overlap = overlap || BindClaimsOverlap(a, b)
					}
				}
				if err := v.Validate(); (err != nil) != overlap {
					t.Fatalf("%s %s: overlap=%t validation=%v", mode, endpoint, overlap, err)
				}
				for _, network := range []string{"tcp", "udp"} {
					expected := map[string]*ListenerEvidence{}
					for _, claim := range claims {
						expected[claim] = &ListenerEvidence{State: "absent"}
					}
					raw := fmt.Sprintf("%s LISTEN 0 8 %s *:* users:((\"foreign\",pid=456,fd=3))\n", network, endpoint)
					complete, _ := readOwnedListeners(raw, expected, 123)
					for claim, ev := range expected {
						want := BindClaimsOverlap(claim, bindClaim(network, endpoint))
						if !complete || (ev.State == "conflict") != want {
							t.Fatalf("%s %s %s against %s: conflict=%t got %+v", mode, network, endpoint, claim, want, ev)
						}
					}
				}
			}
		}
	}
}
