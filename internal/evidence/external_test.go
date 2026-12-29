package evidence

import (
	"net/netip"
	"testing"
)

func TestPublicProbeAddress(t *testing.T) {
	for _, raw := range []string{"", "localhost", "https://user:secret@example.com", "127.0.0.1", "10.0.0.1", "172.20.1.1", "192.168.0.2", "100.64.0.1", "169.254.169.254", "198.19.0.1", "192.0.2.1", "198.51.100.5", "203.0.113.10", "0.1.2.3", "224.0.0.1", "240.0.0.1", "::", "::1", "fe80::1%eth0", "fc00::1", "::ffff:127.0.0.1", "64:ff9b::7f00:1", "2002:7f00:1::", "2001:db8::1", "3fff:1::", "2606:4700:4700::1111%private"} {
		ip, _ := netip.ParseAddr(raw)
		if PublicProbeAddress(ip) {
			t.Errorf("non-public address %q", raw)
		}
	}
	for _, raw := range []string{"1.1.1.1", "2606:4700:4700::1111"} {
		if !PublicProbeAddress(netip.MustParseAddr(raw)) {
			t.Fatal(raw)
		}
	}
}
