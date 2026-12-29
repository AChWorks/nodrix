package evidence

import "net/netip"

// ExternalObservation is a result from one independent vantage point.
// Its ID is scoped to the provider, never an Agent or a management grant.
type ExternalObservation struct {
	ID        string        `json:"id"`
	Location  ProbeLocation `json:"location"`
	Outcome   string        `json:"outcome"`
	Reason    string        `json:"reason"`
	LatencyMS *float64      `json:"latency_ms,omitempty"`
}

type ExternalMeasurement struct {
	State        string                `json:"state"`
	Observations []ExternalObservation `json:"observations"`
}

// netip global unicast includes private, documentation and shared space.
// Only numeric public unicast destinations can enter the public adapter.
// See IANA IPv4 and IPv6 special-purpose address registries.
func PublicProbeAddress(ip netip.Addr) bool {
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.Is4In6() || ip.Zone() != "" {
		return false
	}
	if ip.Is6() && !publicIPv6.Contains(ip) {
		return false
	}
	for _, block := range specialUse {
		if block.Contains(ip) {
			return false
		}
	}
	return true
}

var publicIPv6 = netip.MustParsePrefix("2000::/3")
var specialUse = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"), netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"), netip.MustParsePrefix("2001::/23"),
	netip.MustParsePrefix("2001:db8::/32"), netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("3fff::/20"),
}
