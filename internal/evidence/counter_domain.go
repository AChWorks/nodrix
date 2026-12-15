package evidence

import "math"

// These selectors derive an exact historical clock domain from one
// retained observation. All representable native windows in that domain
// participate; callers still choose presentation/receipt filters after
// qualification. This is not a claim of current identity or coverage.
func NodeCounterDomain(s NodeResourceEvidence) (NodeCounterRange, bool) {
	r := NodeCounterRange{
		BootID: observedIdentity(s.BootID), MountNamespace: observedIdentity(s.MountNamespace),
		TimeNamespace: observedIdentity(s.TimeNamespace), NetworkNamespace: observedIdentity(s.NetworkNamespace),
		UntilNS: math.MaxInt64,
	}
	if r.NetworkNamespace != "" && usableReading(s.Network) {
		for _, row := range s.Network.Value.Interfaces {
			if name := exactInterfaceName(row); name != "" {
				r.Interfaces = append(r.Interfaces, name)
			}
		}
	}
	return r, r.Validate() == nil
}

func LinkCounterDomain(s ManagedLinkEvidence) (CounterRange, bool) {
	r := CounterRange{BootID: s.BootID, NetworkNamespace: s.NetworkNamespace, UntilNS: math.MaxInt64}
	return r, r.Validate() == nil
}
