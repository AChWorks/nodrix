package engine

// Legacy provider status predates the exact public intent contract. Only
// this historical fallback needs the local encapsulation field to match
// the selected public configuration. New providers own this check.
type kernelTunnelEncapsulation struct {
	Type  string `json:"type"`
	Sport uint16 `json:"sport"`
	Dport uint16 `json:"dport"`
}

func exactUDPEncapsulation(encap *kernelTunnelEncapsulation, mode string, port uint16) bool {
	return encap != nil && encap.Type == mode && port != 0 && encap.Sport == port && encap.Dport == port
}
