package engine

import "encoding/json"

const LinuxStats64Source = "linux_ip_link_stats64"

// DirectionCounters are cumulative interface counters, not a sampled rate
// or receiver-confirmed goodput. Nil means not observed; zero is a value.
type DirectionCounters struct {
	Bytes   *uint64 `json:"bytes,omitempty"`
	Packets *uint64 `json:"packets,omitempty"`
	Errors  *uint64 `json:"errors,omitempty"`
}

// NativeLinkReading is evidence for one locally verified link interface.
// Ingress/egress are relative to the observing attachment, not engine roles
// or application upload/download. MTU is the observed interface setting,
// not a measured path MTU or a claim that the adapter can change it.
type NativeLinkReading struct {
	Source string `json:"source"`
	// ArtifactSHA256 identifies the STL artifact used to verify link identity.
	ArtifactSHA256 string `json:"artifact_sha256"`
	Interface      string `json:"interface"`
	IfIndex        int    `json:"ifindex"`
	MTUBytes       *int   `json:"mtu_bytes,omitempty"`
	// These are local Linux interface observations, not peer reachability.
	// Nil/empty means unavailable; an observed false or UNKNOWN is evidence.
	AdminUp   *bool             `json:"admin_up,omitempty"`
	OperState string            `json:"oper_state,omitempty"`
	Ingress   DirectionCounters `json:"ingress"`
	Egress    DirectionCounters `json:"egress"`
}

// Preserve the existing status identity decoding contract. Do not use STL
// GRE/IPIP totals: older producers lose absent/null availability upstream.
type stlNativeStatus struct {
	Interface     string          `json:"interface"`
	IfIndex       json.RawMessage `json:"ifindex"`
	Encapsulation json.RawMessage `json:"encapsulation"`
}

func positiveInt(raw json.RawMessage) *int {
	var v *int
	if json.Unmarshal(raw, &v) != nil || v == nil || *v <= 0 {
		return nil
	}
	return v
}

func observedCounter(raw json.RawMessage) *uint64 {
	var v *uint64
	if json.Unmarshal(raw, &v) != nil {
		return nil
	}
	return v
}

// Missing/malformed flags cannot become a false administrative state.
func nativeAdminUp(raw json.RawMessage) *bool {
	var flags []json.RawMessage
	if json.Unmarshal(raw, &flags) != nil || flags == nil {
		return nil
	}
	var up bool
	for _, flag := range flags {
		var name string
		if json.Unmarshal(flag, &name) != nil || name == "" {
			return nil
		}
		up = up || name == "UP"
	}
	return &up
}

func nativeOperState(raw json.RawMessage) string {
	var state string
	if json.Unmarshal(raw, &state) != nil {
		return ""
	}
	return state
}

// Decode each optional layer independently. A malformed or absent field
// cannot fabricate a zero or discard its valid siblings. stats64 is the
// native 64-bit kernel counter source; no inference from legacy STL totals.
func kernelDirection(raw json.RawMessage) DirectionCounters {
	var d struct {
		Bytes   json.RawMessage `json:"bytes"`
		Packets json.RawMessage `json:"packets"`
		Errors  json.RawMessage `json:"errors"`
	}
	if json.Unmarshal(raw, &d) != nil {
		return DirectionCounters{}
	}
	return DirectionCounters{
		Bytes: observedCounter(d.Bytes), Packets: observedCounter(d.Packets), Errors: observedCounter(d.Errors),
	}
}

func kernelCounters(raw json.RawMessage) (ingress, egress DirectionCounters) {
	var stats struct {
		RX json.RawMessage `json:"rx"`
		TX json.RawMessage `json:"tx"`
	}
	if json.Unmarshal(raw, &stats) != nil {
		return ingress, egress
	}
	return kernelDirection(stats.RX), kernelDirection(stats.TX)
}

// Only called after the existing STL spec/kernel ownership readback has
// independently matched. The status projection must also match the
// interface name, index and native mode. All counters and MTU come from
// the same native inventory row, not the lossy status counter fields.
func passiveNativeLink(status stlResult, k kernelLink, digest string) *NativeLinkReading {
	if !status.Verified || (status.Link.Encapsulation != "native" && status.Link.Encapsulation != "fou" && status.Link.Encapsulation != "gue") {
		return nil
	}
	var d stlNativeStatus
	switch status.Link.Backend {
	case "gre":
		d = status.Gre
	case "ipip":
		d = status.IPIP
	case "l2tpv3":
		if status.Link.Encapsulation != "native" {
			return nil
		}
		d = status.L2TP
	default:
		return nil
	}
	var encap string
	index, nativeIndex := positiveInt(k.Index), positiveInt(d.IfIndex)
	if json.Unmarshal(d.Encapsulation, &encap) != nil || encap != status.Link.Encapsulation ||
		!nativeSTLKindMatches(status.Link.Backend, k) || k.Name == "" || index == nil ||
		nativeIndex == nil || d.Interface != k.Name || *nativeIndex != *index {
		return nil
	}
	ingress, egress := kernelCounters(k.Stats64)
	return &NativeLinkReading{
		Source: LinuxStats64Source, ArtifactSHA256: digest,
		Interface: k.Name, IfIndex: *index, MTUBytes: positiveInt(k.MTU),
		AdminUp: nativeAdminUp(k.Flags), OperState: nativeOperState(k.OperState),
		Ingress: ingress, Egress: egress,
	}
}

// L2TPv3 Direct-IP interfaces are Ethernet pseudowires. On actual
// Linux 6.12/iproute2 the interface has link_type=ether and no linkinfo
// kind. STL verifies its exact native session, tunnel and peer neighbor.
// The selected alias, interface name and ifindex must still agree.
func nativeSTLKindMatches(backend string, k kernelLink) bool {
	if backend == "ipsec" {
		return k.Info.Kind == "xfrm"
	}
	if backend == "l2tpv3" {
		return k.Info.Kind == "l2tpeth" || k.Info.Kind == "" && k.LinkType == "ether"
	}
	return k.Info.Kind == backend
}
