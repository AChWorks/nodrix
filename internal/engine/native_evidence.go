package engine

import "encoding/json"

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
	Source         string            `json:"source"`
	ArtifactSHA256 string            `json:"artifact_sha256"`
	Interface      string            `json:"interface"`
	IfIndex        int               `json:"ifindex"`
	MTUBytes       *int              `json:"mtu_bytes,omitempty"`
	Ingress        DirectionCounters `json:"ingress"`
	Egress         DirectionCounters `json:"egress"`
}

// Keep the existing interface-name decoding contract, while optional
// telemetry cannot invalidate an otherwise valid effect observation.
type stlNativeStatus struct {
	Interface     string          `json:"interface"`
	IfIndex       json.RawMessage `json:"ifindex"`
	Encapsulation json.RawMessage `json:"encapsulation"`
	RXBytes       json.RawMessage `json:"rx_bytes"`
	RXPackets     json.RawMessage `json:"rx_packets"`
	RXErrors      json.RawMessage `json:"rx_errors"`
	TXBytes       json.RawMessage `json:"tx_bytes"`
	TXPackets     json.RawMessage `json:"tx_packets"`
	TXErrors      json.RawMessage `json:"tx_errors"`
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

// Only called after the existing STL spec/kernel ownership readback has
// independently matched. The optional upstream projection must also match
// the interface name, index and native mode; otherwise no counters are
// attributable to this resource. No second counter collection is necessary.
func passiveNativeLink(status stlResult, k kernelLink, digest string) *NativeLinkReading {
	if !status.Verified || status.Link.Encapsulation != "native" {
		return nil
	}
	var d stlNativeStatus
	switch status.Link.Backend {
	case "gre":
		d = status.Gre
	case "ipip":
		d = status.IPIP
	default:
		return nil
	}
	var encap string
	index, nativeIndex := positiveInt(k.Index), positiveInt(d.IfIndex)
	if json.Unmarshal(d.Encapsulation, &encap) != nil || encap != "native" ||
		k.Info.Kind != status.Link.Backend || k.Name == "" || index == nil ||
		nativeIndex == nil || d.Interface != k.Name || *nativeIndex != *index {
		return nil
	}
	return &NativeLinkReading{
		Source: "stl_link_status", ArtifactSHA256: digest,
		Interface: k.Name, IfIndex: *index, MTUBytes: positiveInt(k.MTU),
		Ingress: DirectionCounters{Bytes: observedCounter(d.RXBytes), Packets: observedCounter(d.RXPackets), Errors: observedCounter(d.RXErrors)},
		Egress:  DirectionCounters{Bytes: observedCounter(d.TXBytes), Packets: observedCounter(d.TXPackets), Errors: observedCounter(d.TXErrors)},
	}
}
