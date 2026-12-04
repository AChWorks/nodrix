package protocol

import (
	"encoding/json"
	"errors"
	"net/netip"
	"reflect"
	"strings"
)

// Provider attempt schema v1. Distinct from the local wrapper lifecycle,
// and from the independent peer's native receiver report.
type STLThroughputAttachment struct {
	Interface string `json:"interface"`
	IfIndex   int    `json:"ifindex"`
	MTU       int    `json:"mtu"`
}
type STLThroughputAttempt struct {
	Version          int    `json:"attempt_schema_version"`
	Stage            string `json:"stage"`
	Outcome          string `json:"outcome"`
	Preflight        string `json:"active_preflight"`
	PayloadClient    string `json:"payload_client"`
	ChildCleanup     string `json:"owned_child_cleanup"`
	Direction        string `json:"direction"`
	ExpectedRevision string `json:"expected_link_revision"`
	ExpectedIfIndex  int    `json:"expected_ifindex"`
	AdmittedRevision string `json:"admitted_link_revision"`
	Requested        *struct {
		Protocol, Direction     string
		Seconds, Parallel, Port uint32
		Bitrate                 *uint64 `json:"bitrate_bps_per_stream"`
		TCPBlock                *uint32 `json:"tcp_block_bytes"`
		UDPPayload              *uint32 `json:"udp_payload_bytes"`
	} `json:"requested_workload"`
	Attachment *struct {
		Interface string                   `json:"admitted_interface"`
		Local     string                   `json:"admitted_local_address"`
		Peer      string                   `json:"admitted_peer_address"`
		Selected  *STLThroughputAttachment `json:"selected"`
		Before    *STLThroughputAttachment `json:"before_client"`
		After     *STLThroughputAttachment `json:"after_client"`
		Status    string                   `json:"status"`
	} `json:"attachment"`
}

func ValidSTLThroughputRevision(s string) bool {
	return strings.HasPrefix(s, "v1:") && ValidDigest(strings.TrimPrefix(s, "v1:"))
}
func ReadSTLThroughputAttempt(raw []byte) (*STLThroughputAttempt, error) {
	var envelope struct {
		Schema  int                   `json:"schema_version"`
		Attempt *STLThroughputAttempt `json:"attempt"`
	}
	if json.Unmarshal(raw, &envelope) != nil || envelope.Schema != 1 || envelope.Attempt == nil || envelope.Attempt.Version != 1 {
		return nil, errors.New("unsupported STL attempt evidence")
	}
	return envelope.Attempt, nil
}

// Only a fully admitted, reaped, exact sender and unchanged observed
// attachment can qualify. An error/partial report remains retained
// independently. These local boundary observations are not continuous
// traversal, synchronized clocks or proof of a remote receiver.
func (a *STLThroughputAttempt) ValidateSender(t PathTask, n *PathNativeContext, expectedRevision string) error {
	if a == nil || a.Version != 1 || a.Stage != "completed" || a.Outcome != "completed" || a.PayloadClient != "started" || a.ChildCleanup != "reaped" || a.Direction != "local_to_peer" || !ValidSTLThroughputRevision(a.ExpectedRevision) || a.AdmittedRevision != a.ExpectedRevision || (expectedRevision != "" && a.ExpectedRevision != expectedRevision) || a.ExpectedIfIndex <= 0 || a.Requested == nil || a.Attachment == nil || n == nil || !n.Before.Matches(t.Endpoint()) || !n.After.Matches(t.Endpoint()) || n.InterfaceState(t.Endpoint()) != "observed_at_boundaries" {
		return errors.New("STL sender admission or cleanup evidence unqualified")
	}
	d, w, x := t.Direction, a.Requested, a.Attachment
	block, payload := d.PayloadBytes, (*uint32)(nil)
	if d.Protocol == "udp" {
		block, payload = nil, d.PayloadBytes
	}
	if w.Protocol != d.Protocol || w.Direction != "send" || w.Seconds != d.DurationSeconds || w.Parallel != d.Streams || w.Port != uint32(d.Port) || !reflect.DeepEqual(w.Bitrate, d.Bitrate) || !reflect.DeepEqual(w.TCPBlock, block) || !reflect.DeepEqual(w.UDPPayload, payload) {
		return errors.New("STL attempt workload differs")
	}
	local, le := netip.ParsePrefix(x.Local)
	peer, pe := netip.ParsePrefix(x.Peer)
	src, se := ParseProbeAddress(d.Sender.Address)
	dst, de := ParseProbeAddress(d.Receiver.Address)
	if le != nil || pe != nil || se != nil || de != nil || local.Addr() != src || peer.Addr() != dst || x.Interface != t.Endpoint().Interface || x.Status != "observed_same" || a.ExpectedIfIndex != n.Before.Index {
		return errors.New("STL admitted endpoint or attachment differs")
	}
	for _, v := range []*STLThroughputAttachment{x.Selected, x.Before, x.After} {
		if v == nil || v.Interface != n.Before.Name || v.IfIndex != n.Before.Index || v.MTU != n.Before.MTU {
			return errors.New("STL attachment boundary differs")
		}
	}
	return nil
}
