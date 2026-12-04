package evidence

import (
	"encoding/json"
	"errors"
	"net/netip"
	"reflect"
	"strings"

	"github.com/AChWorks/nodrix/internal/protocol"
)

// The provider projection is consumed as its own versioned report, never
// synthesized into a native iperf server capture. Only independently owned
// receiver evidence supplies receiver bytes, elapsed time and UDP metrics.
type stlReportedWorkload struct {
	Protocol      string   `json:"protocol"`
	Parallel      uint64   `json:"parallel"`
	Seconds       uint32   `json:"seconds"`
	Reverse       *bool    `json:"reverse"`
	BlockBytes    *uint64  `json:"block_bytes"`
	TargetBitrate *uint64  `json:"target_bitrate_bps_per_stream"`
	FQRate        *uint64  `json:"fq_rate_bps"`
	OmitSeconds   *float64 `json:"omit_seconds"`
	TOS           *uint8   `json:"tos"`
	SocketBuffer  *uint64  `json:"socket_buffer_bytes"`
	TargetBytes   *uint64  `json:"target_bytes"`
	TargetBlocks  *uint64  `json:"target_blocks"`
	Bidir         *uint8   `json:"bidir"`
}

type stlPathReport struct {
	Schema            int     `json:"schema_version"`
	Operation         string  `json:"operation"`
	LinkID            string  `json:"link_id"`
	Protocol          string  `json:"protocol"`
	Direction         string  `json:"direction"`
	Seconds           uint32  `json:"seconds"`
	Parallel          uint64  `json:"parallel"`
	Port              uint16  `json:"port"`
	RequestedBitrate  *uint64 `json:"requested_bitrate_bps_per_stream"`
	RequestedPayload  *uint32 `json:"requested_udp_payload_bytes"`
	RequestedTCPBlock *uint32 `json:"requested_tcp_block_bytes"`
	Native            struct {
		Version           int                  `json:"evidence_schema_version"`
		Status            string               `json:"status"`
		LocalRoleVerified bool                 `json:"local_role_verified"`
		Origin            string               `json:"report_origin"`
		PeerCorrelation   string               `json:"peer_correlation"`
		Cookie            string               `json:"session_cookie_sha256"`
		NativeVersion     string               `json:"iperf3_version"`
		EndpointRole      string               `json:"endpoint_role"`
		TrafficRole       string               `json:"traffic_role"`
		Workload          *stlReportedWorkload `json:"reported_workload"`
		ControlPeer       netip.AddrPort       `json:"observed_control_peer"`
		LocalAggregate    *struct {
			Bytes   *uint64  `json:"bytes"`
			Seconds *float64 `json:"seconds"`
			BPS     *float64 `json:"bits_per_second"`
		} `json:"local_aggregate"`
		Streams []struct {
			Socket *int           `json:"local_socket"`
			Local  netip.AddrPort `json:"observed_local"`
			Remote netip.AddrPort `json:"observed_remote"`
		} `json:"streams"`
	} `json:"native_evidence"`
}

func decodeSTLPathSender(t protocol.PathTask, a protocol.PathAttempt) (PathReport, error) {
	var out PathReport
	var r stlPathReport
	d := t.Direction
	block, payload := d.PayloadBytes, (*uint32)(nil)
	if d.Protocol == "udp" {
		block, payload = nil, d.PayloadBytes
	}
	attempt, err := protocol.ReadSTLThroughputAttempt(a.Report)
	if err != nil || attempt.ValidateSender(t, a.Native, "") != nil {
		return out, errors.New("STL exact admission evidence missing or changed")
	}
	if t.Role != "sender" || len(d.Sender.Dependencies) != 1 || d.Sender.Interface == "" ||
		a.Native == nil || !protocol.ValidDigest(a.Native.ArtifactSHA256) || a.Native.ExitCode == nil || *a.Native.ExitCode != 0 ||
		json.Unmarshal(a.Report, &r) != nil || r.Schema != 1 || r.Operation != "link_throughput" ||
		!protocol.ValidSTLLinkID(r.LinkID) || d.Sender.Dependencies[0].Resource != "stl:"+r.LinkID ||
		r.Direction != "local_to_peer" || r.Protocol != d.Protocol || r.Seconds != d.DurationSeconds || r.Parallel != uint64(d.Streams) || r.Port != d.Port ||
		!reflect.DeepEqual(r.RequestedBitrate, d.Bitrate) || !reflect.DeepEqual(r.RequestedPayload, payload) || !reflect.DeepEqual(r.RequestedTCPBlock, block) {
		return out, errors.New("STL sender report does not match selected exact invocation")
	}
	n := r.Native
	w := n.Workload
	if n.Version != 1 || !n.LocalRoleVerified || n.Status != "complete" || n.Origin != "stl_client_invocation" || n.PeerCorrelation != "not_performed" ||
		n.EndpointRole != "client" || n.TrafficRole != "sender" || !protocol.ValidDigest(n.Cookie) || n.NativeVersion == "" ||
		w == nil || w.Protocol != d.Protocol || w.Seconds != d.DurationSeconds || w.Parallel != uint64(d.Streams) || w.Reverse == nil || *w.Reverse ||
		w.BlockBytes == nil || *w.BlockBytes == 0 || w.TargetBitrate == nil ||
		(w.OmitSeconds == nil || *w.OmitSeconds != 0) || w.TargetBytes == nil || *w.TargetBytes != 0 || w.TargetBlocks == nil || *w.TargetBlocks != 0 || w.Bidir == nil || *w.Bidir != 0 || (d.Bitrate != nil && *w.TargetBitrate != *d.Bitrate) || (d.PayloadBytes != nil && *w.BlockBytes != uint64(*d.PayloadBytes)) ||
		n.LocalAggregate == nil || n.LocalAggregate.Bytes == nil || n.LocalAggregate.Seconds == nil || *n.LocalAggregate.Seconds <= 0 || n.LocalAggregate.BPS == nil || *n.LocalAggregate.BPS < 0 {
		return out, errors.New("STL native session, role or workload evidence incomplete")
	}
	src, _ := protocol.ParseProbeAddress(d.Sender.Address)
	dst, _ := protocol.ParseProbeAddress(d.Receiver.Address)
	src, dst = src.WithZone(""), dst.WithZone("")
	if n.ControlPeer != netip.AddrPortFrom(dst, d.Port) || len(n.Streams) != int(d.Streams) {
		return out, errors.New("STL native control or stream inventory differs")
	}
	out.CookieSHA256 = n.Cookie
	out.STLWorkload = w
	out.Connections = map[netip.AddrPort]netip.AddrPort{}
	sockets := map[int]bool{}
	for _, c := range n.Streams {
		if c.Socket == nil || *c.Socket < 0 || sockets[*c.Socket] || c.Local.Addr() != src || c.Local.Port() == 0 || c.Remote != netip.AddrPortFrom(dst, d.Port) {
			return PathReport{}, errors.New("STL native stream identity differs")
		}
		if _, ok := out.Connections[c.Local]; ok {
			return PathReport{}, errors.New("duplicate STL native stream endpoint")
		}
		sockets[*c.Socket] = true
		out.Connections[c.Local] = c.Remote
	}
	return out, nil
}

// Compare actual reported settings against the independent receiver raw
// capture. Required block/rate must be observed on both sides. Optional
// native settings are not filled from the other endpoint; contradictions
// when both are present invalidate the comparison.
func stlReceiverWorkloadMatches(s *stlReportedWorkload, r IPerfWorkload) bool {
	if s == nil {
		return true
	}
	if strings.ToUpper(s.Protocol) != r.Protocol || r.Streams == nil || s.Parallel != *r.Streams ||
		r.DurationSeconds == nil || float64(s.Seconds) != *r.DurationSeconds || r.Reverse == nil || *r.Reverse != 0 ||
		r.BlockSize == nil || !reflect.DeepEqual(s.BlockBytes, r.BlockSize) ||
		r.TargetBitrate == nil || !reflect.DeepEqual(s.TargetBitrate, r.TargetBitrate) {
		return false
	}
	return compatibleObserved(s.FQRate, r.FQRate) && compatibleObserved(s.OmitSeconds, r.OmitSeconds) &&
		compatibleObserved(s.TOS, r.TOS) && compatibleObserved(s.SocketBuffer, r.SocketBuffer)
}

func compatibleObserved[T comparable](a, b *T) bool { return a == nil || b == nil || *a == *b }
