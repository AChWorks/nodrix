package protocol

import (
	"encoding/json"
	"net/netip"
)

// PairedPayloadReceipt is the independent receiver-local byte/digest/elapsed
// contract shared by directed service workloads and the earlier paired-service
// evidence reader. A sender's copy is only correlation evidence.
type PairedPayloadReceipt struct {
	Type      string `json:"type"`
	Run       string `json:"run"`
	Direction string `json:"direction"`
	Bytes     uint64 `json:"bytes"`
	SHA256    string `json:"sha256"`
	Elapsed   int64  `json:"elapsed_ns"`
}

type PairedStreamCapture struct {
	Event     string               `json:"event,omitempty"`
	Run       string               `json:"run"`
	Direction string               `json:"direction"`
	Role      string               `json:"local_role"`
	Start     *int64               `json:"local_start_ns"`
	End       *int64               `json:"local_end_ns"`
	Receiver  PairedPayloadReceipt `json:"receiver"`
	Progress  json.RawMessage      `json:"receiver_progress,omitempty"`
}

func (s PairedStreamCapture) Valid(run, direction, role string, count uint64) bool {
	r := s.Receiver
	return s.Run == run && s.Direction == direction && s.Role == role &&
		s.Start != nil && s.End != nil && *s.Start >= 0 && *s.End > *s.Start &&
		r.Type == "receiver" && r.Run == run && r.Direction == direction &&
		r.Bytes == count && r.Elapsed > 0 && ValidDigest(r.SHA256) &&
		(role != "receiver" || r.Elapsed == *s.End-*s.Start)
}

// Fixed wire-format identity, independent of local translated socket tuples.
// A token is an owned-listener incarnation, not authentication.
type PathServiceHeader struct {
	Version   int    `json:"version"`
	RunSHA256 string `json:"run_sha256"`
	Direction string `json:"direction"`
	Listener  string `json:"listener"`
	Index     uint32 `json:"stream"`
}

func (t PathTask) ServiceHeader(listener string, index uint32) PathServiceHeader {
	return PathServiceHeader{Version: 1, RunSHA256: t.RunSHA256, Direction: t.Direction.Direction, Listener: listener, Index: index}
}

type PathServiceProfile struct {
	DurationSeconds uint32 `json:"duration_seconds"`
	Streams         uint32 `json:"streams"`
	BlockBytes      uint32 `json:"block_bytes"`
	Bitrate         uint64 `json:"bitrate"`
}

func (d PathDirection) ServiceProfile() PathServiceProfile {
	p := PathServiceProfile{DurationSeconds: d.DurationSeconds, Streams: d.Streams, BlockBytes: 64 * 1024}
	if d.Bitrate != nil {
		p.Bitrate = *d.Bitrate
	}
	if d.PayloadBytes != nil {
		p.BlockBytes = *d.PayloadBytes
	}
	return p
}

type PathServiceStream struct {
	Index  uint32         `json:"stream"`
	Local  netip.AddrPort `json:"local"`
	Remote netip.AddrPort `json:"remote"`
	PairedStreamCapture
	Failure            string  `json:"failure,omitempty"`
	PartialLocalBytes  *uint64 `json:"partial_local_bytes,omitempty"`
	PartialLocalSHA256 string  `json:"partial_local_sha256,omitempty"`
}

type PathServiceReport struct {
	Version   int                 `json:"version"`
	RunSHA256 string              `json:"run_sha256"`
	Role      string              `json:"role"`
	Listener  string              `json:"listener"`
	Service   PathService         `json:"service"`
	Profile   PathServiceProfile  `json:"profile"`
	Streams   []PathServiceStream `json:"streams"`
}
