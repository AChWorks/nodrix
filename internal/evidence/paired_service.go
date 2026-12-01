package evidence

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/netip"
	"time"

	"github.com/AChWorks/nodrix/internal/protocol"
)

// PairedServiceCapture is supplied by a trusted workload executor. Scope,
// endpoints, capture time and exit status are executor provenance, not
// claims authenticated by the fixture JSON. The optional adapter below
// consumes the existing explicit-direction paired-receiver validation
// protocol; no probe is scheduled or generated and no new intake is added.
// Failed attempts do not prove that the backend, path or peer caused them.
type PairedServiceCapture struct {
	Origin, BackendNode    NodeRef
	Scope                  ServiceScope
	AttemptID              string
	Entry, Backend         netip.AddrPort
	CapturedAt             time.Time
	ExitKnown              bool
	ExitCode               int
	ClientJSON, BackendLog []byte
}

type ServiceDirectionMeasurement struct {
	Sender, Receiver NodeRef
	Bytes            uint64
	ReceiverElapsed  time.Duration
	GoodputBPS       float64
	PayloadSHA256    string
	ReceiverProgress *ReceiverProgressAssessment `json:",omitempty"`
}

// ReceiverProgressAssessment describes the largest receiver-local interval
// between verified complete blocks, including start to first completion.
// It is scoped to the finite captured workload, not packet loss, an outage
// duration, a proof of the current path, or a continuous health lease.
// A legacy missing field is omitted; malformed optional evidence is unknown.
type ReceiverProgressAssessment struct {
	State, Reason               string
	BlockBytes, CompletedBlocks uint64        `json:",omitempty"`
	MaxGap, MaxGapEndOffset     time.Duration `json:",omitempty"`
}

type ServiceWorkloadAssessment struct {
	State, Reason                           string
	AttemptID, RunID                        string
	CapturedAt                              time.Time
	Entry, Backend                          netip.AddrPort
	ClientReportSHA256, BackendReportSHA256 string
	Forward, Reverse                        *ServiceDirectionMeasurement
	OfferedBPS                              uint64
	ClientOverlap, BackendOverlap           time.Duration
	// Workload evidence is historical, not a lease or live health verdict.
	ContinuityState string
}

type pairProfile struct {
	Bytes uint64  `json:"bytes"`
	Rate  *uint64 `json:"rate_bps"`
}
type pairEndpoint struct {
	Addr netip.AddrPort
}

func (e *pairEndpoint) UnmarshalJSON(raw []byte) error {
	var v []json.RawMessage
	if err := json.Unmarshal(raw, &v); err != nil {
		return err
	}
	if len(v) != 2 {
		return errors.New("invalid endpoint tuple")
	}
	var ip netip.Addr
	var port uint16
	if err := json.Unmarshal(v[0], &ip); err != nil {
		return err
	}
	if err := json.Unmarshal(v[1], &port); err != nil {
		return err
	}
	e.Addr = netip.AddrPortFrom(ip, port)
	return nil
}

type pairReceipt struct {
	Type      string `json:"type"`
	Run       string `json:"run"`
	Direction string `json:"direction"`
	Bytes     uint64 `json:"bytes"`
	SHA256    string `json:"sha256"`
	Elapsed   int64  `json:"elapsed_ns"`
}
type pairStream struct {
	Event     string          `json:"event"`
	Run       string          `json:"run"`
	Direction string          `json:"direction"`
	Role      string          `json:"local_role"`
	Start     *int64          `json:"local_start_ns"`
	End       *int64          `json:"local_end_ns"`
	Receiver  pairReceipt     `json:"receiver"`
	Progress  json.RawMessage `json:"receiver_progress"`
}
type pairReport struct {
	Event    string       `json:"event"`
	Error    string       `json:"error"`
	Run      string       `json:"run"`
	Endpoint pairEndpoint `json:"endpoint"`
	Profile  pairProfile  `json:"profile"`
	Overlap  int64        `json:"local_overlap_ns"`
	Streams  []pairStream `json:"streams"`
}

func validStream(s pairStream, run, direction, role string, count uint64) bool {
	r := s.Receiver
	return s.Run == run && s.Direction == direction && s.Role == role &&
		s.Start != nil && s.End != nil && *s.Start >= 0 && *s.End > *s.Start && r.Type == "receiver" && r.Run == run &&
		r.Direction == direction && r.Bytes == count && r.Elapsed > 0 && protocol.ValidDigest(r.SHA256) &&
		(role != "receiver" || r.Elapsed == *s.End-*s.Start)
}
func streamOverlap(a, b pairStream) int64 { return min(*a.End, *b.End) - max(*a.Start, *b.Start) }

// Only the independently captured receiver-side record may qualify progress.
// Its exact payload receipt and elapsed interval have already been verified
// against the sender and the local acquisition window. Optional metadata
// never invalidates an independently verified legacy payload receipt.
func receiverProgress(s pairStream) *ReceiverProgressAssessment {
	if len(s.Progress) == 0 {
		return nil
	}
	out := &ReceiverProgressAssessment{State: "unknown", Reason: "receiver_progress_unqualified"}
	var p struct {
		Version         int    `json:"version"`
		BlockBytes      uint64 `json:"block_bytes"`
		CompletedBlocks uint64 `json:"completed_blocks"`
		MaxGap          int64  `json:"max_gap_ns"`
		MaxGapEndOffset int64  `json:"max_gap_end_offset_ns"`
	}
	r := s.Receiver
	if s.Role != "receiver" || json.Unmarshal(s.Progress, &p) != nil || p.Version != 1 ||
		r.Bytes == 0 || r.Elapsed <= 0 || p.BlockBytes == 0 ||
		p.CompletedBlocks != 1+(r.Bytes-1)/p.BlockBytes ||
		p.MaxGap <= 0 || p.MaxGapEndOffset < p.MaxGap || p.MaxGapEndOffset > r.Elapsed {
		return out
	}
	// The reported maximum occupies one interval. The time before
	// and after it must fit the remaining intervals, none larger
	// than that maximum. Clock resolution permits zero-length gaps.
	// Use division rather than potentially overflowing multiplication.
	gap := uint64(p.MaxGap)
	needed := func(ns int64) uint64 {
		if ns == 0 {
			return 0
		}
		return 1 + (uint64(ns)-1)/gap
	}
	if needed(p.MaxGapEndOffset-p.MaxGap)+needed(r.Elapsed-p.MaxGapEndOffset) > p.CompletedBlocks-1 {
		return out
	}
	out.State, out.Reason = "observed", "verified_receiver_block_progress"
	out.BlockBytes, out.CompletedBlocks = p.BlockBytes, p.CompletedBlocks
	out.MaxGap, out.MaxGapEndOffset = time.Duration(p.MaxGap), time.Duration(p.MaxGapEndOffset)
	return out
}

func (i BackhaulServiceIntent) AssessPairedService(c *PairedServiceCapture) (ServiceWorkloadAssessment, error) {
	scope, err := i.Scope()
	if err != nil {
		return ServiceWorkloadAssessment{}, err
	}
	out := ServiceWorkloadAssessment{State: "unmeasured", Reason: "no_workload_capture", ContinuityState: "unmeasured"}
	if c == nil {
		return out, nil
	}
	out.State, out.Reason = "unknown", "workload_capture_scope_unqualified"
	out.AttemptID, out.CapturedAt, out.Entry, out.Backend = c.AttemptID, c.CapturedAt, c.Entry, c.Backend
	if len(c.ClientJSON) > 0 {
		out.ClientReportSHA256 = protocol.Digest(c.ClientJSON)
	}
	if len(c.BackendLog) > 0 {
		out.BackendReportSHA256 = protocol.Digest(c.BackendLog)
	}
	entry, err := protocol.ParseBindEndpoint(i.Server.Resource.Backhaul.Entry)
	if err != nil {
		return out, err
	}
	backend, bok := protocol.ParseNumericEndpoint(i.Server.Resource.Backhaul.Backend)
	if c.Scope != scope || c.Origin != i.Server.Node || c.BackendNode != i.Client.Node || !protocol.ValidID(c.AttemptID) || c.CapturedAt.IsZero() ||
		!c.ExitKnown || !bindContains(entry, c.Entry) || !bok || backend != c.Backend {
		return out, nil
	}
	var report pairReport
	if err = json.Unmarshal(c.ClientJSON, &report); err != nil {
		out.Reason = "client_workload_report_unqualified"
		return out, nil
	}
	// Failure capture from the exact trusted invocation. Do not call a
	// missing/corrupt report or a killed executor a service failure.
	if c.ExitCode == 1 && report.Event == "pair_failed" && report.Error != "" {
		out.State, out.Reason = "failed_attempt", "paired_workload_failed_without_verified_receipt"
		return out, nil
	}
	out.Reason = "client_workload_report_unqualified"
	if c.ExitCode != 0 || report.Event != "pair_complete" || report.Error != "" ||
		!protocol.ValidID(report.Run) || report.Run != c.AttemptID ||
		report.Endpoint.Addr != c.Entry || report.Profile.Bytes == 0 || report.Profile.Rate == nil || len(report.Streams) != 2 {
		return out, nil
	}
	out.RunID = report.Run
	var cf, cr pairStream
	for _, s := range report.Streams {
		switch s.Direction {
		case "forward":
			cf = s
		case "reverse":
			cr = s
		}
	}
	count := report.Profile.Bytes
	if !validStream(cf, report.Run, "forward", "sender", count) ||
		!validStream(cr, report.Run, "reverse", "receiver", count) ||
		report.Overlap <= 0 || report.Overlap != streamOverlap(cf, cr) {
		return out, nil
	}

	// Match independent backend records under the declared listening
	// endpoint/profile. Other runs in the same journal are not evidence
	// for this run. Duplicate/conflicting/malformed records remain unknown.
	out.Reason = "independent_backend_evidence_unqualified"
	listening := false
	var generation, forwardGeneration, reverseGeneration uint64
	var bf, br pairStream
	for _, line := range bytes.Split(c.BackendLog, []byte("\n")) {
		line = bytes.TrimSpace(line)
		// systemd journal includes plain-text unit lifecycle messages.
		if len(line) == 0 || line[0] != '{' {
			continue
		}
		var event struct {
			Event, Run string
			Endpoint   pairEndpoint
			Profile    pairProfile
			Spec       *struct{ Run string }
		}
		if json.Unmarshal(line, &event) != nil {
			return out, nil
		}
		if event.Event == "listening" {
			generation++
			listening = event.Endpoint.Addr == c.Backend && event.Profile.Bytes == report.Profile.Bytes && event.Profile.Rate != nil && *event.Profile.Rate == *report.Profile.Rate
			continue
		}
		if event.Event == "stream_failed" && event.Spec != nil && event.Spec.Run == report.Run {
			return out, nil
		}
		if event.Run != report.Run {
			continue
		}
		if !listening || event.Event != "stream_complete" {
			return out, nil
		}
		var s pairStream
		if json.Unmarshal(line, &s) != nil {
			return out, nil
		}
		switch s.Direction {
		case "forward":
			if bf.Run != "" {
				return out, nil
			}
			bf = s
			forwardGeneration = generation
		case "reverse":
			if br.Run != "" {
				return out, nil
			}
			br = s
			reverseGeneration = generation
		default:
			return out, nil
		}
	}
	if forwardGeneration != reverseGeneration || !validStream(bf, report.Run, "forward", "receiver", count) ||
		!validStream(br, report.Run, "reverse", "sender", count) ||
		bf.Receiver != cf.Receiver || br.Receiver != cr.Receiver || streamOverlap(bf, br) <= 0 {
		return out, nil
	}
	measurement := func(s pairStream, sender, receiver NodeRef) *ServiceDirectionMeasurement {
		r := s.Receiver
		return &ServiceDirectionMeasurement{Sender: sender, Receiver: receiver, Bytes: r.Bytes, ReceiverElapsed: time.Duration(r.Elapsed),
			GoodputBPS: float64(r.Bytes) * 8 * float64(time.Second) / float64(r.Elapsed), PayloadSHA256: r.SHA256,
			ReceiverProgress: receiverProgress(s)}
	}
	out.Forward = measurement(bf, i.Server.Node, i.Client.Node)
	out.Reverse = measurement(cr, i.Client.Node, i.Server.Node)
	out.ClientOverlap, out.BackendOverlap = time.Duration(report.Overlap), time.Duration(streamOverlap(bf, br))
	out.OfferedBPS = *report.Profile.Rate
	out.State, out.Reason = "verified_workload", "independent_directional_receiver_records_match"
	return out, nil
}
