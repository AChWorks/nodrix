package evidence

import (
	"encoding/json"
	"errors"
	"math"
	"net/netip"
	"reflect"
	"time"

	"github.com/AChWorks/nodrix/internal/protocol"
)

// ReceiverCapture is a receiver-local report supplied by a trusted caller.
// Node and RunID identify acquisition, not assertions authenticated by JSON.
// ComparisonContext identifies the caller's matched non-path test conditions;
// it is not a substitute for the report's own workload fields.
type ReceiverCapture struct {
	Node              NodeRef
	RunID             string
	ComparisonContext string
	CapturedAt        time.Time
	Raw               []byte
}

// IPerfWorkload is the observed one-direction iperf3 test configuration.
// Missing optional settings are distinct from zero. This projection is not
// a restriction on future probes, tool versions or bidirectional tests.
type IPerfWorkload struct {
	Version         string
	Protocol        string   `json:"protocol"`
	Streams         *uint64  `json:"num_streams"`
	BlockSize       *uint64  `json:"blksize"`
	OmitSeconds     *float64 `json:"omit"`
	DurationSeconds *float64 `json:"duration"`
	TargetBytes     *uint64  `json:"bytes"`
	TargetBlocks    *uint64  `json:"blocks"`
	Reverse         *uint8   `json:"reverse"`
	Bidir           *uint8   `json:"bidir"`
	TOS             *uint8   `json:"tos"`
	TargetBitrate   *uint64  `json:"target_bitrate"`
	FQRate          *uint64  `json:"fqrate"`
	SocketBuffer    *uint64
	// TCPMSS is the explicitly configured setting. TCPMSSDefault is
	// iperf3's reported control-socket default, not an effective
	// data-stream MSS or measured path MTU.
	TCPMSS        *uint64
	TCPMSSDefault *uint64
	MSSMalformed  bool
}

func (w IPerfWorkload) comparable() bool {
	// A missing, malformed or zero-only TCP MSS report does not establish
	// matching segmentation settings. Keep the measurement itself usable.
	if w.Protocol == "TCP" {
		if w.MSSMalformed {
			return false
		}
		if w.TCPMSS != nil {
			if *w.TCPMSS == 0 {
				return false
			}
		} else if w.TCPMSSDefault == nil || *w.TCPMSSDefault == 0 {
			return false
		}
	}
	return w.Version != "" && w.Streams != nil && w.BlockSize != nil &&
		w.OmitSeconds != nil && w.DurationSeconds != nil && w.TargetBytes != nil &&
		w.TargetBlocks != nil && w.Reverse != nil && w.Bidir != nil &&
		w.TOS != nil && w.TargetBitrate != nil && w.FQRate != nil && w.SocketBuffer != nil
}

// ReceiverMeasurement records payload measured at the named receiver,
// not the selected physical path. PlannedPair/Revision remain context
// even if the routes changed during this run (e.g. a switch benchmark).
type ReceiverMeasurement struct {
	RunID             string
	PlannedPair       string
	PairRevision      uint64
	Direction         Direction
	Sender            NodeRef
	Receiver          NodeRef
	Source            string
	Destination       string
	ComparisonContext string
	CapturedAt        time.Time
	ReportSHA256      string
	Workload          IPerfWorkload
	Service           *protocol.PathService        `json:",omitempty"`
	ServiceProfile    *protocol.PathServiceProfile `json:",omitempty"`
	ServiceListener   string                       `json:",omitempty"`
	Bytes             uint64
	Seconds           float64
	GoodputBPS        float64
	Packets           *uint64
	LostPackets       *uint64
	JitterMS          *float64
}

type iperfConnection struct {
	LocalHost  string `json:"local_host"`
	RemoteHost string `json:"remote_host"`
	LocalPort  uint16 `json:"local_port"`
	RemotePort uint16 `json:"remote_port"`
}
type iperfSummary struct {
	Sender      *bool    `json:"sender"`
	Bytes       *uint64  `json:"bytes"`
	Seconds     *float64 `json:"seconds"`
	Packets     *uint64  `json:"packets"`
	LostPackets *uint64  `json:"lost_packets"`
	JitterMS    *float64 `json:"jitter_ms"`
}
type iperfStart struct {
	Version            string        `json:"version"`
	Cookie             string        `json:"cookie"`
	Workload           IPerfWorkload `json:"test_start"`
	AcceptedConnection *struct {
		Host string `json:"host"`
	} `json:"accepted_connection"`
	ConnectingTo *struct {
		Host string `json:"host"`
	} `json:"connecting_to"`
	Connected     []iperfConnection `json:"connected"`
	SocketBuffer  *uint64           `json:"sock_bufsize"`
	TCPMSS        json.RawMessage   `json:"tcp_mss"`
	TCPMSSDefault json.RawMessage   `json:"tcp_mss_default"`
}

type iperfReport struct {
	Error string     `json:"error"`
	Start iperfStart `json:"start"`
	End   struct {
		Received *iperfSummary `json:"sum_received"`
		Sent     *iperfSummary `json:"sum_sent"`
	} `json:"end"`
}

func (start iperfStart) workload() IPerfWorkload {
	w := start.Workload
	w.Version, w.SocketBuffer = start.Version, start.SocketBuffer
	configured, configuredMalformed := reportedMSS(start.TCPMSS)
	controlDefault, defaultMalformed := reportedMSS(start.TCPMSSDefault)
	w.TCPMSS, w.TCPMSSDefault = configured, controlDefault
	w.MSSMalformed = configuredMalformed || defaultMalformed
	return w
}

// Decode each optional MSS field independently so malformed comparison
// metadata cannot discard qualified receiver bytes or become a known zero.
func reportedMSS(raw json.RawMessage) (*uint64, bool) {
	if len(raw) == 0 {
		return nil, false
	}
	var value *uint64
	if err := json.Unmarshal(raw, &value); err != nil {
		return nil, true
	}
	return value, false
}

// DirectedReceiverIntent identifies a single directed, numeric end-to-end
// workload independently of the engine or existence of a managed route.
// The plan identity is context, not evidence of traversal. For a proxy
// which changes the observed socket endpoints, use the paired service
// receipt contract instead of claiming the original client address was
// seen by the backend. The trusted executor owns the run correlation.
type DirectedReceiverIntent struct {
	PlanID              string
	Revision            uint64
	Direction           Direction
	Sender, Receiver    NodeRef
	Source, Destination netip.Addr
	RunID               string
}

func (i DirectedReceiverIntent) Validate() error {
	if !protocol.ValidID(i.PlanID) || !protocol.ValidID(i.RunID) ||
		(i.Direction != AtoB && i.Direction != BtoA) ||
		!i.Sender.valid() || !i.Receiver.valid() || i.Sender.Node == i.Receiver.Node {
		return errors.New("valid directed receiver identity and run required")
	}
	source, se := protocol.ParseProbeAddress(i.Source.String())
	destination, de := protocol.ParseProbeAddress(i.Destination.String())
	if se != nil || de != nil || source.Is4() != destination.Is4() {
		return errors.New("matching numeric receiver endpoint families required")
	}
	return nil
}

// DecodeIPerf3Receiver projects a completed one-way TCP/UDP report from
// the actual receiving process (forward server or reverse client).
// Sender-side sum_received alone is not local receiver provenance.
// No traffic is generated or authorized by this decoder.
func (i DirectedReceiverIntent) DecodeIPerf3Receiver(capture ReceiverCapture) (ReceiverMeasurement, error) {
	if err := i.Validate(); err != nil {
		return ReceiverMeasurement{}, err
	}
	if capture.Node != i.Receiver || capture.RunID != i.RunID {
		return ReceiverMeasurement{}, errors.New("receiver capture identity does not match directed run")
	}
	var report iperfReport
	if json.Unmarshal(capture.Raw, &report) != nil || report.Error != "" {
		return ReceiverMeasurement{}, errors.New("invalid or failed iperf3 report")
	}
	start := report.Start
	w := start.workload()
	if (w.Protocol != "TCP" && w.Protocol != "UDP") || w.Reverse == nil || *w.Reverse > 1 ||
		w.Bidir == nil || *w.Bidir != 0 || w.Streams == nil || *w.Streams == 0 {
		return ReceiverMeasurement{}, errors.New("report is not a qualified one-direction TCP/UDP workload")
	}
	if (w.BlockSize != nil && *w.BlockSize == 0) ||
		(w.OmitSeconds != nil && *w.OmitSeconds < 0) ||
		(w.DurationSeconds != nil && *w.DurationSeconds < 0) {
		return ReceiverMeasurement{}, errors.New("invalid reported workload")
	}
	// A server receives only in forward mode, a client only in reverse
	// mode. A sender may contain a remote-reported sum_received as well.
	if (*w.Reverse == 0 && (start.AcceptedConnection == nil || start.AcceptedConnection.Host == "" || start.ConnectingTo != nil)) ||
		(*w.Reverse == 1 && (start.ConnectingTo == nil || start.ConnectingTo.Host == "" || start.AcceptedConnection != nil)) {
		return ReceiverMeasurement{}, errors.New("report is not from the local receiving process")
	}
	source, destination := i.Source, i.Destination
	if uint64(len(start.Connected)) != *w.Streams {
		return ReceiverMeasurement{}, errors.New("receiver connection inventory incomplete")
	}
	for _, c := range start.Connected {
		local, le := netip.ParseAddr(c.LocalHost)
		remote, re := netip.ParseAddr(c.RemoteHost)
		if le != nil || re != nil || local.Unmap() != destination || remote.Unmap() != source {
			return ReceiverMeasurement{}, errors.New("receiver connection does not match logical direction")
		}
	}
	// iperf3's legacy UDP end.sum combines sender and receiver fields
	// (3.18 iperf_api.c:3973-3996). Its sender flag identifies the local
	// stream direction, not the provenance of its byte total. Only the
	// dedicated receiver aggregate qualifies here; never substitute zero.
	sum := report.End.Received
	if sum == nil || sum.Sender == nil || *sum.Sender || sum.Bytes == nil ||
		sum.Seconds == nil || *sum.Seconds <= 0 {
		return ReceiverMeasurement{}, errors.New("completed local receiver summary required")
	}
	rate := float64(*sum.Bytes) * 8 / *sum.Seconds
	if math.IsNaN(rate) || math.IsInf(rate, 0) ||
		(sum.JitterMS != nil && *sum.JitterMS < 0) ||
		(sum.Packets != nil && sum.LostPackets != nil && *sum.LostPackets > *sum.Packets) {
		return ReceiverMeasurement{}, errors.New("invalid receiver measurement")
	}
	out := ReceiverMeasurement{
		RunID: capture.RunID, PlannedPair: i.PlanID, PairRevision: i.Revision, Direction: i.Direction,
		Sender: i.Sender, Receiver: i.Receiver, Source: source.String(), Destination: destination.String(),
		ComparisonContext: capture.ComparisonContext, CapturedAt: capture.CapturedAt,
		ReportSHA256: protocol.Digest(capture.Raw), Workload: w, Bytes: *sum.Bytes,
		Seconds: *sum.Seconds, GoodputBPS: rate,
	}
	if w.Protocol == "UDP" {
		out.Packets, out.LostPackets, out.JitterMS = sum.Packets, sum.LostPackets, sum.JitterMS
	}
	return out, nil
}

// NativeL3Pair retains its exact route-intent validation, then delegates
// receiver-local decoding to the same engine-neutral directed contract.
func (p NativeL3Pair) DecodeIPerf3Receiver(direction Direction, capture ReceiverCapture) (ReceiverMeasurement, error) {
	if err := p.Validate(); err != nil {
		return ReceiverMeasurement{}, err
	}
	send, receive, err := p.directions(direction)
	if err != nil {
		return ReceiverMeasurement{}, err
	}
	source, _ := netip.ParseAddr(send.Resource.Route.Source)
	destination, _ := netip.ParseAddr(send.Resource.Route.Destination)
	intent := DirectedReceiverIntent{PlanID: p.ID, Revision: p.Revision, Direction: direction,
		Sender: send.Node, Receiver: receive.Node, Source: source, Destination: destination, RunID: capture.RunID}
	return intent.DecodeIPerf3Receiver(capture)
}

// ReceiverParameterComparison reports only whether independently
// captured native parameters and logical endpoints match. It does not
// establish matched external conditions or recommend a better path.
func ReceiverParameterComparison(a, b ReceiverMeasurement) string {
	if a.RunID == "" || b.RunID == "" || a.ReportSHA256 == "" || b.ReportSHA256 == "" {
		return "unknown_parameters"
	}
	if a.RunID == b.RunID || a.ReportSHA256 == b.ReportSHA256 {
		return "same_capture"
	}
	if a.Direction != b.Direction || a.Sender != b.Sender || a.Receiver != b.Receiver || a.Source != b.Source || a.Destination != b.Destination {
		return "different_endpoints"
	}
	return receiverWorkloadParameterComparison(a, b)
}

// ReceiverPathRankingComparison is narrower than a general equivalence
// claim. It compares observed workload settings for the same directed
// logical node pair. Direct alternatives may use different numeric path
// addresses of the same family; the caller must explicitly assert the
// non-path comparison context and retain the differing endpoints.
func ReceiverRankingParametersKnown(m ReceiverMeasurement) bool {
	if m.Service != nil {
		return m.ServiceProfile != nil && m.ServiceListener != "" && m.Workload.Version != ""
	}
	return m.Workload.comparable()
}

func ReceiverPathRankingComparison(a, b ReceiverMeasurement) string {
	if a.RunID == "" || b.RunID == "" || a.ReportSHA256 == "" || b.ReportSHA256 == "" {
		return "unknown_parameters"
	}
	if a.RunID == b.RunID || a.ReportSHA256 == b.ReportSHA256 {
		return "same_capture"
	}
	if a.Direction != b.Direction || a.Sender != b.Sender || a.Receiver != b.Receiver {
		return "different_endpoints"
	}
	as, ase := protocol.ParseProbeAddress(a.Source)
	ad, ade := protocol.ParseProbeAddress(a.Destination)
	bs, bse := protocol.ParseProbeAddress(b.Source)
	bd, bde := protocol.ParseProbeAddress(b.Destination)
	if ase != nil || ade != nil || bse != nil || bde != nil || as.Is4() != bs.Is4() || ad.Is4() != bd.Is4() {
		return "different_endpoints"
	}
	if (a.Service != nil || b.Service != nil) && (a.Source != b.Source || a.Destination != b.Destination) {
		return "different_endpoints"
	}
	state := receiverWorkloadParameterComparison(a, b)
	if state == "matching_parameters" && (a.Source != b.Source || a.Destination != b.Destination) {
		return "matching_workload_distinct_path_endpoints"
	}
	return state
}

func receiverWorkloadParameterComparison(a, b ReceiverMeasurement) string {
	if a.Service != nil || b.Service != nil {
		if a.Service == nil || b.Service == nil || a.ServiceProfile == nil || b.ServiceProfile == nil {
			return "different_parameters"
		}
		if a.ServiceListener == "" || b.ServiceListener == "" {
			return "unknown_parameters"
		}
		if *a.Service != *b.Service || a.ServiceListener != b.ServiceListener {
			return "different_endpoints"
		}
		if *a.ServiceProfile != *b.ServiceProfile || a.Workload.Version != b.Workload.Version {
			return "different_parameters"
		}
		return "matching_parameters"
	}
	if !a.Workload.comparable() || !b.Workload.comparable() {
		return "unknown_parameters"
	}
	if !reflect.DeepEqual(a.Workload, b.Workload) {
		return "different_parameters"
	}
	return "matching_parameters"
}

// ComparableReceiverWorkload additionally requires caller-supplied
// matching non-path conditions. Different plan revisions can be
// compared without treating them as identical resource revisions.
func ComparableReceiverWorkload(a, b ReceiverMeasurement) bool {
	return ReceiverParameterComparison(a, b) == "matching_parameters" && a.ComparisonContext != "" && a.ComparisonContext == b.ComparisonContext
}
