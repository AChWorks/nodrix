package evidence

import (
	"encoding/json"
	"errors"
	"net/netip"
	"reflect"
	"strings"

	"github.com/AChWorks/nodrix/internal/protocol"
)

type PathReport struct {
	CookieSHA256 string
	Connections  map[netip.AddrPort]netip.AddrPort
	Receiver     *ReceiverMeasurement
	Service      *protocol.PathServiceReport
	STLWorkload  *stlReportedWorkload
}

// The exact receiver process and report are owned by the Agent executor.
// iperf's shared session cookie plus reciprocal socket tuples correlate
// the two actual captures. This is not data-plane authentication.
func DecodePathReport(t protocol.PathTask, epoch string, a protocol.PathAttempt) (PathReport, error) {
	var out PathReport
	if t.Validate() != nil || !protocol.ValidID(epoch) || a.Validate(t) != nil || a.Outcome != "completed" {
		return out, errors.New("completed exact path attempt required")
	}
	if t.Direction.Service != nil {
		return decodePathServiceReport(t, epoch, a)
	}
	if a.Native != nil && a.Native.Executor == protocol.PathSTLExecutor {
		return decodeSTLPathSender(t, a)
	}
	var raw iperfReport
	if json.Unmarshal(a.Report, &raw) != nil || raw.Error != "" || raw.Start.Cookie == "" {
		return out, errors.New("native path session report unavailable")
	}
	w := raw.Start.Workload
	d := t.Direction
	if w.Protocol != strings.ToUpper(d.Protocol) || w.Streams == nil || *w.Streams != uint64(d.Streams) || w.DurationSeconds == nil || *w.DurationSeconds != float64(d.DurationSeconds) || w.Reverse == nil || *w.Reverse != 0 || w.Bidir == nil || *w.Bidir != 0 || w.OmitSeconds == nil || *w.OmitSeconds != 0 || w.TargetBytes == nil || *w.TargetBytes != 0 || w.TargetBlocks == nil || *w.TargetBlocks != 0 {
		return out, errors.New("reported native workload differs from selected attempt")
	}
	if d.PayloadBytes != nil && (w.BlockSize == nil || *w.BlockSize != uint64(*d.PayloadBytes)) || d.Bitrate != nil && (w.TargetBitrate == nil || *w.TargetBitrate != *d.Bitrate) {
		return out, errors.New("reported native rate or block size differs")
	}
	if uint64(len(raw.Start.Connected)) != *w.Streams {
		return out, errors.New("incomplete local stream inventory")
	}
	src, _ := protocol.ParseProbeAddress(d.Sender.Address)
	dst, _ := protocol.ParseProbeAddress(d.Receiver.Address)
	src, dst = src.WithZone(""), dst.WithZone("")
	out.CookieSHA256 = protocol.Digest([]byte(raw.Start.Cookie))
	out.Connections = map[netip.AddrPort]netip.AddrPort{}
	for _, c := range raw.Start.Connected {
		local, le := netip.ParseAddr(c.LocalHost)
		remote, re := netip.ParseAddr(c.RemoteHost)
		if le != nil || re != nil || c.LocalPort == 0 || c.RemotePort == 0 {
			return PathReport{}, errors.New("missing native stream endpoint")
		}
		local, remote = local.Unmap().WithZone(""), remote.Unmap().WithZone("")
		from, to := netip.AddrPortFrom(local, c.LocalPort), netip.AddrPortFrom(remote, c.RemotePort)
		if t.Role == "receiver" {
			from, to = to, from
		}
		if from.Addr() != src || to.Addr() != dst || to.Port() != d.Port {
			return PathReport{}, errors.New("native connection differs from exact path endpoint")
		}
		if _, exists := out.Connections[from]; exists {
			return PathReport{}, errors.New("duplicate native stream endpoint")
		}
		out.Connections[from] = to
	}
	if t.Role == "receiver" {
		i := DirectedReceiverIntent{PlanID: t.PlanID, Revision: t.Revision, Direction: Direction(d.Direction), Sender: NodeRef{d.Sender.Node, epoch}, Receiver: NodeRef{d.Receiver.Node, epoch}, Source: src, Destination: dst, RunID: t.RunID}
		m, err := i.DecodeIPerf3Receiver(ReceiverCapture{Node: i.Receiver, RunID: t.RunID, CapturedAt: a.ObservedAt, Raw: a.Report})
		if err != nil {
			return PathReport{}, err
		}
		out.Receiver = &m
	} else {
		sum := raw.End.Sent
		if raw.Start.ConnectingTo == nil || raw.Start.AcceptedConnection != nil || sum == nil || sum.Sender == nil || !*sum.Sender || sum.Bytes == nil || sum.Seconds == nil || *sum.Seconds <= 0 {
			return PathReport{}, errors.New("sender-local completed report required")
		}
	}
	return out, nil
}

func CorrelatePathReports(sender, receiver protocol.Command, sa, ra protocol.PathAttempt) (ReceiverMeasurement, error) {
	var empty ReceiverMeasurement
	if sender.Validate() != nil || receiver.Validate() != nil || sender.Path == nil || receiver.Path == nil || sender.Path.Role != "sender" || receiver.Path.Role != "receiver" ||
		sender.Epoch != receiver.Epoch || sender.WriterGeneration != receiver.WriterGeneration || sender.Actor != receiver.Actor || sender.Path.RunSHA256 != receiver.Path.RunSHA256 ||
		sender.Path.RunID != receiver.Path.RunID || sender.Path.PlanID != receiver.Path.PlanID || sender.Path.Revision != receiver.Path.Revision || sender.Path.WindowSeconds != receiver.Path.WindowSeconds ||
		!reflect.DeepEqual(sender.Path.Direction, receiver.Path.Direction) || sender.Path.PeerOperationID() != receiver.ID {
		return empty, errors.New("sender and receiver attempts do not match exact run")
	}
	if sender.Path.IsConnector() && sa.ReceiverProcess != ra.Process || receiver.Path.IsConnector() && ra.ReceiverProcess != sa.Process {
		return empty, errors.New("connector does not match exact listener preparation")
	}
	s, err := DecodePathReport(*sender.Path, sender.Epoch, sa)
	if err != nil {
		return empty, err
	}
	r, err := DecodePathReport(*receiver.Path, receiver.Epoch, ra)
	if err != nil {
		return empty, err
	}
	if sender.Path.Direction.Service != nil {
		return correlatePathServiceReports(s, r)
	}
	if s.CookieSHA256 != r.CookieSHA256 || !reflect.DeepEqual(s.Connections, r.Connections) || r.Receiver == nil {
		return empty, errors.New("native session or reciprocal connection identity differs")
	}
	if !stlReceiverWorkloadMatches(s.STLWorkload, r.Receiver.Workload) {
		return empty, errors.New("STL native reported settings differ from independent receiver workload")
	}
	return *r.Receiver, nil
}

// SingleStreamSenderRTT extracts optional TCP timing after path correlation.
// A standalone reading can remain valid with incomplete comparison settings.
func SingleStreamSenderRTT(report []byte) (uint64, IPerfWorkload) {
	var raw struct {
		Start iperfStart `json:"start"`
		End   struct {
			Streams []struct {
				Sender struct {
					Sender bool   `json:"sender"`
					Mean   uint64 `json:"mean_rtt"`
				} `json:"sender"`
			} `json:"streams"`
		} `json:"end"`
	}
	if json.Unmarshal(report, &raw) != nil || len(raw.End.Streams) != 1 {
		return 0, IPerfWorkload{}
	}
	sample := raw.End.Streams[0].Sender
	if !sample.Sender || sample.Mean == 0 {
		return 0, IPerfWorkload{}
	}

	return sample.Mean, raw.Start.workload()
}

func (w IPerfWorkload) ComparableSingleTCP() bool {
	return w.Protocol == "TCP" && w.comparable() && *w.Streams == 1 && *w.BlockSize > 0
}
