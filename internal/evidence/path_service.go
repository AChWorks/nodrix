package evidence

import (
	"encoding/json"
	"errors"
	"math"
	"net/netip"
	"time"

	"github.com/AChWorks/nodrix/internal/protocol"
)

func serviceAddress(a netip.Addr) netip.Addr { return a.Unmap().WithZone("") }
func serviceSocket(a netip.AddrPort) bool {
	return a.IsValid() && a.Port() != 0 && !a.Addr().IsUnspecified() && !a.Addr().IsMulticast()
}
func decodePathServiceReport(t protocol.PathTask, epoch string, a protocol.PathAttempt) (PathReport, error) {
	var out PathReport
	var raw protocol.PathServiceReport
	d := t.Direction
	token := a.Process
	if t.IsConnector() {
		token = a.ReceiverProcess
	}
	if a.Native == nil || a.Native.Executor != "paired_tcp" || json.Unmarshal(a.Report, &raw) != nil ||
		raw.Version != 1 || raw.RunSHA256 != t.RunSHA256 || raw.Role != t.Role || raw.Listener != token ||
		raw.Service != *d.Service || raw.Profile != d.ServiceProfile() || uint64(len(raw.Streams)) != uint64(d.Streams) {
		return out, errors.New("exact paired service report unavailable")
	}
	entry, _ := netip.ParseAddrPort(d.Service.Entry)
	local, _ := protocol.ParseProbeAddress(t.Endpoint().Address)
	seen := map[uint32]bool{}
	connections := map[netip.AddrPort]bool{}
	var total uint64
	var first, last int64
	for _, s := range raw.Streams {
		if s.Failure != "" || s.PartialLocalBytes != nil || s.PartialLocalSHA256 != "" || s.Index >= d.Streams || seen[s.Index] || !serviceSocket(s.Local) || !serviceSocket(s.Remote) ||
			serviceAddress(s.Local.Addr()) != serviceAddress(local) ||
			!s.Valid(t.RunID, d.Direction, t.Role, s.Receiver.Bytes) || s.Receiver.Bytes == 0 ||
			s.Receiver.Bytes > math.MaxUint64-total {
			return out, errors.New("invalid or duplicate local service stream")
		}
		seen[s.Index] = true
		distinct := s.Remote
		if t.IsConnector() {
			distinct = s.Local
			if serviceAddress(s.Remote.Addr()) != serviceAddress(entry.Addr()) || s.Remote.Port() != entry.Port() {
				return out, errors.New("connector remote differs from selected service entry")
			}
		} else if s.Local.Port() != d.Port {
			return out, errors.New("listener local differs from selected backend")
		}
		distinct = netip.AddrPortFrom(serviceAddress(distinct.Addr()), distinct.Port())
		if connections[distinct] {
			return out, errors.New("duplicate local service socket")
		}
		connections[distinct] = true
		if len(seen) == 1 || *s.Start < first {
			first = *s.Start
		}
		if len(seen) == 1 || *s.End > last {
			last = *s.End
		}
		total += s.Receiver.Bytes
	}
	if first >= last || total == 0 {
		return out, errors.New("service receiver interval unavailable")
	}
	out.Service = &raw
	if t.Role == "receiver" {
		p := raw.Profile
		streams, block, rate, duration := uint64(p.Streams), uint64(p.BlockBytes), p.Bitrate, float64(p.DurationSeconds)
		seconds := float64(last-first) / float64(time.Second)
		// This projection displays only parameters implemented by the
		// paired executor. No invented iperf/MSS defaults or packet loss.
		m := ReceiverMeasurement{RunID: t.RunID, PlannedPair: t.PlanID, PairRevision: t.Revision, Direction: Direction(d.Direction),
			Sender: NodeRef{d.Sender.Node, epoch}, Receiver: NodeRef{d.Receiver.Node, epoch}, Source: d.Sender.Address, Destination: d.Receiver.Address,
			CapturedAt: a.ObservedAt, ReportSHA256: a.ReportSHA256, Service: &raw.Service, ServiceProfile: &p, ServiceListener: d.ListenerAddress(),
			Workload: IPerfWorkload{Version: "paired-tcp/1", Protocol: "TCP", Streams: &streams, BlockSize: &block, DurationSeconds: &duration, TargetBitrate: &rate},
			Bytes:    total, Seconds: seconds, GoodputBPS: float64(total) * 8 / seconds}
		out.Receiver = &m
	}
	return out, nil
}
func correlatePathServiceReports(s, r PathReport) (ReceiverMeasurement, error) {
	var empty ReceiverMeasurement
	if s.Service == nil || r.Service == nil || r.Receiver == nil || s.Service.Listener != r.Service.Listener ||
		s.Service.Profile != r.Service.Profile || s.Service.Service != r.Service.Service {
		return empty, errors.New("service pair identity differs")
	}
	byIndex := map[uint32]protocol.PairedPayloadReceipt{}
	for _, stream := range s.Service.Streams {
		byIndex[stream.Index] = stream.Receiver
	}
	for _, stream := range r.Service.Streams {
		if byIndex[stream.Index] != stream.Receiver {
			return empty, errors.New("independent service receiver digest/byte/elapsed evidence differs")
		}
	}
	return *r.Receiver, nil
}
