package evidence

import (
	"slices"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/engine"
)

// Inspection copies only requested values. The qualification and policy
// hot paths never clone the retained inventory or serialize it again.
// Keep these typed copies with their evidence contracts.
func copyValue[T any](p *T) *T {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}
func copyDetails(p *diagnostic.Details) *diagnostic.Details {
	q := copyValue(p)
	if q != nil {
		q.RequestBytesLimit = copyValue(q.RequestBytesLimit)
	}
	return q
}
func copyReading[T any](v ResourceReading[T], clone func(T) T) ResourceReading[T] {
	v.Failure = copyDetails(v.Failure)
	if v.Value != nil {
		x := clone(*v.Value)
		v.Value = &x
	}
	return v
}
func plain[T any](v T) T { return v }
func copyDirection(v engine.DirectionCounters) engine.DirectionCounters {
	v.Bytes = copyValue(v.Bytes)
	v.Packets = copyValue(v.Packets)
	v.Errors = copyValue(v.Errors)
	return v
}
func copyNetworkDirection(v NodeNetworkDirection) NodeNetworkDirection {
	v.DirectionCounters = copyDirection(v.DirectionCounters)
	v.Dropped = copyValue(v.Dropped)
	return v
}
func cloneLinkSample(v ManagedLinkEvidence) ManagedLinkEvidence {
	v.Fence = copyValue(v.Fence)
	v.CounterWindow = copyValue(v.CounterWindow)
	v.Reading = copyValue(v.Reading)
	if r := v.Reading; r != nil {
		r.MTUBytes = copyValue(r.MTUBytes)
		r.AdminUp = copyValue(r.AdminUp)
		r.Ingress = copyDirection(r.Ingress)
		r.Egress = copyDirection(r.Egress)
	}
	return v
}
func cloneBackhaulSample(v ManagedBackhaulEvidence) ManagedBackhaulEvidence {
	v.Fence = copyValue(v.Fence)
	v.Failure = copyDetails(v.Failure)
	v.Reading = copyValue(v.Reading)
	if r := v.Reading; r != nil {
		r.ServiceTraffic = copyValue(r.ServiceTraffic)
		r.MainPID = copyValue(r.MainPID)
		r.Listeners = copyValue(r.Listeners)
		if r.Listeners != nil {
			r.Listeners.TunnelUDP = copyValue(r.Listeners.TunnelUDP)
			r.Listeners.Entries = slices.Clone(r.Listeners.Entries)
			r.Listeners.Diagnostics = slices.Clone(r.Listeners.Diagnostics)
		}
		r.Usage = copyValue(r.Usage)
		if r.Usage != nil {
			r.Usage.UpdatedAt = copyValue(r.Usage.UpdatedAt)
			r.Usage.TotalBytes = copyValue(r.Usage.TotalBytes)
			r.Usage.PortCount = copyValue(r.Usage.PortCount)
		}
		r.Peers = copyValue(r.Peers)
		if r.Peers != nil {
			r.Peers.Sockets = slices.Clone(r.Peers.Sockets)
		}
	}
	return v
}
func cloneRouteSample(v ManagedRouteEvidence) ManagedRouteEvidence {
	v.Fence = copyValue(v.Fence)
	v.Failure = copyDetails(v.Failure)
	v.Route = copyValue(v.Route)
	if v.Route != nil {
		v.Route.Metric = copyValue(v.Route.Metric)
		v.Route.AttachmentRef = copyValue(v.Route.AttachmentRef)
	}
	v.Reading = copyValue(v.Reading)
	if v.Reading != nil {
		v.Reading.Selection = copyValue(v.Reading.Selection)
		if v.Reading.Selection != nil {
			v.Reading.Selection.Metric = copyValue(v.Reading.Selection.Metric)
		}
	}
	return v
}
func cloneNodeSample(v NodeResourceEvidence) NodeResourceEvidence {
	v.BootID = copyReading(v.BootID, plain[string])
	v.NetworkNamespace = copyReading(v.NetworkNamespace, plain[string])
	v.MountNamespace = copyReading(v.MountNamespace, plain[string])
	v.TimeNamespace = copyReading(v.TimeNamespace, plain[string])
	v.CPU = copyReading(v.CPU, func(r NodeCPUReading) NodeCPUReading {
		r.CounterWindow = copyValue(r.CounterWindow)
		r.LogicalCPUs = copyValue(r.LogicalCPUs)
		r.LogicalCPUIDs = slices.Clone(r.LogicalCPUIDs)
		r.User = copyValue(r.User)
		r.Nice = copyValue(r.Nice)
		r.System = copyValue(r.System)
		r.Idle = copyValue(r.Idle)
		r.IOWait = copyValue(r.IOWait)
		r.IRQ = copyValue(r.IRQ)
		r.SoftIRQ = copyValue(r.SoftIRQ)
		r.Steal = copyValue(r.Steal)
		r.Guest = copyValue(r.Guest)
		r.GuestNice = copyValue(r.GuestNice)
		return r
	})
	v.Memory = copyReading(v.Memory, func(r NodeMemoryReading) NodeMemoryReading {
		r.Total = copyValue(r.Total)
		r.Available = copyValue(r.Available)
		r.Free = copyValue(r.Free)
		r.SwapTotal = copyValue(r.SwapTotal)
		r.SwapFree = copyValue(r.SwapFree)
		return r
	})
	v.Network = copyReading(v.Network, func(r NodeNetworkReading) NodeNetworkReading {
		r.CounterWindow = copyValue(r.CounterWindow)
		r.IndexBeforeFailure = copyDetails(r.IndexBeforeFailure)
		r.IndexAfterFailure = copyDetails(r.IndexAfterFailure)
		r.Interfaces = slices.Clone(r.Interfaces)
		for i := range r.Interfaces {
			x := &r.Interfaces[i]
			x.NameBytes = slices.Clone(x.NameBytes)
			x.IfIndex = copyValue(x.IfIndex)
			x.Ingress = copyNetworkDirection(x.Ingress)
			x.Egress = copyNetworkDirection(x.Egress)
		}
		return r
	})
	v.Filesystems = slices.Clone(v.Filesystems)
	for i := range v.Filesystems {
		f := &v.Filesystems[i]
		f.PathBytes = slices.Clone(f.PathBytes)
		f.Reading = copyReading(f.Reading, func(r NodeFilesystemReading) NodeFilesystemReading {
			r.FragmentBytes = copyValue(r.FragmentBytes)
			r.TotalBytes = copyValue(r.TotalBytes)
			r.FreeBytes = copyValue(r.FreeBytes)
			r.AvailableBytes = copyValue(r.AvailableBytes)
			return r
		})
	}
	return v
}
func cloneSample[T TelemetrySample](v T) T {
	switch x := any(v).(type) {
	case ManagedLinkEvidence:
		return any(cloneLinkSample(x)).(T)
	case ManagedBackhaulEvidence:
		return any(cloneBackhaulSample(x)).(T)
	case ManagedFRPEvidence:
		return any(cloneFRPSample(x)).(T)
	case ManagedRouteEvidence:
		return any(cloneRouteSample(x)).(T)
	case NodeResourceEvidence:
		return any(cloneNodeSample(x)).(T)
	case CapabilityEvidence:
		return any(cloneCapabilitySample(x)).(T)
	case ProbeEvidence:
		return any(cloneProbeSample(x)).(T)
	default:
		panic("unreachable retained observation type")
	}
}
func cloneRate(v CounterRate) CounterRate {
	v.Delta = copyValue(v.Delta)
	v.PerSecond = copyValue(v.PerSecond)
	v.MinPerSecond = copyValue(v.MinPerSecond)
	v.MaxPerSecond = copyValue(v.MaxPerSecond)
	return v
}
func cloneDirectionRates(v DirectionRates) DirectionRates {
	v.Bytes = cloneRate(v.Bytes)
	v.Packets = cloneRate(v.Packets)
	v.Errors = cloneRate(v.Errors)
	return v
}
func cloneRollup(v CounterRollup) CounterRollup {
	v.Elapsed = copyValue(v.Elapsed)
	v.PerSecond = copyValue(v.PerSecond)
	v.MinPerSecond = copyValue(v.MinPerSecond)
	v.MaxPerSecond = copyValue(v.MaxPerSecond)
	return v
}
func cloneDirectionRollups(v DirectionRollups) DirectionRollups {
	v.Bytes = cloneRollup(v.Bytes)
	v.Packets = cloneRollup(v.Packets)
	v.Errors = cloneRollup(v.Errors)
	return v
}
func cloneLinkHistory(v LinkCounterHistory) LinkCounterHistory {
	v.Samples = slices.Clone(v.Samples)
	v.Intervals = slices.Clone(v.Intervals)
	for i := range v.Intervals {
		x := &v.Intervals[i].Interval
		x.Elapsed = copyValue(x.Elapsed)
		x.Ingress = cloneDirectionRates(x.Ingress)
		x.Egress = cloneDirectionRates(x.Egress)
	}
	v.Ingress = cloneDirectionRollups(v.Ingress)
	v.Egress = cloneDirectionRollups(v.Egress)
	return v
}
func cloneCapacity(v CapacityUsage) CapacityUsage {
	v.TotalBytes = copyValue(v.TotalBytes)
	v.RemainingBytes = copyValue(v.RemainingBytes)
	v.UsedBytes = copyValue(v.UsedBytes)
	v.UsedFraction = copyValue(v.UsedFraction)
	return v
}
func cloneNodeTimeline[T any](v *NodeCounterHistory[T], clone func(T) T) *NodeCounterHistory[T] {
	v = copyValue(v)
	if v == nil {
		return nil
	}
	v.Samples = slices.Clone(v.Samples)
	v.Intervals = slices.Clone(v.Intervals)
	for i := range v.Intervals {
		x := &v.Intervals[i]
		x.Elapsed = copyValue(x.Elapsed)
		if x.Reading != nil {
			r := clone(*x.Reading)
			x.Reading = &r
		}
	}
	return v
}
func cloneNodeDirectionRates(v NodeDirectionRates) NodeDirectionRates {
	v.DirectionRates = cloneDirectionRates(v.DirectionRates)
	v.Dropped = cloneRate(v.Dropped)
	return v
}
func cloneNodeHistory(v NodeResourceHistory) NodeResourceHistory {
	if v.queryRange != nil {
		r := v.queryRange.Clone()
		v.queryRange = &r
	}
	v.Capacity = slices.Clone(v.Capacity)
	for i := range v.Capacity {
		x := &v.Capacity[i]
		x.MemoryUnavailable = cloneCapacity(x.MemoryUnavailable)
		x.SwapUsed = cloneCapacity(x.SwapUsed)
		x.Filesystems = slices.Clone(x.Filesystems)
		for j := range x.Filesystems {
			f := &x.Filesystems[j]
			f.Used = cloneCapacity(f.Used)
			f.Unavailable = cloneCapacity(f.Unavailable)
		}
	}
	v.CPU = cloneNodeTimeline(v.CPU, func(x CPUUtilization) CPUUtilization {
		x.ExecutionFraction = copyValue(x.ExecutionFraction)
		x.IdleFraction = copyValue(x.IdleFraction)
		x.IOWaitFraction = copyValue(x.IOWaitFraction)
		x.StealFraction = copyValue(x.StealFraction)
		return x
	})
	v.Network = cloneNodeTimeline(v.Network, func(x []NodeInterfaceRates) []NodeInterfaceRates {
		x = slices.Clone(x)
		for i := range x {
			r := &x[i]
			r.NameBytes = slices.Clone(r.NameBytes)
			r.IfIndex = copyValue(r.IfIndex)
			r.Ingress = cloneNodeDirectionRates(r.Ingress)
			r.Egress = cloneNodeDirectionRates(r.Egress)
		}
		return x
	})
	return v
}

func cloneFRPSample(v ManagedFRPEvidence) ManagedFRPEvidence {
	v.Fence = copyValue(v.Fence)
	v.Failure = copyDetails(v.Failure)
	v.Reading = copyValue(v.Reading)
	if r := v.Reading; r != nil {
		r.ServiceTraffic = copyValue(r.ServiceTraffic)
		r.MainPID = copyValue(r.MainPID)
		r.Sockets = copyValue(r.Sockets)
		if r.Sockets != nil {
			r.Sockets.Observed = slices.Clone(r.Sockets.Observed)
		}
		r.Registration = copyValue(r.Registration)
		if reg := r.Registration; reg != nil {
			reg.Clients = slices.Clone(reg.Clients)
			reg.Proxies = slices.Clone(reg.Proxies)
			for i := range reg.Proxies {
				reg.Proxies[i].RemotePort = copyValue(reg.Proxies[i].RemotePort)
			}
		}
	}
	return v
}
