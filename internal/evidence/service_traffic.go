package evidence

import (
	"time"

	"github.com/AChWorks/nodrix/internal/engine"
)

// ServiceTrafficDelta qualifies the counter clock and systemd invocation.
// Callers separately establish identical node, resource, epoch, intent,
// acquisition series and ordering. Receipt time is not a rate denominator.
func ServiceTrafficDelta(previous, current *engine.ServiceTraffic) (ingress, egress uint64, elapsed time.Duration, ok bool) {
	if previous == nil || current == nil || !previous.Valid() || !current.Valid() ||
		current.InvocationID != previous.InvocationID || current.MonotonicNS <= previous.MonotonicNS ||
		current.IngressBytes < previous.IngressBytes || current.EgressBytes < previous.EgressBytes {
		return 0, 0, 0, false
	}
	return current.IngressBytes - previous.IngressBytes, current.EgressBytes - previous.EgressBytes, time.Duration(current.MonotonicNS - previous.MonotonicNS), true
}
