package main

import (
	"math"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/evidence"
)

type panelCapacityPoint struct {
	X, Y     float64
	Fraction *float64
	At       time.Time
}
type panelCapacityTrend struct {
	Label       string
	From, Until time.Time
	Samples     int
	Points      []panelCapacityPoint
}

// Project only the verified gauges already present on the selected history
// page. The x axis is receipt time, not an unqualified native wall clock.
// Use independent points, not lines or interpolation across missing samples.
func panelCapacityTrends(samples []controller.CapacityObservation) []panelCapacityTrend {
	var from, until time.Time
	for _, s := range samples {
		if s.ReceivedAt.IsZero() {
			continue
		}
		if from.IsZero() || s.ReceivedAt.Before(from) {
			from = s.ReceivedAt
		}
		if s.ReceivedAt.After(until) {
			until = s.ReceivedAt
		}
	}
	if from.IsZero() {
		return nil
	}
	out := []panelCapacityTrend{
		{Label: "memory_unavailable", From: from, Until: until, Samples: len(samples)},
		{Label: "swap_used", From: from, Until: until, Samples: len(samples)},
	}
	for _, sample := range samples {
		if sample.ReceivedAt.IsZero() {
			continue
		}
		x := 192.0
		if until.After(from) {
			x = 36 + 312*float64(sample.ReceivedAt.Sub(from))/float64(until.Sub(from))
		}
		for i, usage := range []evidence.CapacityUsage{sample.Capacity.MemoryUnavailable, sample.Capacity.SwapUsed} {
			if f := usage.UsedFraction; f != nil && !math.IsNaN(*f) && !math.IsInf(*f, 0) && *f >= 0 && *f <= 1 {
				out[i].Points = append(out[i].Points, panelCapacityPoint{X: x, Y: 112 - 100**f, Fraction: f, At: sample.ReceivedAt})
			}
		}
	}
	return out
}
