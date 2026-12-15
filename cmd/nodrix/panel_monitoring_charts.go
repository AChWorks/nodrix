package main

import (
	"math"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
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

type panelPercentSample struct {
	At       time.Time
	Fraction *float64
}

// The same bounded percentage plot accepts typed gauge and CPU interval
// projections. A receipt position is never a rate denominator.
func panelPercentSeries(label string, samples []panelPercentSample) panelCapacityTrend {
	out := panelCapacityTrend{Label: label, Samples: len(samples)}
	for _, s := range samples {
		if s.At.IsZero() {
			continue
		}
		if out.From.IsZero() || s.At.Before(out.From) {
			out.From = s.At
		}
		if s.At.After(out.Until) {
			out.Until = s.At
		}
	}
	for _, s := range samples {
		if s.At.IsZero() {
			continue
		}
		f := s.Fraction
		if f == nil || math.IsNaN(*f) || math.IsInf(*f, 0) || *f < 0 || *f > 1 {
			continue
		}
		x := 192.0
		if out.Until.After(out.From) {
			x = 36 + 312*float64(s.At.Sub(out.From))/float64(out.Until.Sub(out.From))
		}
		out.Points = append(out.Points, panelCapacityPoint{X: x, Y: 112 - 100**f, Fraction: f, At: s.At})
	}
	return out
}

// Project only the verified gauges already present on the selected history
// page. Use independent points, not interpolation across missing samples.
func panelCapacityTrends(samples []controller.CapacityObservation) []panelCapacityTrend {
	memory, swap := make([]panelPercentSample, 0, len(samples)), make([]panelPercentSample, 0, len(samples))
	for _, s := range samples {
		memory = append(memory, panelPercentSample{s.ReceivedAt, s.Capacity.MemoryUnavailable.UsedFraction})
		swap = append(swap, panelPercentSample{s.ReceivedAt, s.Capacity.SwapUsed.UsedFraction})
	}
	m := panelPercentSeries("memory_unavailable", memory)
	if m.From.IsZero() {
		return nil
	}
	return []panelCapacityTrend{m, panelPercentSeries("swap_used", swap)}
}
