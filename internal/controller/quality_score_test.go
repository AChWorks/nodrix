package controller

import (
	"math"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/protocol"
)

func scoringFixture() QualityReport {
	at := time.Now().UTC()
	end := at.Add(time.Minute)
	r := QualityReport{From: at, Until: end, Comparable: true, Weights: QualityWeights{Speed: 1, Latency: 1, Stability: 2}}
	for i, id := range []string{"one", "two"} {
		a := protocol.ProbeDependency{Node: "src", Resource: id, Fence: 2}
		b := protocol.ProbeDependency{Node: "dest", Resource: id, Fence: 2}
		f := []float64{1, .5}[i]
		speed, rtt := []float64{100, 200}[i], []float64{50, 100}[i]
		r.Connections = append(r.Connections, QualityStability{Kind: "group", ID: id, Checks: []QualityCheck{{
			Check: ConnectionCheck{Node: "src"}, Provider: "agent", AlternateSHA256: "same", HistoryAvailable: true, First: &at, Last: &end, MaxGap: time.Minute,
			SuccessFraction: &f, deps: []protocol.ProbeDependency{b, a},
		}}})
		r.Measurements = append(r.Measurements, QualityComparison{
			RunID: id, Sender: "src", Receiver: "dest", ReceivedAt: &at, GoodputBPS: &speed, RTTMS: &rtt,
			BestSpeed: i == 1, BestLatency: i == 0, Group: 1, deps: []protocol.ProbeDependency{a, b},
		})
	}
	return r
}

func TestQualityWeighted(t *testing.T) {
	r := scoringFixture()
	r.score()
	a, b := r.Measurements[0], r.Measurements[1]
	if !a.BestScore || b.BestScore || a.Score == nil || b.Score == nil || *a.Score != 87.5 || *b.Score != 62.5 || a.ConnectionID != "one" || !r.Connections[0].Checks[0].BestStability {
		t.Fatal(a, b)
	}
	r = scoringFixture()
	r.Weights = QualityWeights{Speed: math.MaxFloat64, Latency: math.MaxFloat64}
	r.Connections = nil
	r.score()
	for _, m := range r.Measurements {
		if !m.BestScore || m.Score == nil || *m.Score != 75 {
			t.Fatal(m)
		}
	}
}

func TestQualityNoSilentSubstitution(t *testing.T) {
	for k, change := range map[string]func(*QualityReport){
		"reverse":  func(r *QualityReport) { r.Measurements[0].Sender = "dest" },
		"unbound":  func(r *QualityReport) { r.Measurements[0].deps = nil },
		"fence":    func(r *QualityReport) { r.Measurements[0].deps[1].Fence++ },
		"gap":      func(r *QualityReport) { r.Connections[1].Checks[0].Gaps++ },
		"provider": func(r *QualityReport) { r.Connections[1].Checks[0].Provider = "other" },
		"duplicate": func(r *QualityReport) {
			r.Connections[0].Checks = append(r.Connections[0].Checks, r.Connections[0].Checks[0])
		},
		"unknown":  func(r *QualityReport) { r.Connections[1].Checks[0].Unknown++ },
		"settings": func(r *QualityReport) { r.Measurements[0].BestLatency = false },
		"no_rtt":   func(r *QualityReport) { r.Measurements[1].RTTMS = nil },
		"empty":    func(r *QualityReport) { r.Weights = QualityWeights{} },
		"short":    func(r *QualityReport) { r.From = r.From.Add(-time.Hour) },
	} {
		r := scoringFixture()
		change(&r)
		r.score()
		for _, m := range r.Measurements {
			if m.Score != nil || m.BestScore {
				t.Fatal(k, m)
			}
		}
	}
}
