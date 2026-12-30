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
			Check: ConnectionCheck{Kind: "http", Layer: "application", Node: "src", State: "delivery_reply"}, Provider: "agent", AlternateSHA256: "same", HistoryAvailable: true, First: &at, Last: &end, MaxGap: time.Minute,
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

func TestQualityScopeChangeKeepsHistory(t *testing.T) {
	for _, reason := range []string{"contact_unverified", "configuration_unqualified", "dependency_changed", "stale", "paused"} {
		r := scoringFixture()
		c := &r.Connections[0].Checks[0]
		c.Check = ConnectionCheck{Node: "src", State: "delivery_unknown", Reason: reason}
		r.score()
		for _, m := range r.Measurements {
			if m.Score != nil || m.Stability != nil {
				t.Fatal(reason, m)
			}
		}
		for _, v := range r.Connections {
			if x := v.Checks[0]; x.SuccessFraction == nil || x.BestStability || x.Group != 0 {
				t.Fatal(reason, x)
			}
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

func TestQualityInitiator(t *testing.T) {
	for _, role := range []string{"sender", "receiver"} {
		r := scoringFixture()
		for i := range r.Measurements {
			m := &r.Measurements[i]
			m.Service = &protocol.PathService{ConnectorRole: role, Entry: "192.0.2.1:9000"}
			c := &r.Connections[i]
			c.Checks[0].Check.Target = m.Service.Entry
			reverse := c.Checks[0]
			reverse.Check.Node = "dest"
			fraction := 0.25
			reverse.SuccessFraction = &fraction
			c.Checks = append(c.Checks, reverse)
		}
		r.score()
		first := r.Measurements[0]
		want := 1.0
		if role == "receiver" {
			want = .25
		}
		if first.Sender != "src" || first.Stability == nil || *first.Stability != want || first.Score == nil {
			t.Fatal(first)
		}
	}
}

func TestQualitySingleServiceAssociation(t *testing.T) {
	for _, state := range []string{"single_sample", "comparison_context_unasserted"} {
		r := scoringFixture()
		r.Comparable = state == "single_sample"
		r.Measurements = r.Measurements[:1]
		m := &r.Measurements[0]
		m.State, m.Group, m.BestSpeed = state, 0, false
		m.Sender, m.Receiver = m.Receiver, m.Sender
		m.Service = &protocol.PathService{ConnectorRole: "receiver", Entry: "192.0.2.1:7655"}
		r.Connections[0].Checks[0].Check.Target = m.Service.Entry
		r.score()
		if m.ConnectionID != "one" || m.Score != nil || m.Stability != nil || m.Group != 0 || m.BestScore || (!r.Comparable && r.Connections[0].Checks[0].Group != 0) {
			t.Fatal(state, m)
		}
		m.ConnectionID, m.ConnectionKind = "", ""
		m.Service.Entry = "192.0.2.1:7831"
		r.score()
		if m.ConnectionID != "" {
			t.Fatal("wrong entry", m)
		}
	}
}

func TestQualityLatestDirections(t *testing.T) {
	at := time.Now()
	old := at.Add(-time.Minute)
	rate := 100.0
	m := QualityComparison{ConnectionID: "one", ConnectionKind: "workflow", Sender: "a", Receiver: "b", Protocol: "tcp", GoodputBPS: &rate, ReceivedAt: &old, RunID: "old"}
	r := QualityReport{Measurements: []QualityComparison{m}}
	m.RunID, m.ReceivedAt = "new", &at
	r.Measurements = append(r.Measurements, m)
	m.RunID, m.Sender, m.Receiver = "reverse", "b", "a"
	r.Measurements = append(r.Measurements, m)
	m.RunID, m.ConnectionID = "other", "two"
	r.Measurements = append(r.Measurements, m)
	got := r.LatestFor("workflow", "one")
	if len(got) != 2 || got[0].RunID != "new" || got[1].RunID != "reverse" || len(r.LatestFor("group", "one")) != 0 {
		t.Fatal(got)
	}
}

func TestQualityTCPServiceAssociation(t *testing.T) {
	for _, kind := range []string{"http", "https", "tcp", "tls", "dns", "udp_echo", "icmp"} {
		r := scoringFixture()
		m := &r.Measurements[0]
		m.Service = &protocol.PathService{ConnectorRole: "sender", Entry: "10.0.0.1:8888"}
		c := &r.Connections[0].Checks[0].Check
		c.Kind, c.Target = kind, m.Service.Entry
		if kind == "tcp" || kind == "tls" {
			c.Layer = "endpoint"
		}
		r.score()
		want := kind == "http" || kind == "https" || kind == "tcp" || kind == "tls"
		if (m.ConnectionID != "") != want || (!want && m.Stability != nil) {
			t.Fatal(kind, m)
		}
	}
}
