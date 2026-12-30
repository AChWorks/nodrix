package controller

import (
	"slices"
	"strings"
	"time"

	"github.com/AChWorks/nodrix/internal/protocol"
)

// Only compare checks with matching observation contracts and evidence
// covering the window. The operator separately attests equivalent purpose.
func (r *QualityReport) stabilityGroups() {
	type key struct{ provider, source, peer, digest string }
	groups := map[key][]*QualityCheck{}
	var order []key
	distinct := map[key]bool{}
	first := map[key][2]string{}
	for _, c := range r.Connections {
		for i := range c.Checks {
			v := &c.Checks[i]
			// projectCheck admits these states only after current authority,
			// exact dependency, definition and freshness checks. Keep all
			// historical samples visible when the current scope no longer qualifies.
			switch checkSignal(v.Check) {
			case "observed", "issue", "unconfirmed":
			default:
				continue
			}
			if !v.HistoryAvailable || v.SuccessFraction == nil || v.Unknown != 0 || v.Gaps != 0 || v.Discontinuities != 0 || v.AlternateSHA256 == "" || v.First == nil || v.Last == nil ||
				!v.Last.After(*v.First) || v.First.Sub(r.From) > v.MaxGap || r.Until.Sub(*v.Last) > v.MaxGap {
				continue
			}
			peer := qualityPeer(v.deps, v.Check.Node)
			if peer == "" {
				continue
			}
			k := key{v.Provider, v.Check.Node, peer, v.AlternateSHA256}
			if _, ok := groups[k]; !ok {
				order = append(order, k)
				first[k] = [2]string{c.Kind, c.ID}
			} else if first[k] != [2]string{c.Kind, c.ID} {
				distinct[k] = true
			}
			groups[k] = append(groups[k], v)
		}
	}
	n := 0
	for _, k := range order {
		group := groups[k]
		if !distinct[k] {
			continue
		}
		n++
		var top float64
		for _, c := range group {
			top = max(top, *c.SuccessFraction)
		}
		for _, c := range group {
			c.Group = n
			c.BestStability = *c.SuccessFraction == top
		}
	}
}

func qualityPeer(deps []protocol.ProbeDependency, source string) string {
	var peer string
	origin := false
	for _, d := range deps {
		if d.Node == source {
			origin = true
			continue
		}
		if peer != "" && peer != d.Node {
			return ""
		}
		peer = d.Node
	}
	if !origin {
		return ""
	}
	return peer
}

func dependencyKey(deps []protocol.ProbeDependency) string {
	keys := make([]string, 0, len(deps))
	for _, d := range deps {
		keys = append(keys, d.Key())
	}
	slices.Sort(keys)
	return protocol.Digest([]byte(strings.Join(keys, "")))
}

type qualityMatch struct {
	sel   *QualityStability
	check *QualityCheck
}
type qualityKey struct{ source, peer, digest string }
type qualityLinks map[qualityKey][]qualityMatch

func indexQuality(connections []QualityStability) qualityLinks {
	links := qualityLinks{}
	for i := range connections {
		c := &connections[i]
		for j := range c.Checks {
			v := &c.Checks[j]
			if peer := qualityPeer(v.deps, v.Check.Node); peer != "" {
				k := qualityKey{v.Check.Node, peer, dependencyKey(v.deps)}
				links[k] = append(links[k], qualityMatch{c, v})
			}
		}
	}
	return links
}

func (links qualityLinks) unique(m *QualityComparison) qualityMatch {
	source, peer := m.Sender, m.Receiver
	if m.Service != nil && m.Service.ConnectorRole == "receiver" {
		source, peer = peer, source
	}
	matches := links[qualityKey{source, peer, dependencyKey(m.deps)}]
	if m.Service == nil {
		if len(matches) == 1 {
			return matches[0]
		}
		return qualityMatch{}
	}
	// PathService connects over TCP. A UDP or DNS observation on the
	// same port is not evidence about this entry. Prefer application
	// evidence, falling back to a TCP endpoint only for exact attribution.
	var application, endpoint qualityMatch
	var endpointCount int
	for _, v := range matches {
		c := v.check.Check
		if c.Target != m.Service.Entry {
			continue
		}
		switch {
		case c.Layer == "application" && (c.Kind == "http" || c.Kind == "https"):
			if application.check != nil {
				return qualityMatch{}
			}
			application = v
		case c.Layer == "endpoint" && (c.Kind == "tcp" || c.Kind == "tls"):
			endpointCount++
			endpoint = v
		}
	}
	if application.check != nil {
		return application
	}
	if endpointCount == 1 {
		return endpoint
	}
	return qualityMatch{}
}

// Join only an unambiguous, versioned dependency set with the same
// initiator and peer. Neither matching IPs nor the plan name imply a route.
func (r *QualityReport) score() {
	if r.Comparable {
		r.stabilityGroups()
	}
	links := indexQuality(r.Connections)
	groups := map[[2]int][]*QualityComparison{}
	stability := map[*QualityComparison]int{}
	for i := range r.Measurements {
		m := &r.Measurements[i]
		// A single verified run can identify its connection without
		// authorizing a comparison. Keep invalid captures out of the join.
		if m.Group == 0 && (m.GoodputBPS == nil || (m.State != "single_sample" && m.State != "comparison_context_unasserted")) {
			continue
		}
		if m.Group != 0 {
			bucket := [2]int{m.Group, 0}
			if r.Weights.Latency > 0 {
				bucket[1] = m.LatencyGroup
			}
			groups[bucket] = append(groups[bucket], m)
		}
		v := links.unique(m)
		if v.check == nil {
			continue
		}
		m.ConnectionKind, m.ConnectionID = v.sel.Kind, v.sel.ID
		if m.Group != 0 && v.check.Group != 0 && m.ReceivedAt != nil && withinCoverage(*m.ReceivedAt, v.check) {
			m.Stability = v.check.SuccessFraction
			stability[m] = v.check.Group
		}
	}
	for _, g := range groups {
		r.Weights.apply(g, stability)
	}
}
func withinCoverage(received time.Time, c *QualityCheck) bool {
	return c.First != nil && c.Last != nil && c.First.Sub(received) <= c.MaxGap && received.Sub(*c.Last) <= c.MaxGap
}

// Weights are relative. Scale before summing so a large finite weight
// cannot overflow. Never silently discard a metric for a sparse row.
func (w QualityWeights) apply(group []*QualityComparison, stability map[*QualityComparison]int) {
	scale := max(w.Speed, w.Latency, w.Stability)
	if scale == 0 || len(group) < 2 {
		return
	}
	var fastest, lowest float64
	for _, m := range group {
		if m.GoodputBPS != nil {
			fastest = max(fastest, *m.GoodputBPS)
		}
		if m.BestLatency && m.RTTMS != nil {
			lowest = *m.RTTMS
		}
	}
	if (w.Speed > 0 && fastest <= 0) || (w.Latency > 0 && lowest <= 0) {
		return
	}
	speed, latency, success := w.Speed/scale, w.Latency/scale, w.Stability/scale
	var eligible []*QualityComparison
	var checkGroup int
	for _, m := range group {
		if w.Speed > 0 && m.GoodputBPS == nil || w.Latency > 0 && (m.RTTMS == nil || *m.RTTMS <= 0) {
			continue
		}
		if w.Stability > 0 {
			if m.Stability == nil || stability[m] == 0 {
				continue
			}
			if checkGroup != 0 && checkGroup != stability[m] {
				return
			}
			checkGroup = stability[m]
		}
		eligible = append(eligible, m)
	}
	if len(eligible) < 2 {
		return
	}
	var best float64
	for _, m := range eligible {
		var sum float64
		if speed > 0 {
			sum += speed * (*m.GoodputBPS / fastest)
		}
		if latency > 0 {
			sum += latency * (lowest / *m.RTTMS)
		}
		if success > 0 {
			sum += success * *m.Stability
		}
		score := 100 * (sum / (speed + latency + success))
		m.Score = &score
		best = max(best, score)
	}
	for _, m := range eligible {
		m.BestScore = *m.Score == best
	}
}
