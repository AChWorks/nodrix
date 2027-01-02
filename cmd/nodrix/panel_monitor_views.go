package main

import (
	"cmp"
	"html/template"
	"maps"
	"net/url"
	"slices"
	"strings"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/protocol"
)

func registerMonitorTemplates(funcs template.FuncMap) {
	funcs["monitorTraffic"] = monitorTraffic
	funcs["monitorTargets"] = monitorTargets
	funcs["monitorBands"] = func(columns []checkColumn) [][]checkColumn {
		return slices.Collect(slices.Chunk(columns, 6))
	}
	funcs["monitorView"] = monitorView
	funcs["monitorNodeRatesURL"] = monitorNodeRatesURL
	funcs["monitorQualityGroups"] = monitorQualityGroups
	funcs["monitorHistory"] = monitorHistory
}

// The page IDs remain the route owners, including exact reads and forms.
func monitorView(page panelPage) string {
	switch page.Page {
	case "probe_detail", "probe_definition_form", "probe_definition", "probe_definitions", "reachability":
		return "probes"
	case "path_runs", "path_detail", "path_new":
		if page.Ops != nil && page.Ops.Form["path_tab"] == "schedules" {
			return "schedules"
		}
		return "paths"
	case "monitoring_collection":
		return "collection"
	case "diagnosis":
		return "connections"
	}
	if page.Ops != nil && page.Ops.MonitoringCatalog != nil {
		return page.Ops.MonitoringCatalog.View
	}
	return "nodes"
}

func monitorNodeRatesURL(page panelPage, node string) string {
	if page.Human && (page.HumanView == nil || page.HumanView.Selected == nil ||
		!page.HumanView.Selected.Allows("history", node, protocol.TelemetryNodeResource, "")) {
		return ""
	}
	return monitoringResourceURL(page.Human, node, protocol.TelemetryNodeResource)
}

type monitorHistoryMetric struct {
	controller.FleetMetric
	Peak, Average *float64
}

type monitorHistoryChart struct {
	Metrics []monitorHistoryMetric
	Total   int
}

// Current readings and the mean of available minute samples have different
// coverage. Neither a missing minute nor an unavailable node counts as zero.
func monitorHistory(f *controller.MonitoringFleetPage, node string) monitorHistoryChart {
	c := monitorHistoryChart{Total: len(f.Nodes.Items)}
	if node != "" {
		if !slices.ContainsFunc(f.Nodes.Items, func(n protocol.NodeInventory) bool { return n.Node == node }) {
			return monitorHistoryChart{}
		}
		c.Total = 1
	}
	for _, m := range f.MetricsFor(node) {
		metric := monitorHistoryMetric{FleetMetric: m}
		if len(m.Points) > 0 {
			peak, sum := m.Points[0].Mean, 0.0
			for _, p := range m.Points {
				peak = max(p.Mean, peak)
				sum += p.Mean
			}
			avg := sum / float64(len(m.Points))
			metric.Peak, metric.Average = &peak, &avg
		}
		c.Metrics = append(c.Metrics, metric)
	}
	return c
}

type monitorRate struct {
	Node           protocol.NodeInventory
	BytesPerSecond float64
}

func (r monitorRate) Label() string { return panelMonitoringBitrate(&r.BytesPerSecond) }

type monitorTrafficSummary struct {
	Top []monitorRate
	Max float64
}

// Both counters must be present. This compares each node's local traffic,
// never the delivered bytes on a connection or a billable fleet-wide sum.
func monitorTraffic(f *controller.MonitoringFleetPage) monitorTrafficSummary {
	var result monitorTrafficSummary
	for _, node := range f.Nodes.Items {
		r := f.NodeRates[node.Node]
		if r == nil || r.Down == nil || r.Up == nil || !node.Enrolled || node.Revoked {
			continue
		}
		total := *r.Down + *r.Up
		result.Top = append(result.Top, monitorRate{node, total})
		result.Max = max(result.Max, total)
	}
	slices.SortStableFunc(result.Top, func(a, b monitorRate) int { return cmp.Compare(b.BytesPerSecond, a.BytesPerSecond) })
	result.Top = result.Top[:min(len(result.Top), 6)]
	return result
}

// Keep each automatic target association intact. A pending observation
// must never replace the timestamp or regional result of the last receipt.
type monitorTargetSet struct {
	Rows                       []controller.AutomaticTarget
	Ping, TCP, Missing, Review int
}

// Keep overview and monitoring signals identical, including pending and
// stale reports. The index is relative to each view's filtered table.
func targetColumn(lang string, i int, t controller.AutomaticTarget) checkColumn {
	name := t.Node
	if t.Service != "" {
		name = t.Service + " · " + t.Endpoint
	}
	var ir, other string
	if r := t.Report; r != nil && !r.CompletedAt.IsZero() {
		switch r.Freshness {
		case "recent":
			ir, other = r.Iran, r.Other
		case "stale":
			// A region with no observation has no old reading either.
			if r.Iran != "" && r.Iran != "unmeasured" {
				ir = "stale"
			}
			if r.Other != "" && r.Other != "unmeasured" {
				other = "stale"
			}
		}
	}
	return checkColumn{i, name, t.Address, overviewSignal(lang, ir), overviewSignal(lang, other)}
}

func (set monitorTargetSet) Columns(lang string) []checkColumn {
	columns := make([]checkColumn, len(set.Rows))
	for i, t := range set.Rows {
		columns[i] = targetColumn(lang, i, t)
	}
	return columns
}

func monitorTargets(ops *panelOperations) monitorTargetSet {
	var set monitorTargetSet
	if ops.Automatic == nil {
		return set
	}
	method := ops.MonitoringCatalog.Method
	search := strings.ToLower(strings.TrimSpace(ops.Query.Search))
	for _, t := range ops.Automatic.Targets {
		if method != "" && t.Method != method {
			continue
		}
		if search != "" && !strings.Contains(strings.ToLower(strings.Join([]string{t.Node, t.Service, t.Endpoint, t.Method, externalTarget(t.Address, t.Port)}, " ")), search) {
			continue
		}
		if t.Method == "ping" {
			set.Ping++
		} else if t.Method == "tcp" {
			set.TCP++
		}
		if t.Report == nil || t.Report.Freshness != "recent" || t.Report.CompletedAt.IsZero() {
			set.Missing++
		} else if t.Report.Iran != "observed" || t.Report.Other != "observed" || t.Report.State != "complete" {
			set.Review++
		}
		set.Rows = append(set.Rows, t)
	}
	return set
}

// Build links from the incoming selection, before relative time windows are
// resolved. Moving between reports keeps exact IDs, weights and paging.
func (x *panelQuality) URL(human bool, tab, engine string) string {
	var v url.Values
	if x != nil {
		v = maps.Clone(x.selection)
	}
	if v == nil {
		v = make(url.Values)
	}
	v.Set("view", "quality")
	v.Del("tab")
	v.Del("engine")
	if tab != "" {
		v.Set("tab", tab)
	}
	if engine != "" {
		v.Set("engine", engine)
	}
	return monitoringBase(human) + "?" + v.Encode()
}

// Only change the report interval. Do not turn a rolling window into the
// absolute timestamps of a previous read or alter an explicit selection.
func (x *panelQuality) WindowURL(human bool, window string) string {
	v := maps.Clone(x.selection)
	if v == nil {
		v = make(url.Values)
	}
	v.Set("view", "quality")
	v.Set("tab", "measurements")
	v.Set("history_window", window)
	v.Del("from")
	v.Del("until")
	v.Del("engine")
	return monitoringBase(human) + "?" + v.Encode()
}

type monitorStability struct {
	Connections                     []controller.QualityStability
	Engines                         []string
	Passed, Attempts                int64
	Ratio                           *float64
	CurrentIssues, Missing, Visible int
}

// The summary represents checks with a current signal and permitted
// history. Unknown attempts are excluded just as in QualityCheck.
// Avoid double counting shared probe identities within the selection.
func (x *panelQuality) Stability() monitorStability {
	var v monitorStability
	if x.Report == nil {
		return v
	}
	seen := map[[3]string]bool{}
	for _, c := range x.Report.Connections {
		for _, e := range c.Engines {
			if !slices.Contains(v.Engines, e) {
				v.Engines = append(v.Engines, e)
			}
		}
		if x.Engine != "" && !slices.Contains(c.Engines, x.Engine) {
			continue
		}
		v.Connections = append(v.Connections, c)
		for _, check := range c.Checks {
			id := [3]string{check.Check.Node, check.Check.ID, check.Revision}
			if seen[id] {
				continue
			}
			seen[id] = true
			v.Visible++
			switch check.Signal() {
			case "issue", "unconfirmed":
				v.CurrentIssues++
			case "observed":
			default:
				v.Missing++
				continue
			}
			if !check.HistoryAvailable {
				continue
			}
			v.Passed += check.Success
			v.Attempts += check.Success + check.Failed + check.Unanswered
		}
	}
	if v.Attempts > 0 {
		f := float64(v.Passed) / float64(v.Attempts)
		v.Ratio = &f
	}
	return v
}

// Report a difference only for an actual pair of comparable captures.
func (g monitorQualityGroup) Difference() *float64 {
	if len(g.Rows) != 2 {
		return nil
	}
	a, b := *g.Rows[0].GoodputBPS, *g.Rows[1].GoodputBPS
	diff := max(a, b) - min(a, b)
	return &diff
}

type monitorQualityGroup struct {
	Number int
	Rows   []controller.QualityComparison
	Peak   float64
}

// Use only groups established by the native comparator after explicit
// operator attestation. No client-side re-pairing by similar labels.
func monitorQualityGroups(report *controller.QualityReport) []monitorQualityGroup {
	var groups []monitorQualityGroup
	if report == nil || !report.Comparable {
		return nil
	}
	index := map[int]int{}
	for _, m := range report.Measurements {
		if m.Group <= 0 || m.GoodputBPS == nil {
			continue
		}
		i, ok := index[m.Group]
		if !ok {
			i = len(groups)
			index[m.Group] = i
			groups = append(groups, monitorQualityGroup{Number: m.Group})
		}
		g := &groups[i]
		g.Peak = max(g.Peak, *m.GoodputBPS)
		g.Rows = append(g.Rows, m)
	}
	return slices.DeleteFunc(groups, func(g monitorQualityGroup) bool { return len(g.Rows) < 2 })
}

type monitorEngineCoverage struct {
	Counts map[string]int
	Total  int
}

func (x *panelQuality) Coverage() monitorEngineCoverage {
	summary := monitorEngineCoverage{Counts: map[string]int{}}
	if x.Report == nil {
		return summary
	}
	engines := map[[2]string][]string{}
	for _, c := range x.Report.Connections {
		k := [2]string{c.Kind, c.ID}
		for _, e := range c.Engines {
			if !slices.Contains(engines[k], e) {
				engines[k] = append(engines[k], e)
			}
			summary.Counts[e] = 0
		}
	}
	for _, m := range x.Report.Measurements {
		if m.GoodputBPS == nil || m.ReceivedAt == nil || m.State == "duplicate_receiver_capture" {
			continue
		}
		summary.Total++
		for _, e := range engines[[2]string{m.ConnectionKind, m.ConnectionID}] {
			summary.Counts[e]++
		}
	}
	return summary
}
