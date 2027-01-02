package main

import (
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
)

type overviewIranCounts struct {
	Observed, Review, Unknown, Total int
}

// The unit is a node address. Service ingress on the same IP is a separate
// subject, including when UDP ingress has only a host Ping.
func nodeAddressTarget(t controller.AutomaticTarget) bool {
	return t.Node != "" && t.Service == "" && t.Method == "ping"
}

func (v panelPage) OverviewIranCounts() overviewIranCounts {
	var out overviewIranCounts
	if v.Human || v.Offline || v.Ops == nil || v.Ops.Automatic == nil {
		return out
	}
	for i, t := range v.Ops.Automatic.Targets {
		if !nodeAddressTarget(t) {
			continue
		}
		out.Total++
		switch targetColumn(v.Lang, i, t).Iran.Class {
		case "observed":
			out.Observed++
		case "issue", "mixed":
			out.Review++
		default:
			out.Unknown++
		}
	}
	return out
}

type overviewCheckGroup struct {
	Board, Method string
	Latest        time.Time
	Columns       []checkColumn
	Iran, Other   map[string]int
}

func (g overviewCheckGroup) States() []string { return regionalStates }

// Group by subject before paging. Keep the original index so that selecting
// a target opens the exact associated report, including on a shared address.
func (v panelPage) OverviewChecks() []overviewCheckGroup {
	if v.Human || v.Offline || v.Ops == nil || v.Ops.Automatic == nil {
		return nil
	}
	groups := []overviewCheckGroup{{Board: "fleet"}, {Board: "services"}}
	for i := range groups {
		groups[i].Iran, groups[i].Other = make(map[string]int), make(map[string]int)
	}
	for i, t := range v.Ops.Automatic.Targets {
		group := &groups[0]
		if t.Service != "" {
			group = &groups[1]
		} else if !nodeAddressTarget(t) {
			continue
		}
		method := "Ping"
		if t.Method == "tcp" {
			method = "TCP"
		}
		if group.Method == "" {
			group.Method = method
		} else if group.Method != method {
			group.Method = "TCP / Ping"
		}
		col := targetColumn(v.Lang, i, t)
		group.Columns = append(group.Columns, col)
		group.Iran[col.Iran.Class]++
		group.Other[col.Other.Class]++
		if t.Report != nil && t.Report.CompletedAt.After(group.Latest) {
			group.Latest = t.Report.CompletedAt
		}
	}
	return groups
}

func (v panelPage) OverviewCheckPlaces() map[string]panelNodePlace {
	if v.Human || v.Offline || v.Ops == nil || v.Ops.MonitoringOverview == nil || v.Ops.Automatic == nil || len(v.Ops.Automatic.Targets) == 0 {
		return nil
	}
	places := make(map[string]panelNodePlace)
	for _, node := range v.Ops.MonitoringOverview.Fleet.Nodes.Items {
		places[node.Node] = v.NodePlace(node)
	}
	return places
}
