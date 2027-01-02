package main

import (
	"cmp"
	"slices"
	"strings"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
)

// Each destination retains its method, region and recorded observations.
// Never attribute a service's host ping to a node on the same address.
type regionalReading struct {
	regionCell
	CompletedAt               time.Time
	Address, Method, Endpoint string
	Latencies                 []float64
}

type regionalCell struct {
	Items []regionalReading
	Rank  int
}

type regionalRow struct{ Iran, Other regionalCell }
type regionalTable map[string]regionalRow

var regionalStates = []string{"observed", "mixed", "issue", "unconfirmed", "stale", "unmeasured"}

func (v panelPage) RegionalOptions() []inventorySortOption {
	var options []inventorySortOption
	for _, region := range []string{"iran", "other"} {
		for _, state := range regionalStates {
			options = append(options, inventorySortOption{region + "-" + state, panelText(v.Lang, "external_"+region) + " · " + overviewSignal(v.Lang, state).Label})
		}
	}
	return options
}

func (c regionalCell) States() string {
	if len(c.Items) == 0 {
		return "unmeasured"
	}
	var states []string
	for _, r := range c.Items {
		if !slices.Contains(states, r.Class) {
			states = append(states, r.Class)
		}
	}
	return strings.Join(states, " ")
}

func (row regionalRow) Matches(filter string) bool {
	region, state, _ := strings.Cut(filter, "-")
	c := row.Iran
	if region == "other" {
		c = row.Other
	}
	if len(c.Items) == 0 {
		return state == "unmeasured"
	}
	return slices.ContainsFunc(c.Items, func(r regionalReading) bool { return r.Class == state })
}

// Use the Controller's clock assessment. An invalid or unfinished report
// remains inspectable, but cannot displace the last known completion.
func assessedCompletion(r *controller.ExternalReport) time.Time {
	if r == nil || r.Freshness != "recent" && r.Freshness != "stale" {
		return time.Time{}
	}
	return r.CompletedAt
}

func reading(t controller.AutomaticTarget, signal regionCell, iran bool) regionalReading {
	r := regionalReading{regionCell: signal, Address: externalTarget(t.Address, t.Port), Method: t.Method, Endpoint: t.Endpoint}
	r.CompletedAt = assessedCompletion(t.Report)
	if signal.Class == "observed" && t.Report != nil {
		for _, o := range t.Report.Observations {
			if (o.Location.Country == "ir") == iran && o.Outcome == "observed" && o.LatencyMS != nil {
				r.Latencies = append(r.Latencies, *o.LatencyMS)
			}
		}
		slices.Sort(r.Latencies)
	}
	return r
}

func compareReading(a, b regionalReading) int {
	if a.Class != b.Class {
		return cmp.Compare(slices.Index(regionalStates, a.Class), slices.Index(regionalStates, b.Class))
	}
	if (len(a.Latencies) == 0) != (len(b.Latencies) == 0) {
		return cmp.Compare(len(b.Latencies), len(a.Latencies))
	}
	return slices.Compare(a.Latencies, b.Latencies)
}

// Use identical ordinal values for browser sorting and native pagination.
// Compare all readings, independent of IP, locale, and rounded display text.
// Missing destinations and unmeasured targets have the same final rank (0).
func (table regionalTable) rank(iran bool) {
	type key struct {
		id       string
		readings []regionalReading
	}
	var keys []key
	for id, row := range table {
		cell := row.Iran
		if !iran {
			cell = row.Other
		}
		readings := slices.Clone(cell.Items)
		slices.SortFunc(readings, compareReading)
		if len(readings) > 0 && readings[0].Class != "unmeasured" {
			keys = append(keys, key{id, readings})
		}
	}
	compare := func(a, b key) int { return slices.CompareFunc(a.readings, b.readings, compareReading) }
	slices.SortFunc(keys, compare)
	rank := -len(keys)
	for i, k := range keys {
		if i > 0 && compare(keys[i-1], k) != 0 {
			rank++
		}
		row := table[k.id]
		if iran {
			row.Iran.Rank = rank
		} else {
			row.Other.Rank = rank
		}
		table[k.id] = row
	}
}

func (v panelPage) regionalRows(services bool) regionalTable {
	if v.Human || v.Offline || v.Ops == nil || v.Ops.Automatic == nil || v.InventoryView() == "paths" {
		return nil
	}
	rows := make(regionalTable)
	for i, t := range v.Ops.Automatic.Targets {
		id := t.Node
		if services {
			id = t.Service
		} else if t.Service != "" || t.Method != "ping" {
			continue
		}
		if id == "" {
			continue
		}
		col := targetColumn(v.Lang, i, t)
		row := rows[id]
		row.Iran.Items = append(row.Iran.Items, reading(t, col.Iran, true))
		row.Other.Items = append(row.Other.Items, reading(t, col.Other, false))
		rows[id] = row
	}
	rows.rank(true)
	rows.rank(false)
	return rows
}

func (v panelPage) NodePings() regionalTable      { return v.regionalRows(false) }
func (v panelPage) ServiceSignals() regionalTable { return v.regionalRows(true) }
