package main

import (
	"net/http"
	"slices"
	"strings"

	"github.com/AChWorks/nodrix/internal/controller"
)

func (v panelPage) TunnelEngines(c controller.ConnectionSummary) []string {
	var labels []string
	for _, engine := range c.Engines {
		found := false
		for _, m := range c.NativeEvidence {
			prefix, _, _ := strings.Cut(m.Resource, ":")
			if prefix != engine || m.Mode == "" {
				continue
			}
			label := nativeEngineModeLabel(engine, m.Mode)
			if !slices.Contains(labels, label) {
				labels = append(labels, label)
			}
			found = true
		}
		if !found {
			labels = append(labels, nativeEngineLabel(engine))
		}
	}
	return labels
}

// A path may have multiple independent readers. Show them separately
// and never add measurements from opposite ends of the same path.
func (v panelPage) TunnelRates(c controller.ConnectionSummary) []controller.ConnectionListTraffic {
	var rates []controller.ConnectionListTraffic
	for _, row := range c.Traffic {
		if row.State == "observed" && (row.Ingress != nil || row.Egress != nil) {
			rates = append(rates, row)
		}
	}
	return rates
}

func (v panelPage) TunnelDelivery(c controller.ConnectionSummary) string {
	if c.Health == nil || c.Health.Application == "" {
		return "unknown"
	}
	return c.Health.Application
}

func (v panelPage) TunnelGroups() [][]controller.ConnectionSummary {
	if v.Inventory == nil || v.Inventory.Sort == "" {
		return connectionPairGroups(v.Ops.Connections)
	}
	// Grouping nonadjacent peers must not reorder an explicit global sort.
	var groups [][]controller.ConnectionSummary
	for i := range v.Ops.Connections {
		groups = append(groups, v.Ops.Connections[i:i+1])
	}
	return groups
}

func (v panelPage) matchesTunnel(c controller.ConnectionSummary, search, filter string) bool {
	switch {
	case filter == "":
	case filter == "ready" || filter == "attention":
		ready := len(c.NativeEvidence) > 0 && !c.Retired && len(c.NativeEvidence) == c.Members
		for _, m := range c.NativeEvidence {
			if m.State != "local_ready" {
				ready = false
			}
		}
		if (filter == "ready") != ready {
			return false
		}
	case strings.HasPrefix(filter, "engine-"):
		if !slices.Contains(c.Engines, strings.TrimPrefix(filter, "engine-")) {
			return false
		}
	default:
		if v.TunnelDelivery(c) != filter {
			return false
		}
	}
	if search == "" {
		return true
	}
	contains := func(s string) bool { return strings.Contains(strings.ToLower(s), search) }
	if contains(c.Name) || contains(c.ID) || contains(strings.Join(v.TunnelEngines(c), " ")) {
		return true
	}
	for _, id := range c.Nodes {
		n := v.InventoryNode(id)
		if contains(id) || contains(panelNodeName(n)) || contains(panelNodeLocation(n)) ||
			n.Metadata != nil && knownPanelCountry(n.Metadata.Labels).Matches(search) {
			return true
		}
	}
	return false
}

type inventoryEngine struct {
	Name  string
	Count int
}

// One connection can use several engines. Count it once per engine in the
// selected state, node and search scope before applying the evidence filter.
func (v *panelPage) summarizeEngines(rows []controller.ConnectionSummary) {
	v.Inventory.Engines = nil
	counts := make(map[string]int)
	for _, c := range rows {
		for i, e := range c.Engines {
			if !slices.Contains(c.Engines[:i], e) {
				counts[e]++
			}
		}
	}
	for _, e := range []string{"backhaul", "frp", "stl"} {
		v.Inventory.Engines = append(v.Inventory.Engines, inventoryEngine{Name: e, Count: counts[e]})
	}
}

func (v *panelPage) tunnelInventoryWindow(rows []controller.ConnectionSummary, search string) []controller.ConnectionSummary {
	x := v.Inventory
	search = strings.ToLower(search)
	if search != "" {
		rows = slices.DeleteFunc(rows, func(c controller.ConnectionSummary) bool { return !v.matchesTunnel(c, search, "") })
	}
	v.summarizeEngines(rows)
	if x.Filter != "" {
		rows = slices.DeleteFunc(rows, func(c controller.ConnectionSummary) bool { return !v.matchesTunnel(c, "", x.Filter) })
	}
	label := func(c controller.ConnectionSummary, key string) string {
		switch key {
		case "name":
			return c.Name
		case "path":
			return strings.Join(c.Nodes, " ")
		case "engine":
			return strings.Join(v.TunnelEngines(c), " ")
		case "delivery":
			return panelText(v.Lang, "path_result_"+v.TunnelDelivery(c))
		case "progress":
			if c.Retired {
				return panelText(v.Lang, "connection_retired")
			}
			if c.Progress != nil {
				return panelText(v.Lang, c.Progress.State)
			}
		}
		return ""
	}
	value := func(c controller.ConnectionSummary, key string) *float64 {
		switch key {
		case "traffic":
			// Compare the highest single observed receive rate, never a sum.
			var maxRate *float64
			for _, r := range v.TunnelRates(c) {
				if r.Ingress != nil && (maxRate == nil || *r.Ingress > *maxRate) {
					maxRate = r.Ingress
				}
			}
			return maxRate
		case "checks":
			if c.Health != nil {
				n := float64(len(c.Checks))
				return &n
			}
		}
		return nil
	}
	orderInventory(rows, v.Lang, x.Sort, label, value)
	start, end := x.window(len(rows))
	return rows[start:end]
}

func (p *panel) renderTunnelInventory(w http.ResponseWriter, r *http.Request, s panelSession, v panelPage) {
	q, err := inventoryQuery(r, &v, "connections")
	if q.State == "" {
		q.State = "active"
	}
	v.Ops.Query = q
	if err != nil {
		if v.Human {
			setHumanCatalogFailure(&v, localCatalogFailure(err))
			p.render(w, r, v, http.StatusUnprocessableEntity)
		} else {
			p.fail(w, r, v, "connections.query", err)
		}
		return
	}
	ctx, cancel := p.operationContext(r)
	defer cancel()
	// Match display names, engine modes and bilingual locations only on
	// independently authorized projections. Existing explicit cursors use
	// their original native search and cannot be changed in flight.
	var search string
	if !v.Inventory.nativePage {
		search = q.Search
		q.Search = ""
	}
	page, failure, err := readInventory(ctx, p, s, v.Inventory, "connections", q, p.backup.store.ListConnections)
	if failure != nil {
		setHumanCatalogFailure(&v, failure)
		p.render(w, r, v, failure.Status)
		return
	}
	if err != nil {
		p.fail(w, r, v, "connections", err)
		return
	}
	var ids []string
	for _, row := range page.Items {
		ids = append(ids, row.Nodes...)
	}
	p.loadInventoryLabels(ctx, &v, s, ids)
	v.Ops.Connections = v.tunnelInventoryWindow(page.Items, search)
	v.Ops.AsOf, v.Ops.ReadComplete = page.AsOf, true
	v.Ops.Next = nextBrowse(q, page.NextCursor)
	p.render(w, r, v, http.StatusOK)
}
