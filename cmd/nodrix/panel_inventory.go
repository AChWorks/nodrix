package main

import (
	"cmp"
	"context"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/protocol"
	"golang.org/x/text/collate"
	"golang.org/x/text/language"
)

const inventoryPageSize = 100

// The panel's progressive row window is independent of both the API
// cursor and the server-side 100-result grouping.
type panelInventory struct {
	View, Sort, Filter, Region string
	Pings                      regionalTable
	Step, Page, Start, Total   int
	Previous, Next             string
	LabelsUnavailable          bool
	Groups                     []string
	Engines                    []inventoryEngine
	Hot, Measured, Candidates  int
	labels                     map[string]protocol.NodeInventory
	values                     url.Values
	nativePage                 bool
}

func (v panelPage) InventoryView() string {
	if v.Inventory == nil {
		return ""
	}
	return v.Inventory.View
}

func (v panelPage) InventoryControls() panelInventory {
	if v.Inventory != nil {
		return *v.Inventory
	}
	return panelInventory{Step: 10, Page: 1}
}

// Consume panel-only controls here. API clients and advisory pickers keep
// the native browse fields, scope validation, limits and cursor contract.
func inventoryQuery(r *http.Request, v *panelPage, kind string) (controller.BrowseQuery, error) {
	values, err := url.ParseQuery(r.URL.RawQuery)
	x := &panelInventory{values: r.URL.Query(), Step: 10, Page: 1}
	v.Inventory = x
	view := map[string]string{"nodes": "paths", "connections": "", "services": "endpoints", "resources": "discovery"}[kind]
	if vs, ok := values["view"]; ok && view != "" && len(vs) == 1 && vs[0] == view {
		x.View = view
		values.Del("view")
	}
	if kind == "nodes" || kind == "connections" || kind == "services" {
		regions := kind == "nodes" && x.View != "paths" && !v.Human && !v.Offline
		if vs, ok := values["region"]; ok && regions {
			if len(vs) != 1 || (vs[0] != "" && !slices.ContainsFunc(v.RegionalOptions(), func(o inventorySortOption) bool { return o.Value == vs[0] })) {
				err = controller.ErrBrowseQuery
			} else {
				x.Region = vs[0]
			}
			values.Del("region")
		}
		for _, key := range []string{"rows", "sort", "page", "filter"} {
			if vs, ok := values[key]; ok {
				if len(vs) != 1 || kind == "services" && (key == "rows" || key == "filter") {
					err = controller.ErrBrowseQuery
					continue
				}
				switch key {
				case "rows":
					n, _ := strconv.Atoi(vs[0])
					if n == 10 || n == 30 || n == 50 || n == 100 {
						x.Step = n
					} else {
						err = controller.ErrBrowseQuery
					}
				case "page":
					n, e := strconv.Atoi(vs[0])
					if e == nil && n > 0 {
						x.Page = n
					} else {
						err = controller.ErrBrowseQuery
					}
				case "sort":
					field := strings.TrimPrefix(vs[0], "-")
					allowed := []string{"name", "contact", "cpu", "ram", "disk", "rx", "tx", "place"}
					if kind == "services" {
						allowed = []string{"name", "endpoints", "bindings", "revision"}
					} else if kind == "connections" {
						allowed = []string{"name", "path", "engine", "delivery", "progress", "traffic", "checks"}
					}
					if regions {
						allowed = append(allowed, "ping", "ping-other")
					}
					if vs[0] == "" || slices.Contains(allowed, field) {
						x.Sort = vs[0]
					} else {
						err = controller.ErrBrowseQuery
					}
				case "filter":
					allowed := []string{"", "load"}
					if kind == "connections" {
						allowed = []string{"", "ready", "attention", "observed", "issue", "unmeasured", "stale", "unknown", "mixed", "paused", "unconfirmed"}
						for _, e := range nativeOperationEngines() {
							allowed = append(allowed, "engine-"+e)
						}
					}
					if slices.Contains(allowed, vs[0]) {
						x.Filter = vs[0]
					} else {
						err = controller.ErrBrowseQuery
					}
				}
				values.Del(key)
			}
		}
		// Existing explicit page links (including signed native cursors)
		// are still valid. Ordinary inventory controls always restart from
		// the full filtered scope, never just the previously displayed page.
		x.nativePage = values.Has("cursor") || values.Has("limit") || kind == "services" && x.Sort == ""
		if !x.nativePage {
			values.Set("limit", strconv.Itoa(inventoryPageSize))
		}
	}
	return parseOperationQuery(values, err, kind)
}

func (v panelPage) NodeTab(view string) string {
	base := "/nodes"
	if v.Human {
		base = "/human/nodes"
	}
	q := url.Values{}
	if v.Inventory != nil && (v.Page == "nodes" || v.Page == "human_nodes") {
		for _, k := range []string{"lang", "q", "node", "contact", "role", "group", "rows"} {
			if raw := v.Inventory.values.Get(k); raw != "" {
				q.Set(k, raw)
			}
		}
		if sort := v.Inventory.Sort; slices.Contains([]string{"name", "contact", "place"}, strings.TrimPrefix(sort, "-")) {
			q.Set("sort", sort)
		}
	}
	if view != "" {
		q.Set("view", view)
	}
	if len(q) > 0 {
		return base + "?" + q.Encode()
	}
	return base
}

func (x panelInventory) HasRegionCriteria() bool {
	key := strings.TrimPrefix(x.Sort, "-")
	return x.Region != "" || key == "ping" || key == "ping-other"
}

func (x panelInventory) HasRegionControls() bool {
	return len(x.Pings) > 0 || x.HasRegionCriteria()
}

func (x panelInventory) Range(count int) string {
	if count < 1 {
		return "0"
	}
	return strconv.Itoa(x.Start+1) + "–" + strconv.Itoa(x.Start+count)
}

func (x panelInventory) Link(key, value string) string {
	q := url.Values{}
	for k, v := range x.values {
		if k != "cursor" && k != "limit" && k != "page" {
			q[k] = v
		}
	}
	if value == "" {
		q.Del(key)
	} else {
		q.Set(key, value)
	}
	return "?" + q.Encode()
}

func (x panelInventory) SortLink(key string) string {
	if x.Sort == key {
		key = "-" + key
	}
	return x.Link("sort", key)
}

func (x panelInventory) SortState(key string) string {
	if x.Sort == key {
		return "ascending"
	}
	if x.Sort == "-"+key {
		return "descending"
	}
	return ""
}

func (x *panelInventory) window(length int) (int, int) {
	x.Total = length
	x.Start, x.Previous, x.Next = 0, "", ""
	if x.nativePage {
		return 0, length
	}
	x.Page = max(1, min(x.Page, 1+(length-1)/inventoryPageSize))
	x.Start = (x.Page - 1) * inventoryPageSize
	end := min(x.Start+inventoryPageSize, length)
	if x.Start > 0 {
		x.Previous = x.Link("page", strconv.Itoa(x.Page-1))
	}
	if end < length {
		x.Next = x.Link("page", strconv.Itoa(x.Page+1))
	}
	return x.Start, end
}

// Read through authorized cursor batches. A rejected continuation aborts
// the projection instead of presenting a partial list as a complete set.
func readInventory[T any](ctx context.Context, p *panel, s panelSession, x *panelInventory, kind string, q controller.BrowseQuery, read func(context.Context, controller.BrowseQuery) (controller.BrowsePage[T], error)) (out controller.BrowsePage[T], failure *humanCatalogFailure, err error) {
	for {
		var batch controller.BrowsePage[T]
		if s.Human != nil {
			batch, failure = humanCatalogCall[controller.BrowsePage[T]](p, ctx, s, kind, humanBrowseInput(q))
		} else {
			batch, err = read(ctx, q)
		}
		if err != nil || failure != nil {
			return controller.BrowsePage[T]{}, failure, err
		}
		if out.Items == nil {
			out = batch
		} else {
			out.Items = append(out.Items, batch.Items...)
			out.NextCursor = batch.NextCursor
		}
		if x.nativePage || batch.NextCursor == "" {
			return out, nil, nil
		}
		q.Cursor = batch.NextCursor
	}
}

func inventoryCollator(lang string) *collate.Collator {
	return collate.New(language.Make(lang), collate.Numeric, collate.IgnoreCase)
}

func orderInventory[T any](rows []T, lang, order string, label func(T, string) string, value func(T, string) *float64) {
	if order == "" {
		return
	}
	field := strings.TrimPrefix(order, "-")
	sign := 1
	if order != field {
		sign = -1
	}
	c := inventoryCollator(lang)
	slices.SortStableFunc(rows, func(a, b T) int {
		left, right := value(a, field), value(b, field)
		if left != nil && right != nil {
			return sign * cmp.Compare(*left, *right)
		}
		if left != nil {
			return -1
		}
		if right != nil {
			return 1
		}
		return sign * c.CompareString(label(a, field), label(b, field))
	})
}

func nodeMetric(n *controller.NodeFleetEntry, field string) *float64 {
	if n == nil {
		return nil
	}
	switch field {
	case "cpu":
		if n.CPU != nil && n.CPU.Fresh() {
			return n.CPU.Fraction
		}
	case "ram", "disk":
		if r := n.Resources; r != nil && r.Capacity != nil && r.Fresh() {
			if field == "disk" {
				return r.Capacity.RootUsage()
			}
			if m := r.Capacity.Capacity.MemoryUnavailable; m.State == "observed" {
				return m.UsedFraction
			}
		}
	case "rx", "tx":
		if rate := n.CurrentRates(); rate != nil {
			if field == "rx" {
				return rate.Down
			}
			return rate.Up
		}
	}
	return nil
}

// Count a node once when any independently permitted, current measurement
// crosses the threshold. An absence of evidence is never a zero reading.
func inventoryLoad(n *controller.NodeFleetEntry) (hot, measured bool) {
	for _, key := range []string{"cpu", "ram", "disk"} {
		if f := nodeMetric(n, key); f != nil {
			measured = true
			if *f >= 0.8 {
				return true, true
			}
		}
	}
	return false, measured
}

// Derive facets from the authorized query before the 100-row display window.
// Keep the active group available for clearing even on an empty result.
func (v *panelPage) summarizeNodes(rows []protocol.NodeInventory) {
	x := v.Inventory
	x.Candidates = len(rows)
	x.Groups, x.Hot, x.Measured = nil, 0, 0
	groups := make(map[string]bool)
	if group := x.values.Get("group"); group != "" {
		groups[group] = true
	}
	for _, row := range rows {
		if row.Metadata != nil {
			for _, group := range row.Metadata.Groups {
				groups[group] = true
			}
		}
		hot, measured := inventoryLoad(panelNodeFleetEntry(v.NodeFleet, row.Node))
		if hot {
			x.Hot++
		}
		if measured {
			x.Measured++
		}
	}
	for group := range groups {
		x.Groups = append(x.Groups, group)
	}
	slices.Sort(x.Groups)
}

func (v *panelPage) nodeInventoryWindow(rows []protocol.NodeInventory) []protocol.NodeInventory {
	x := v.Inventory
	x.Pings = v.NodePings()
	if x.Region != "" && x.Pings != nil {
		rows = slices.DeleteFunc(rows, func(n protocol.NodeInventory) bool { return !x.Pings[n.Node].Matches(x.Region) })
	}
	metric := func(n protocol.NodeInventory, key string) *float64 {
		if key == "ping" || key == "ping-other" {
			r := x.Pings[n.Node]
			rank := float64(r.Iran.Rank)
			if key == "ping-other" {
				rank = float64(r.Other.Rank)
			}
			return &rank
		}
		if key == "contact" && n.LastSeen != nil {
			at := float64(n.LastSeen.UnixMicro())
			return &at
		}
		return nodeMetric(panelNodeFleetEntry(v.NodeFleet, n.Node), key)
	}
	if x.Filter == "load" && !v.NodeFleetFailed {
		rows = slices.DeleteFunc(rows, func(n protocol.NodeInventory) bool {
			hot, _ := inventoryLoad(panelNodeFleetEntry(v.NodeFleet, n.Node))
			return !hot
		})
	}
	orderInventory(rows, v.Lang, x.Sort, func(n protocol.NodeInventory, field string) string {
		switch field {
		case "name":
			return panelNodeName(n)
		case "place":
			return v.NodePlace(n).Location
		}
		return ""
	}, metric)
	start, end := x.window(len(rows))
	return rows[start:end]
}

// The detail row spans the identity, contact and last contact columns.
// With telemetry, five resource/rate columns precede the sample time.
func (v panelPage) NodeTableColumns(ipv4 bool, pings regionalTable) int {
	count := 3
	if v.NodeFleet != nil {
		count += 5
	}
	if ipv4 {
		count++
	}
	if len(pings) > 0 {
		count += 2
	}
	return count
}

func (p *panel) renderNodeInventory(w http.ResponseWriter, r *http.Request, s panelSession, v panelPage) {
	q, err := inventoryQuery(r, &v, "nodes")
	if v.Human {
		v.HumanView.Query = q
	} else {
		v.Ops.Query = q
		v.Ops.QueryAttempt = attemptedBrowseFilters(r.URL.RawQuery)
	}
	if err != nil {
		if v.Human {
			p.humanFailure(w, r, v, err)
		} else {
			p.fail(w, r, v, "nodes", err)
		}
		return
	}
	ctx, cancel := p.operationContext(r)
	defer cancel()
	page, fail, err := readInventory(ctx, p, s, v.Inventory, "nodes", q, p.backup.store.ListNodes)
	if fail != nil {
		v.RequestID = fail.RequestID
		v.Error = panelText(v.Lang, "read_unavailable")
		p.render(w, r, v, fail.Status)
		return
	}
	if err != nil {
		p.fail(w, r, v, "nodes", err)
		return
	}
	p.loadNodeSummary(ctx, w, &v, s)
	field := strings.TrimPrefix(v.Inventory.Sort, "-")
	// Use the same scoped batch for the load card, sorting and rows. A card
	// calculated from just the first hundred nodes would hide later matches.
	if v.Inventory.View != "paths" || v.Inventory.Filter == "load" || slices.Contains([]string{"cpu", "ram", "disk", "rx", "tx"}, field) {
		p.loadNodeFleet(ctx, w, r, &v, s, page.Items, false)
	}
	// Use the retained public observations. These do not run a probe or
	// change the result of the inventory read if the source is unavailable.
	if s.Human == nil && len(page.Items) > 0 {
		p.readAutomaticChecks(ctx, &v)
	}
	v.summarizeNodes(page.Items)
	items := v.nodeInventoryWindow(page.Items)
	next := nextBrowse(q, page.NextCursor)
	if s.Human != nil {
		h := v.HumanView
		h.Nodes, h.Next, h.AsOf, h.Observed = items, next, page.AsOf, true
		h.Epoch, h.WriterGeneration = page.Epoch, page.WriterGeneration
	} else {
		o := v.Ops
		o.Nodes, o.Next, o.AsOf, o.ReadComplete = items, next, page.AsOf, true
		o.Epoch, o.WriterGeneration = page.Epoch, page.WriterGeneration
	}
	p.render(w, r, v, http.StatusOK)
}

type inventorySortOption struct{ Value, Label string }

func (v panelPage) InventorySortOptions() []inventorySortOption {
	fields := [][2]string{{"name", "node"}, {"place", "node_location"}, {"contact", "last_contact"}}
	if v.Page == "services" {
		fields = [][2]string{{"name", "service_title"}, {"bindings", "service_bindings"}, {"endpoints", "logical_endpoints"}, {"revision", "record_revision"}}
	} else if v.Page == "connections" {
		fields = [][2]string{{"name", "net_connection"}, {"path", "nx_path"}, {"engine", "nx_engines"}, {"delivery", "nx_inventory_delivery"}, {"checks", "nx_attempts"}, {"traffic", "nx_rx_order"}, {"progress", "connection_list_progress"}}
	} else if v.InventoryView() != "paths" {
		fields = append(fields, [2]string{"cpu", "CPU"}, [2]string{"ram", "RAM"}, [2]string{"disk", "fleet_root"}, [2]string{"rx", "Rx"}, [2]string{"tx", "Tx"})
	}
	if v.InventoryControls().HasRegionControls() {
		fields = append(fields, [2]string{"ping", "external_iran"}, [2]string{"ping-other", "external_other"})
	}
	var out []inventorySortOption
	for _, field := range fields {
		label := panelText(v.Lang, field[1])
		out = append(out, inventorySortOption{field[0], label + " ↑"}, inventorySortOption{"-" + field[0], label + " ↓"})
	}
	return out
}

// A service summary only carries list-level counts. Reading individual endpoints
// or inferring Check-Host reachability would require different permissions.
type inventoryServices struct{ Endpoints, Bindings int }

func (v panelPage) ServiceTotals() (total inventoryServices) {
	for _, svc := range v.Ops.Services {
		total.Endpoints += svc.Endpoints
		total.Bindings += svc.Bindings
	}
	return total
}
