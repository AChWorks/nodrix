package main

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
)

func init() {
	panelMessageCatalogs = append(panelMessageCatalogs, map[string][2]string{
		"board_jump":               {"Go to page", "رفتن به صفحه"},
		"board_inventory":          {"Inventory", "موجودی شبکه"},
		"board_all_fleet":          {"All nodes", "همهٔ نودها"},
		"board_all_connections":    {"All tunnels", "همهٔ تونل‌ها"},
		"board_all_services":       {"All services", "همهٔ سرویس‌ها"},
		"board_tunnel":             {"Tunnel", "تونل"},
		"board_port":               {"Port", "پورت"},
		"board_delivery":           {"Delivery", "تحویل"},
		"board_last_check":         {"Last check", "آخرین بررسی"},
		"board_attempts":           {"Last 12 checks", "۱۲ بررسی اخیر"},
		"board_speed":              {"Speed", "سرعت"},
		"board_speed_missing":      {"No recent match", "بدون تطابق اخیر"},
		"board_disk":               {"Disk", "دیسک"},
		"board_disk_root":          {"Root filesystem usage (/)", "مصرف فایل‌سیستم ریشه (/)"},
		"board_ready":              {"Ready", "آماده"},
		"board_engines_ready":      {"Engines ready", "موتورهای آماده"},
		"board_engines_incomplete": {"Readiness unconfirmed", "آمادگی تأییدنشده"},
		"board_recent":             {"Recent", "تازه"},
		"board_stale":              {"Stale", "قدیمی"},
		"board_seconds":            {"%d sec ago", "%d ثانیه پیش"},
		"board_minutes":            {"%d min ago", "%d دقیقه پیش"},
		"board_hours":              {"%d h ago", "%d ساعت پیش"},
		"board_shared":             {"Tunnels sharing an exact service binding", "تونل‌های دارای اتصال مشترک با سرویس"},
		"board_host_ping":          {"Ping measures host reachability only.", "پینگ فقط دسترسی به میزبان را می‌سنجد."},
	})
}

// Contact age uses the same snapshot as the qualification, never the browser
// clock or the latest resource report. Do not assign an age to clock skew.
func (v panelPage) BoardContactAge(at time.Time, last *time.Time) string {
	if last == nil || last.IsZero() || last.After(at) {
		return "—"
	}
	d := at.Sub(*last)
	switch {
	case d < time.Minute:
		return fmt.Sprintf(panelText(v.Lang, "board_seconds"), d/time.Second)
	case d < time.Hour:
		return fmt.Sprintf(panelText(v.Lang, "board_minutes"), d/time.Minute)
	default:
		return fmt.Sprintf(panelText(v.Lang, "board_hours"), d/time.Hour)
	}
}

type boardNode struct {
	Name, Flag, Place string
	RAM, Disk         *float64
	Stale, HighDisk   bool
}

func (v panelPage) BoardNodes() map[string]boardNode {
	if v.Human || v.Offline || v.Ops == nil || v.Ops.MonitoringOverview == nil {
		return nil
	}
	fleet := v.Ops.MonitoringOverview.Fleet
	nodes := make(map[string]boardNode, len(fleet.Nodes.Items))
	for _, n := range fleet.Nodes.Items {
		p := v.NodePlace(n)
		item := boardNode{Name: panelNodeName(n), Flag: p.Flag, Place: p.Location}
		r := fleet.Resources[n.Node]
		if r != nil {
			item.Stale = r.Source != nil && r.Source.State == "stale" || r.Receipt != nil && r.Receipt.State == "stale"
			if r.Capacity != nil && r.Fresh() {
				item.RAM = nodeMetric(&controller.NodeFleetEntry{Resources: r}, "ram")
				item.Disk = r.Capacity.RootUsage()
				// The load filter covers all qualified mounts. The comparable
				// disk column only describes the root filesystem.
				for _, fs := range r.Capacity.Capacity.Filesystems {
					if f := fs.Used.UsedFraction; fs.Used.State == "observed" && f != nil && *f >= 0.8 {
						item.HighDisk = true
						break
					}
				}
			}
		}
		nodes[n.Node] = item
	}
	return nodes
}

type boardService struct {
	controller.OverviewService
	Primary   *controller.ServiceEndpoint
	PathTerms []string
	Port      string
	Last      time.Time
}

func (v panelPage) BoardServices(terms map[string]string) map[string]boardService {
	if v.Human || v.Offline || v.Ops == nil || v.Ops.MonitoringOverview == nil {
		return nil
	}
	o := v.Ops.MonitoringOverview
	// Only follow exact, visible bindings. Shared addresses alone never
	// establish that a service uses a specific node or route.
	type identity struct{ kind, id string }
	peers := make(map[identity][]string, len(o.ConnectionPreview))
	for _, tile := range o.ConnectionPreview {
		peers[identity{tile.Kind, tile.ID}] = tile.BoardNodes
	}
	rows := make(map[string]boardService, len(o.ServicePreview))
	for _, s := range o.ServicePreview {
		row := boardService{}
		if s.CanDetail {
			row.OverviewService = o.BoardServices[s.ID]
			seen := map[string]bool{}
			for _, tunnel := range row.Tunnels {
				for _, id := range peers[identity{tunnel.Kind, tunnel.ID}] {
					if !seen[id] {
						row.PathTerms = append(row.PathTerms, id, terms[id])
						seen[id] = true
					}
				}
			}
			// A single declared endpoint is unambiguous. Where several exist,
			// only an explicitly declared ingress can stand in the short row.
			for i, e := range row.Endpoints {
				if len(row.Endpoints) == 1 || e.Role == "ingress" {
					if row.Primary != nil {
						row.Primary = nil
						break
					}
					row.Primary = &row.Endpoints[i]
				}
			}
			if e := row.Primary; e != nil && e.Port != 0 {
				row.Port = fmt.Sprintf("%s %d", strings.ToUpper(e.Protocol), e.Port)
			}
		}
		rows[s.ID] = row
	}
	if a := v.Ops.Automatic; a != nil {
		for _, t := range a.Targets {
			done := assessedCompletion(t.Report)
			if r, ok := rows[t.Service]; ok && t.Service != "" && done.After(r.Last) {
				r.Last = done
				rows[t.Service] = r
			}
		}
	}
	return rows
}

// The arrows are relative to the first node shown on the path. A comparison
// involving other peers stays in the detailed list with its exact direction.
type boardSpeed struct {
	In, Out *controller.QualityComparison
}

func (v panelPage) BoardSpeed(tile controller.OverviewConnectionTile) boardSpeed {
	var pair boardSpeed
	if len(tile.BoardNodes) != 2 {
		return pair
	}
	anchor := tile.BoardNodes[0]
	for i, r := range tile.Latest {
		if r.GoodputBPS == nil || r.ReceivedAt == nil || r.Sender == r.Receiver {
			continue
		}
		switch {
		case r.Receiver == anchor && slices.Contains(tile.BoardNodes, r.Sender):
			if pair.In == nil || r.ReceivedAt.After(*pair.In.ReceivedAt) {
				pair.In = &tile.Latest[i]
			}
		case r.Sender == anchor && slices.Contains(tile.BoardNodes, r.Receiver):
			if pair.Out == nil || r.ReceivedAt.After(*pair.Out.ReceivedAt) {
				pair.Out = &tile.Latest[i]
			}
		}
	}
	if pair.In != nil && pair.Out != nil && pair.In.Protocol != pair.Out.Protocol {
		return boardSpeed{}
	}
	return pair
}

// A single timestamp under the two rates applies only to a shared receipt.
func (s boardSpeed) ReceivedAt() *time.Time {
	if s.In == nil {
		if s.Out != nil {
			return s.Out.ReceivedAt
		}
		return nil
	}
	if s.Out != nil && !s.In.ReceivedAt.Equal(*s.Out.ReceivedAt) {
		return nil
	}
	return s.In.ReceivedAt
}

func (v panelPage) BoardSample(samples []controller.DeliverySamples) *controller.DeliverySamples {
	var latest *controller.DeliverySamples
	for i, s := range samples {
		if len(s.Outcomes) > 0 && (latest == nil || s.Check.ObservedAt.After(latest.Check.ObservedAt)) {
			latest = &samples[i]
		}
	}
	return latest
}
