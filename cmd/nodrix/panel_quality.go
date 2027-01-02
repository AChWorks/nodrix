package main

import (
	"context"
	"maps"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
)

type qualityOption struct {
	ID, Title, Detail string
	Checked           bool
}
type panelQuality struct {
	Tab, Engine               string
	selection                 url.Values
	Automatic                 bool
	Unavailable               bool
	Query                     controller.QualityQuery
	Window, From, Until, Gap  string
	ConnectionPage, RunPage   controller.BrowseQuery
	Connections, Runs         []qualityOption
	MoreConnections, MoreRuns string
	Report                    *controller.QualityReport
}

func qualityQuery(v url.Values) (*panelQuality, error) {
	x := &panelQuality{Window: v.Get("history_window"), From: v.Get("from"), Until: v.Get("until"), Gap: v.Get("gap")}
	x.Tab, x.Engine = v.Get("tab"), v.Get("engine")
	selection := maps.Clone(v)
	bad := controller.ErrBrowseQuery
	if x.Tab != "" && x.Tab != "comparison" && x.Tab != "measurements" {
		return x, bad
	}
	for k, a := range v {
		switch k {
		case "run", "connection":
			continue
		case "tab", "engine", "lang", "view", "history_window", "from", "until", "gap", "speed", "latency", "stability", "comparable", "more_connections", "more_runs", "extra_connections", "extra_runs", "report":
		default:
			return x, bad
		}
		if len(a) != 1 {
			return x, bad
		}
	}
	if v.Has("lang") && v.Get("lang") != "en" && v.Get("lang") != "fa" {
		return x, bad
	}
	q := &x.Query
	if x.Window == "" {
		x.Window = "past_day"
		if x.From != "" || x.Until != "" {
			x.Window = "date"
		}
		v.Set("history_window", x.Window)
	}
	if x.Window == "all" || applyHistoryWindow(v) != nil {
		return x, bad
	}
	var err error
	if q.From, err = monitoringTime(v.Get("from")); err != nil || q.From.IsZero() {
		return x, bad
	}
	if q.Until, err = monitoringTime(v.Get("until")); err != nil || !q.From.Before(q.Until) {
		return x, bad
	}
	if x.Gap != "" {
		if q.MaxGap, err = time.ParseDuration(x.Gap); err != nil || q.MaxGap < 0 {
			return x, bad
		}
	}
	if v.Has("comparable") && v.Get("comparable") != "1" {
		return x, bad
	}
	q.Comparable = v.Has("comparable")
	for k, w := range map[string]*float64{"speed": &q.Weights.Speed, "latency": &q.Weights.Latency, "stability": &q.Weights.Stability} {
		if v.Get(k) != "" {
			if *w, err = strconv.ParseFloat(v.Get(k), 64); err != nil {
				return x, bad
			}
		}
	}
	for _, s := range append(v["connection"], strings.Fields(v.Get("extra_connections"))...) {
		kind, id, _ := strings.Cut(s, ":")
		q.Connections = append(q.Connections, controller.QualityConnection{Kind: kind, ID: id})
	}
	q.RunIDs = append(v["run"], strings.Fields(v.Get("extra_runs"))...)
	if len(q.Connections)+len(q.RunIDs) > 0 || v.Has("report") {
		if err = q.Validate(); err != nil {
			return x, err
		}
	}
	x.Automatic = len(q.Connections)+len(q.RunIDs) == 0 && !v.Has("more_connections") && !v.Has("more_runs") && !v.Has("report") && !q.Comparable && q.Weights == (controller.QualityWeights{})
	conn, runs := url.Values{"state": {"active"}}, url.Values{}
	if a := v.Get("more_connections"); a != "" {
		conn.Set("cursor", a)
	}
	if a := v.Get("more_runs"); a != "" {
		runs.Set("cursor", a)
	}
	if x.ConnectionPage, err = controller.ParseBrowseQuery("connections", conn.Encode()); err != nil {
		return x, err
	}
	x.RunPage, err = controller.ParseBrowseQuery("path_runs", runs.Encode())
	if err == nil {
		x.selection = selection
	}
	return x, err
}

// Existing list grants only supply suggestions. Off-page selections remain
// removable and exact reads do not require discovery permission.
func qualityOptions(ids []string, page []qualityOption) []qualityOption {
	selected := map[string]bool{}
	for _, id := range ids {
		selected[id] = true
	}
	for i, o := range page {
		page[i].Checked = selected[o.ID]
		delete(selected, o.ID)
	}
	for _, id := range ids {
		if selected[id] {
			page = append(page, qualityOption{ID: id, Title: id, Checked: true})
		}
	}
	return page
}
func (p *panel) loadQuality(w http.ResponseWriter, ctx context.Context, s panelSession, v *panelPage) *humanCatalogFailure {
	if v.Human && !v.HumanView.CanQuality {
		return monitoringReadFailure(w, controller.ErrDenied)
	}
	var failure *humanCatalogFailure
	err := p.backup.store.WithQualitySnapshot(ctx, func(ctx context.Context) bool {
		failure = p.loadQualitySnapshot(w, ctx, s, v)
		return failure == nil
	})
	if err != nil {
		return monitoringReadFailure(w, err)
	}
	return failure
}

func (p *panel) loadQualitySnapshot(w http.ResponseWriter, ctx context.Context, s panelSession, v *panelPage) *humanCatalogFailure {
	x := v.Ops.Quality
	store := p.backup.store
	var ids []string
	// Selection is a convenience, never a grant. Exact invocations still
	// go through the same authenticated operation as explicit reports.
	auto := x.Automatic
	full := func(op string) bool { return !v.Human || v.HumanView.Selected.Allows(op, "*", "*", "") }
	autoConnections := auto && full("tunnel_quality") && full("connection_detail")
	autoRuns := auto && full("tunnel_quality") && full("path_run")
	for _, c := range x.Query.Connections {
		ids = append(ids, c.Kind+":"+c.ID)
	}
	if !v.Human || v.HumanView.CanConnections {
		q := x.ConnectionPage
		page, f := monitoringCatalogRead(p, ctx, s, w, "connections", humanBrowseInput(q), func() (controller.BrowsePage[controller.ConnectionSummary], error) {
			return store.ListConnections(ctx, q)
		})
		if f != nil {
			return f
		}
		x.MoreConnections = page.NextCursor
		for _, c := range page.Items {
			if autoConnections && !c.Retired {
				ids = append(ids, c.Kind+":"+c.ID)
				x.Query.Connections = append(x.Query.Connections, controller.QualityConnection{Kind: c.Kind, ID: c.ID})
			}
			title := c.Name
			if title == "" {
				title = c.ID
			}
			x.Connections = append(x.Connections, qualityOption{ID: c.Kind + ":" + c.ID, Title: title, Detail: strings.Join(c.Nodes, " ↔ ") + " · " + strings.Join(c.Engines, " / ")})
		}
	}
	x.Connections = qualityOptions(ids, x.Connections)
	if !v.Human || v.HumanView.Selected.Allows("path_runs", "*", "*", "") {
		q := x.RunPage
		page, f := monitoringCatalogRead(p, ctx, s, w, "path_runs", humanBrowseInput(q), func() (controller.BrowsePage[controller.PathRunSummary], error) { return store.ListPathRuns(ctx, q) })
		if f != nil {
			return f
		}
		x.MoreRuns = page.NextCursor
		for _, m := range page.Items {
			if autoRuns && m.CreatedAt.Before(x.Query.Until) && !m.CreatedAt.Before(x.Query.From) {
				x.Query.RunIDs = append(x.Query.RunIDs, m.ID)
			}
			x.Runs = append(x.Runs, qualityOption{ID: m.ID, Title: m.Sender + " → " + m.Receiver, Detail: m.CreatedAt.UTC().Format("2006-01-02 15:04 UTC") + " · " + m.ID})
		}
	}
	x.Runs = qualityOptions(x.Query.RunIDs, x.Runs)
	if len(ids)+len(x.Query.RunIDs) == 0 {
		return nil
	}
	report, f := monitoringCatalogRead(p, ctx, s, w, "tunnel_quality", x.Query, func() (controller.QualityReport, error) { return store.TunnelQuality(ctx, x.Query) })
	if f != nil {
		return f
	}
	x.Report = &report
	v.Ops.AsOf = report.AsOf
	return nil
}
func qualityValue(v *float64, scale float64, unit string) string {
	if v == nil {
		return "—"
	}
	return strconv.FormatFloat(*v*scale, 'f', 2, 64) + unit
}

// A preview is optional on the fleet page. Its failure must neither
// replace the working fleet nor look like a healthy empty inventory.
func (p *panel) loadFleetQuality(w http.ResponseWriter, ctx context.Context, v *panelPage, s panelSession) {
	if v.Ops.Query.Search != "" || v.Ops.Query.Group != "" || v.Ops.Query.Contact != "" || v.Ops.Query.Cursor != "" {
		return
	}
	// A separate page keeps the incident cursor and read time independent
	// of the node fleet. Never display an unavailable count as zero.
	if !v.Human || v.HumanView.CanMonitorIncidents {
		if active, err := monitoringIncidentQuery(url.Values{"state": {"active"}}); err == nil {
			preview := *v
			preview.Ops = &panelOperations{MonitoringIncidents: active}
			p.loadMonitoringIncidents(w, ctx, s, &preview)
			v.Ops.MonitoringIncidents = active
		}
	}
	if v.Human && !v.HumanView.CanQuality {
		return
	}
	q, err := qualityQuery(url.Values{"history_window": {"past_hour"}})
	if err != nil {
		return
	}
	v.Ops.Quality = q
	at := v.Ops.AsOf
	if f := p.loadQuality(w, ctx, s, v); f != nil {
		q.Unavailable = true
	}
	v.Ops.AsOf = at
}

func (x *panelQuality) PathName(m controller.QualityComparison) string {
	if x.Report != nil && m.ConnectionID != "" {
		for _, c := range x.Report.Connections {
			if c.Kind == m.ConnectionKind && c.ID == m.ConnectionID {
				if c.Name != "" {
					return c.Name
				}
				return c.ID
			}
		}
	}
	if m.Service != nil {
		return m.Service.Entry
	}
	return ""
}
