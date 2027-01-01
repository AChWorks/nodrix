package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

// A monitoring selection is a read of an existing catalog or exact evidence
// record. It does not establish a new association, launch a test, or grant
// the independent history/detail read.
type panelMonitoringCatalog struct {
	View, ID, Kind, Compare, Method string
	CanList                         bool
	Dependency                      *protocol.ProbeDependency
	PathMatches                     []string
}

func monitoringBase(human bool) string {
	if human {
		return "/human/monitoring"
	}
	return "/monitoring"
}

func monitoringCatalogQuery(r *http.Request, ops *panelOperations) (bool, error) {
	values, err := url.ParseQuery(r.URL.RawQuery)
	view := values.Get("view")
	if !values.Has("view") || view == "nodes" && len(values["view"]) == 1 {
		// The existing exact node/resource/history path remains independent.
		return false, err
	}
	ops.MonitoringCatalog = &panelMonitoringCatalog{View: view, ID: values.Get("id"), Kind: values.Get("kind"), Compare: values.Get("compare")}
	c := ops.MonitoringCatalog
	if err != nil || len(values["view"]) != 1 {
		return true, controller.ErrBrowseQuery
	}
	if view == "observers" || view == "targets" {
		for k, v := range values {
			switch k {
			case "view":
			case "lang":
				if len(v) != 1 || v[0] != "en" && v[0] != "fa" {
					return true, controller.ErrBrowseQuery
				}
			case "method":
				if len(v) != 1 || v[0] != "" && v[0] != "ping" && v[0] != "tcp" {
					return true, controller.ErrBrowseQuery
				}
			case "q":
				if len(v) != 1 {
					return true, controller.ErrBrowseQuery
				}
			default:
				return true, controller.ErrBrowseQuery
			}
		}
		c.Method = values.Get("method")
		ops.Query.Search = values.Get("q")
		return true, nil
	}
	if view == "traffic" || view == "collection" {
		values.Del("view")
		// Use the same query and principal as the inventory behind Monitoring.
		// These two projections are always lists, never exact-history requests.
		for key := range values {
			switch key {
			case "q", "group", "contact", "cursor", "limit", "lang":
			default:
				return true, controller.ErrBrowseQuery
			}
		}
		cp := r.Clone(r.Context())
		cp.URL.RawQuery = values.Encode()
		_, err = monitoringQuery(cp, ops)
		return true, err
	}
	if view == "quality" {
		ops.Quality, err = qualityQuery(values)
		return true, err
	}
	if view == "incidents" {
		ops.MonitoringIncidents, err = monitoringIncidentQuery(values)
		return true, err
	}
	kind := view
	switch view {
	case "connections", "services":
	case "engines":
		kind = "resources"
	case "paths":
		kind = "path_runs"
	default:
		return true, controller.ErrBrowseQuery
	}
	for _, k := range []string{"id", "kind", "compare"} {
		if values.Has(k) && len(values[k]) != 1 {
			return true, controller.ErrBrowseQuery
		}
	}
	if c.ID != "" && !protocol.ValidID(c.ID) || c.Kind != "" && (view != "connections" || c.Kind != "group" && c.Kind != "workflow") || c.ID != "" && view == "connections" && c.Kind == "" || c.ID == "" && c.Kind != "" {
		return true, controller.ErrBrowseQuery
	}
	if values.Has("compare") && (view != "paths" || c.ID == "" || !protocol.ValidID(c.Compare)) {
		return true, controller.ErrBrowseQuery
	}
	if view == "engines" && (values.Has("id") || values.Has("kind")) {
		return true, controller.ErrBrowseQuery
	}
	for _, k := range []string{"view", "id", "kind", "compare"} {
		values.Del(k)
	}
	cp := r.Clone(r.Context())
	u := *r.URL
	u.RawQuery = values.Encode()
	cp.URL = &u
	ops.Query, err = opQuery(cp, kind)
	if err == nil && view == "engines" && ops.Query.Engine != "" && ops.Query.Engine != "stl" && ops.Query.Engine != "backhaul" && ops.Query.Engine != "frp" {
		return true, controller.ErrBrowseQuery
	}
	if err == nil && ops.Query.Dependency != "" {
		d, e := controller.ParsePathDependency(ops.Query.Dependency)
		if e != nil {
			return true, e
		}
		c.Dependency = &d
	}
	if view == "connections" && ops.Query.State == "" {
		ops.Query.State = "active"
	}
	return true, err
}

func monitoringCatalogURL(v panelPage, kind, id string) string {
	c := v.Ops.MonitoringCatalog
	q := v.Ops.Query.Values()
	q.Set("view", c.View)
	if id != "" {
		q.Set("id", id)
		if kind != "" {
			q.Set("kind", kind)
		}
	}
	return monitoringBase(v.Human) + "?" + q.Encode()
}

// Exact declared native revision; no automatic measurement or new read grant.
func monitoringDependencyURL(human bool, d protocol.ProbeDependency) string {
	if d.Validate() != nil {
		return ""
	}
	raw, _ := json.Marshal(d)
	return monitoringBase(human) + "?" + url.Values{"view": {"paths"}, "dependency": {string(raw)}}.Encode()
}

func monitoringMemberPathURL(human bool, v *controller.RuntimeSelection) string {
	if v == nil {
		return ""
	}
	return monitoringDependencyURL(human, evidence.DependencyFor(v.Expectation))
}

func monitoringServicePathURL(human bool, b controller.ServiceBinding) string {
	return monitoringDependencyURL(human, protocol.ProbeDependency{Node: b.Selection.Node, Epoch: b.Selection.Epoch, Resource: b.Selection.Resource, Fence: b.RecordedFence, SpecSHA256: b.SpecSHA256})
}

type panelServiceMonitoringBinding struct {
	Record controller.ServiceBinding
	State  controller.ServiceBindingState
}

func monitoringServiceBindings(v *controller.ServiceView) []panelServiceMonitoringBinding {
	out := make([]panelServiceMonitoringBinding, 0, len(v.Record.Bindings))
	for i, b := range v.Record.Bindings {
		row := controller.ServiceBindingState{Node: b.Selection.Node, Resource: b.Selection.Resource, State: "unknown"}
		if i < len(v.Bindings) && v.Bindings[i].Node == row.Node && v.Bindings[i].Resource == row.Resource {
			row = v.Bindings[i]
		}
		out = append(out, panelServiceMonitoringBinding{b, row})
	}
	return out
}

func monitoringDiagnosable(sel controller.InspectSelection) bool {
	switch protocol.TelemetryKind(sel.Resource) {
	case protocol.TelemetrySTL, protocol.TelemetryBackhaul, protocol.TelemetryFRP:
		// The initial writer generation may legitimately be empty.
		// The existing exact diagnosis reader verifies epoch and writer together.
		return protocol.ValidID(sel.Node) && protocol.ValidID(sel.OperationID) && sel.Epoch != "" && sel.Fence >= 0 && (sel.Source == "central" || sel.Source == "returned")
	}
	return false
}

func monitoringComponentName(lang, name string) string {
	key := "monitoring_component_" + name
	if label := panelText(lang, key); label != key {
		return label
	}
	return name
}

func monitoringResourceURL(human bool, node, resource string) string {
	q := url.Values{"node": {node}, "resource": {resource}}
	if monitoringRateResource(resource) {
		q.Set("rates", "1")
	}
	return monitoringBase(human) + "?" + q.Encode()
}

// Use the existing typed Owner and Human catalog readers. A detail
// selection has its own authorization; it never requires the list grant.
func monitoringCatalogRead[T any](p *panel, ctx context.Context, s panelSession, w http.ResponseWriter, op string, input any, read func() (T, error)) (T, *humanCatalogFailure) {
	if s.Human != nil {
		return humanCatalogCall[T](p, ctx, s, op, input)
	}
	result, err := read()
	if err != nil {
		f := monitoringReadFailure(w, err)
		if errors.Is(err, pgx.ErrNoRows) {
			f.Status = http.StatusNotFound
		}
		return result, f
	}
	return result, nil
}

func (p *panel) renderMonitoringCatalog(w http.ResponseWriter, r *http.Request, s panelSession, v panelPage, queryErr error) {
	if queryErr != nil {
		f := localCatalogFailure(queryErr)
		setHumanCatalogFailure(&v, f)
		p.render(w, r, v, f.Status)
		return
	}
	ops, c := v.Ops, v.Ops.MonitoringCatalog
	ctx, cancel := p.operationContext(r)
	defer cancel()
	store := p.backup.store
	q := ops.Query
	var failure *humanCatalogFailure
	var next string
	switch c.View {
	case "observers", "targets":
		// The shared public policy, including target identities, is Owner-only.
		if s.Human != nil || v.Human || v.Offline {
			failure = monitoringReadFailure(w, controller.ErrDenied)
			break
		}
		overview, err := store.ReadAutomaticChecks(ctx)
		if err != nil {
			failure = monitoringReadFailure(w, err)
			break
		}
		ops.Automatic, ops.AsOf = automaticSummary(overview), overview.AsOf
		c.CanList = true
	case "collection", "traffic":
		if e := p.loadMonitoringFleet(ctx, &v, s); e != nil {
			failure = monitoringReadFailure(w, e)
			break
		}
		c.CanList = true
		next = ops.MonitoringFleet.Nodes.NextCursor
	case "incidents", "quality":
		if c.View == "quality" {
			failure = p.loadQuality(w, ctx, s, &v)
		} else {
			failure = p.loadMonitoringIncidents(w, ctx, s, &v)
		}
		if failure != nil {
			setHumanCatalogFailure(&v, failure)
			p.render(w, r, v, failure.Status)
			return
		}
		p.render(w, r, v, http.StatusOK)
		return
	case "engines":
		c.CanList = !v.Human || v.HumanView.CanResources
		var page controller.MonitoringInstancePage
		var e error
		if s.Human != nil {
			page, e = p.humanAccess.ReadMonitoringInstances(ctx, *s.Human, q)
		} else {
			page, e = store.ReadMonitoringInstances(ctx, q)
		}
		if errors.Is(e, controller.ErrDenied) && v.Human && v.HumanView.CanEngineDiscovery {
			ops.InstanceInventoryDenied = true
			ops.MonitoringInstances = &controller.MonitoringInstancePage{}
			p.loadEngineDiscovery(ctx, r, &v, s, q)
			if v.EngineDiscovery != nil {
				ops.AsOf = v.EngineDiscovery.AsOf
			}
		} else if e != nil {
			failure = monitoringReadFailure(w, e)
		} else {
			ops.MonitoringInstances, ops.AsOf, next = &page, page.AsOf, page.NextCursor
			p.loadEngineDiscovery(ctx, r, &v, s, q)
		}
	case "connections":
		c.CanList = !v.Human || v.HumanView.CanConnections
		if c.ID != "" {
			sel := controller.ConnectionSelection{Kind: c.Kind, ID: c.ID}
			var detail controller.ConnectionDetail
			detail, failure = monitoringCatalogRead(p, ctx, s, w, "connection_detail", sel, func() (controller.ConnectionDetail, error) {
				return store.ReadConnectionDetail(ctx, sel)
			})
			if failure == nil {
				ops.Connection, ops.AsOf = &detail, detail.Evidence.AsOf
				p.readAutomaticChecks(ctx, &v)
			}
		} else if c.CanList {
			var page controller.BrowsePage[controller.ConnectionSummary]
			page, failure = monitoringCatalogRead(p, ctx, s, w, "connections", humanBrowseInput(q), func() (controller.BrowsePage[controller.ConnectionSummary], error) {
				return store.ListConnections(ctx, q)
			})
			ops.Connections, ops.AsOf, next = page.Items, page.AsOf, page.NextCursor
		}
	case "services":
		c.CanList = !v.Human || v.HumanView.CanServices
		if c.ID != "" {
			sel := controller.ServiceSelection{ID: c.ID, Monitoring: true}
			var detail controller.ServiceView
			detail, failure = monitoringCatalogRead(p, ctx, s, w, "service", sel, func() (controller.ServiceView, error) {
				return store.ReadServiceMonitoring(ctx, sel.ID, sel.Revision)
			})
			if failure == nil {
				ops.Service, ops.AsOf = &detail, detail.AsOf
			}
		} else if c.CanList {
			var page controller.BrowsePage[controller.ServiceSummary]
			page, failure = monitoringCatalogRead(p, ctx, s, w, "services", humanBrowseInput(q), func() (controller.BrowsePage[controller.ServiceSummary], error) {
				return store.ListServices(ctx, q)
			})
			ops.Services, ops.AsOf, next = page.Items, page.AsOf, page.NextCursor
		}
	case "paths":
		c.CanList = !v.Human || v.HumanView.Selected.Allows("path_runs", "*", "*", "")
		if c.ID != "" {
			var detail controller.PathRunView
			detail, failure = monitoringCatalogRead(p, ctx, s, w, "path_run", map[string]string{"id": c.ID}, func() (controller.PathRunView, error) {
				return store.PathRun(ctx, c.ID)
			})
			if failure == nil {
				ops.PathRun, ops.AsOf = &detail, detail.AsOf
				if c.Dependency != nil {
					c.PathMatches = controller.PathRunDependencyDirections(detail.Intent, *c.Dependency)
				}
				if c.Compare != "" {
					var other controller.PathRunView
					other, failure = monitoringCatalogRead(p, ctx, s, w, "path_run", map[string]string{"id": c.Compare}, func() (controller.PathRunView, error) {
						return store.PathRun(ctx, c.Compare)
					})
					if failure == nil {
						ops.PathCompare = &other
					}
				}
			}
		} else if c.CanList {
			var page controller.BrowsePage[controller.PathRunSummary]
			page, failure = monitoringCatalogRead(p, ctx, s, w, "path_runs", humanBrowseInput(q), func() (controller.BrowsePage[controller.PathRunSummary], error) {
				return store.ListPathRuns(ctx, q)
			})
			ops.PathRuns, ops.AsOf, next = page.Items, page.AsOf, page.NextCursor
		}
	}
	if failure != nil {
		// Never present an incomplete/denied read as an empty catalog.
		ops.Connections, ops.Services, ops.PathRuns = nil, nil, nil
		setHumanCatalogFailure(&v, failure)
		p.render(w, r, v, failure.Status)
		return
	}
	if c.View == "paths" {
		var ids []string
		for _, run := range ops.PathRuns {
			ids = append(ids, run.Sender, run.Receiver)
			for _, match := range run.Matches {
				ids = append(ids, match.Sender, match.Receiver)
			}
		}
		if ops.PathRun != nil {
			ids = append(ids, pathIntentNodes(ops.PathRun.Intent)...)
		}
		if ops.PathCompare != nil {
			ids = append(ids, pathIntentNodes(ops.PathCompare.Intent)...)
		}
		if s.Human != nil {
			ops.PathNodeNames, _ = p.humanAccess.PathNodeNames(ctx, *s.Human, ids)
		} else {
			ops.PathNodeNames, _ = store.PathNodeNames(ctx, ids)
		}
	}
	ops.ReadComplete = c.ID != "" || c.CanList
	if next != "" {
		q.Cursor = next
		values := q.Values()
		values.Set("view", c.View)
		ops.Next = "?" + values.Encode()
	}
	p.render(w, r, v, http.StatusOK)
}
