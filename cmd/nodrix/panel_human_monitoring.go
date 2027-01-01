package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/url"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/diagnostic"
)

// Each observation is independently authorized by the existing typed
// registry. Failure is not evidence of an empty or healthy node.
type humanMonitoringReads struct {
	Capacity, Streams, History, Collection *humanCatalogFailure
}

func (p *panel) humanMonitoring(w http.ResponseWriter, r *http.Request, s panelSession) {
	v, ok := p.humanCatalogPage(w, r, s, "monitoring", "/human/monitoring")
	if !ok {
		return
	}
	ops := v.Ops
	if handled, err := monitoringCatalogQuery(r, ops); handled {
		p.renderMonitoringCatalog(w, r, s, v, err)
		return
	}
	values, err := monitoringQuery(r, ops)
	if err != nil {
		f := localCatalogFailure(err)
		setHumanCatalogFailure(&v, f)
		p.render(w, r, v, f.Status)
		return
	}
	node, resource := ops.Query.Node, ops.Resource
	ctx, cancel := p.operationContext(r)
	defer cancel()
	if node == "" {
		// No inventory grant is needed to retain the exact telemetry
		// form. The fleet itself uses the current session's list scope.
		if v.HumanView.CanNodes {
			if err := p.loadMonitoringFleet(ctx, &v, s); err != nil && !errors.Is(err, controller.ErrDenied) {
				p.humanFailure(w, r, v, err)
				return
			}
		}
		p.loadFleetQuality(w, ctx, &v, s)
		p.render(w, r, v, http.StatusOK)
		return
	}
	input := func(key string, resource string) map[string]string {
		q := url.Values{"limit": {"25"}}
		if cursor := values.Get(key); cursor != "" {
			q.Set("cursor", cursor)
		}
		if resource != "" {
			q.Set("resource", resource)
		}
		if key != "streams_cursor" {
			q.Set("order", "desc")
			monitoringTimeValues(q, values)
		}
		return map[string]string{"node": node, "query": q.Encode()}
	}
	// This redacted startup/worker report is node inventory evidence.
	// Do not require inventory scope for an exact telemetry read or
	// disclose it through history/capacity alone.
	reads := &humanMonitoringReads{}
	ops.Monitoring = reads
	if v.HumanView.Selected != nil && v.HumanView.Selected.Allows("node", node, "*", "") {
		if n, e := p.humanAccess.ReadMonitoringNode(ctx, *s.Human, node); e == nil {
			ops.MonitoringNode = &n
		} else {
			reads.Collection = monitoringReadFailure(w, e)
		}
	}
	capacity, failure := humanCatalogCall[controller.CapacityPage](p, ctx, s, "capacity", input("capacity_cursor", ""))
	reads.Capacity = failure
	if failure == nil {
		ops.Capacity = capacity.Observations
		ops.CapacityNext = monitoringNext(node, resource, "capacity_cursor", capacity.NextCursor, values)
	}
	streams, failure := humanCatalogCall[controller.TelemetryStreamPage](p, ctx, s, "streams", input("streams_cursor", ""))
	reads.Streams = failure
	if failure == nil {
		ops.Streams = streams.Streams
		ops.StreamNext = monitoringNext(node, resource, "streams_cursor", streams.NextCursor, values)
	}
	var history controller.TelemetryHistoryPage
	if ops.MonitoringRatesEnabled {
		report, e := p.humanAccess.ReadMonitoringRates(ctx, *s.Human, node, input("history_cursor", resource)["query"], ops.MonitoringRateAnchor)
		if e == nil {
			ops.MonitoringRates = &report
			history = report.Page
			failure = nil
		} else {
			failure = monitoringReadFailure(w, e)
		}
	} else {
		history, failure = humanCatalogCall[controller.TelemetryHistoryPage](p, ctx, s, "history", input("history_cursor", resource))
	}
	reads.History = failure
	if failure == nil {
		ops.History = history.Observations
		ops.HistoryNext = monitoringNext(node, resource, "history_cursor", history.NextCursor, values)
	}
	ops.ReadComplete = reads.Capacity == nil && reads.Streams == nil && reads.History == nil
	if reads.Capacity != nil && reads.Streams != nil && reads.History != nil && ops.MonitoringNode == nil {
		setHumanCatalogFailure(&v, reads.History)
		p.render(w, r, v, reads.History.Status)
		return
	}
	p.render(w, r, v, http.StatusOK)
}

func monitoringReadFailure(w http.ResponseWriter, e error) *humanCatalogFailure {
	d := diagnostic.Describe(e)
	status := http.StatusServiceUnavailable
	switch {
	case errors.Is(e, controller.ErrDenied):
		status = http.StatusForbidden
	case errors.Is(e, controller.ErrBrowseQuery), d.Class == "validation":
		status = http.StatusUnprocessableEntity
		d.Class = "validation"
	}
	requestID := w.Header().Get(diagnostic.RequestIDHeader)
	slog.Warn("panel monitoring read failed", "request_id", requestID, "stage", d.Stage, "class", d.Class)
	return &humanCatalogFailure{Status: status, RequestID: requestID, Stage: d.Stage, Class: d.Class, Outcome: "read_failed"}
}

// The landing page and exact telemetry forms share the existing Owner
// and Human read paths. Fleet failure never synthesizes an empty page.
func (p *panel) loadMonitoringFleet(ctx context.Context, v *panelPage, s panelSession) error {
	var page controller.MonitoringFleetPage
	var err error
	if s.Human != nil {
		page, err = p.humanAccess.ReadMonitoringFleet(ctx, *s.Human, v.Ops.Query)
	} else {
		page, err = p.backup.store.ReadMonitoringFleet(ctx, v.Ops.Query)
	}
	if err != nil {
		return err
	}
	v.Ops.MonitoringFleet = &page
	v.Ops.AsOf = page.Nodes.AsOf
	v.Ops.Next = nextBrowse(v.Ops.Query, page.Nodes.NextCursor)
	return nil
}

func (p *panel) humanDoctor(w http.ResponseWriter, r *http.Request, s panelSession) {
	v, ok := p.humanCatalogPage(w, r, s, "diagnosis", "/human/resources")
	if !ok {
		return
	}
	v.Ops.Form = map[string]string{}
	q, err := doctorQuery(r, v.Ops, p.backup.store)
	if err != nil {
		f := localCatalogFailure(err)
		setHumanCatalogFailure(&v, f)
		p.render(w, r, v, f.Status)
		return
	}
	ctx, cancel := p.operationContext(r)
	defer cancel()
	report, failure := humanCatalogCall[controller.DoctorReport](p, ctx, s, "diagnosis", q)
	if failure != nil {
		setHumanCatalogFailure(&v, failure)
		p.render(w, r, v, failure.Status)
		return
	}
	setDoctorReport(v.Ops, report)
	p.render(w, r, v, http.StatusOK)
}

// Exact probe reads have their own grant and dependency checks. Diagnosis
// access alone must never imply access to a later selected observation.
func (p *panel) humanProbe(w http.ResponseWriter, r *http.Request, s panelSession) {
	v, ok := p.humanCatalogPage(w, r, s, "probe_detail", "/human/monitoring")
	if !ok {
		return
	}
	v.Ops.Form = map[string]string{"node": r.PathValue("node"), "id": r.PathValue("id")}
	values, err := probePageQuery(r, v.Ops, probePolicyFields, nil)
	if err == nil {
		var policy controller.DiscoveryPolicy
		policy, err = p.backup.store.ParseDiscoveryPolicy(values.Encode())
		if err == nil {
			setProbePolicy(v.Ops.Form, policy)
			ctx, cancel := p.operationContext(r)
			defer cancel()
			report, failure := humanCatalogCall[controller.ProbeReport](p, ctx, s, "probe", map[string]string{
				"node": v.Ops.Form["node"], "id": v.Ops.Form["id"], "query": values.Encode(),
			})
			if failure != nil {
				setHumanCatalogFailure(&v, failure)
				p.render(w, r, v, failure.Status)
				return
			}
			v.Ops.Probe, v.Ops.ReadComplete = &report, true
			if v.HumanView.Selected != nil && v.HumanView.Selected.Allows("probe_definition", report.Node, report.Resource, "") {
				definition, definitionFailure := humanCatalogCall[controller.ProbeDefinitionRow](p, ctx, s, "probe_definition", map[string]string{
					"node": report.Node, "id": report.ID,
				})
				if definitionFailure == nil {
					v.Ops.ProbeDefinition = &definition
				}
			}
			p.render(w, r, v, http.StatusOK)
			return
		}
	}
	f := localCatalogFailure(controller.ErrBrowseQuery)
	setHumanCatalogFailure(&v, f)
	p.render(w, r, v, f.Status)
}
