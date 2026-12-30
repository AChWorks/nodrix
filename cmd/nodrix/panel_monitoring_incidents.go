package main

import (
	"context"
	"net/http"
	"net/url"
	"strconv"

	"github.com/AChWorks/nodrix/internal/controller"
)

// List and timeline are separate Controller-wide reads.
type panelIncidentRead struct {
	Query         controller.IncidentBrowseQuery
	TimelineQuery *controller.IncidentTimelineQuery
	Domains       *controller.BrowsePage[controller.IncidentDomainReport]
	Timeline      *controller.IncidentTimeline
}

func monitoringIncidentQuery(values url.Values) (*panelIncidentRead, error) {
	v := &panelIncidentRead{}
	values.Del("view")
	if values.Has("lang") {
		if l := values["lang"]; len(l) != 1 || (l[0] != "en" && l[0] != "fa") {
			return v, controller.ErrBrowseQuery
		}
		values.Del("lang")
	}
	for _, k := range []string{"policy", "revision", "node", "resource", "state"} {
		if a := values[k]; len(a) == 1 && a[0] == "" {
			values.Del(k)
		}
	}
	if !values.Has("limit") {
		values.Set("limit", "25")
	}
	if values.Has("domain") {
		q, e := controller.ParseIncidentTimelineQuery(values.Encode())
		v.TimelineQuery = &q
		return v, e
	}
	q, e := controller.ParseIncidentBrowseQuery(values.Encode())
	v.Query = q
	return v, e
}
func incidentBrowseValues(q controller.IncidentBrowseQuery) url.Values {
	v := url.Values{"view": {"incidents"}}
	for k, x := range map[string]string{"node": q.Node, "resource": q.Resource, "policy": q.PolicyID, "revision": q.Revision, "state": q.State, "cursor": q.Cursor} {
		if x != "" {
			v.Set(k, x)
		}
	}
	if q.Limit > 0 {
		v.Set("limit", strconv.FormatInt(q.Limit, 10))
	}
	return v
}
func incidentTimelineURL(human bool, policy, revision, domain string) string {
	return monitoringBase(human) + "?" + url.Values{"view": {"incidents"}, "policy": {policy}, "revision": {revision}, "domain": {domain}}.Encode()
}
func incidentListURL(human bool, policy, revision string) string {
	return monitoringBase(human) + "?" + incidentBrowseValues(controller.IncidentBrowseQuery{PolicyID: policy, Revision: revision}).Encode()
}
func (p *panel) loadMonitoringIncidents(w http.ResponseWriter, ctx context.Context, s panelSession, v *panelPage) *humanCatalogFailure {
	x := v.Ops.MonitoringIncidents
	if q := x.TimelineQuery; q != nil {
		values := url.Values{"policy": {q.PolicyID}, "revision": {q.Revision}, "domain": {q.DomainKey}, "after_sequence": {strconv.FormatInt(q.AfterSequence, 10)}, "limit": {strconv.FormatInt(q.Limit, 10)}}
		report, f := monitoringCatalogRead(p, ctx, s, w, "incident_transitions", map[string]string{"query": values.Encode()}, func() (controller.IncidentTimeline, error) { return p.backup.store.ReadIncidentTimeline(ctx, *q) })
		if f != nil {
			return f
		}
		x.Timeline = &report
		v.Ops.AsOf = report.AsOf
		if report.NextAfterSequence != nil {
			values.Set("view", "incidents")
			values.Set("after_sequence", strconv.FormatInt(*report.NextAfterSequence, 10))
			v.Ops.Next = "?" + values.Encode()
		}
	} else {
		q := x.Query
		values := incidentBrowseValues(q)
		values.Del("view")
		page, f := monitoringCatalogRead(p, ctx, s, w, "incidents", map[string]string{"query": values.Encode()}, func() (controller.BrowsePage[controller.IncidentDomainReport], error) {
			return p.backup.store.ListIncidentDomains(ctx, q)
		})
		if f != nil {
			return f
		}
		x.Domains = &page
		v.Ops.AsOf = page.AsOf
		if page.NextCursor != "" {
			q.Cursor = page.NextCursor
			v.Ops.Next = "?" + incidentBrowseValues(q).Encode()
		}
	}
	v.Ops.ReadComplete = true
	return nil
}
