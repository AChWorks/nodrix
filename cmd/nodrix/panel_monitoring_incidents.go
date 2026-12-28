package main

import (
	"context"
	"net/http"
	"net/url"
	"strconv"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/diagnostic"
)

// Reuse the established historical reconciliation readers. Timeline is
// the existing Owner-only operation; Humans may browse only when the
// existing whole-controller incidents grant is present.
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
func incidentTimelineURL(policy, revision, domain string) string {
	return "/monitoring?" + url.Values{"view": {"incidents"}, "policy": {policy}, "revision": {revision}, "domain": {domain}}.Encode()
}
func incidentListURL(policy, revision string) string {
	return "/monitoring?" + incidentBrowseValues(controller.IncidentBrowseQuery{PolicyID: policy, Revision: revision}).Encode()
}
func (p *panel) loadMonitoringIncidents(w http.ResponseWriter, ctx context.Context, s panelSession, v *panelPage) *humanCatalogFailure {
	x := v.Ops.MonitoringIncidents
	if q := x.TimelineQuery; q != nil {
		if v.Human {
			return &humanCatalogFailure{Status: http.StatusForbidden, Class: "denied", Outcome: "request_rejected"}
		}
		report, e := p.backup.store.ReadIncidentTimeline(ctx, *q)
		if e != nil {
			f := monitoringReadFailure(w, e)
			if diagnostic.Describe(e).Class == "not_found" {
				f.Status = http.StatusNotFound
			}
			return f
		}
		x.Timeline = &report
		v.Ops.AsOf = report.AsOf
		if report.NextAfterSequence != nil {
			values := url.Values{"view": {"incidents"}, "policy": {q.PolicyID}, "revision": {q.Revision}, "domain": {q.DomainKey}, "after_sequence": {strconv.FormatInt(*report.NextAfterSequence, 10)}, "limit": {strconv.FormatInt(q.Limit, 10)}}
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
