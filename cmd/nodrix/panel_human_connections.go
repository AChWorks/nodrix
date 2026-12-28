package main

import (
	"net/http"

	"github.com/AChWorks/nodrix/internal/controller"
)

// The existing typed catalog authorizes all participants, including
// historical members. These GET routes only present retained evidence;
// they neither submit a native operation nor advance a reviewed plan.
func (p *panel) humanConnections(w http.ResponseWriter, r *http.Request, s panelSession) {
	v, ok := p.humanCatalogPage(w, r, s, "connections", connectionBase(true))
	if !ok {
		return
	}
	q, err := opQuery(r, "connections")
	if q.State == "" {
		q.State = "active"
	}
	v.Ops.Query = q
	if err != nil {
		setHumanCatalogFailure(&v, localCatalogFailure(err))
		p.render(w, r, v, http.StatusUnprocessableEntity)
		return
	}
	ctx, cancel := p.operationContext(r)
	defer cancel()
	page, failure := humanCatalogCall[controller.BrowsePage[controller.ConnectionSummary]](p, ctx, s, "connections", humanBrowseInput(q))
	if failure != nil {
		setHumanCatalogFailure(&v, failure)
		p.render(w, r, v, failure.Status)
		return
	}
	v.Ops.Connections, v.Ops.AsOf, v.Ops.ReadComplete = page.Items, page.AsOf, true
	v.Ops.Next = nextBrowse(q, page.NextCursor)
	p.render(w, r, v, http.StatusOK)
}

func (p *panel) humanConnectionDetail(w http.ResponseWriter, r *http.Request, s panelSession) {
	v, ok := p.humanCatalogPage(w, r, s, "connection_detail", connectionBase(true))
	if !ok {
		return
	}
	sel := controller.ConnectionSelection{Kind: r.PathValue("kind"), ID: r.PathValue("id")}
	if raw := r.URL.Query().Get("revision"); raw != "" {
		var err error
		sel.Revision, err = catalogRevision(raw)
		if err != nil {
			setHumanCatalogFailure(&v, localCatalogFailure(err))
			p.render(w, r, v, http.StatusUnprocessableEntity)
			return
		}
	}
	ctx, cancel := p.operationContext(r)
	defer cancel()
	detail, detailFailure := humanCatalogCall[controller.ConnectionDetail](p, ctx, s, "connection_detail", sel)
	if detailFailure == nil {
		v.Ops.Connection = &detail
	}
	// A connection observation and durable workflow history have
	// independent grants. Present whichever typed observation succeeds.
	// Historical group selection does not imply a current workflow read.
	if sel.Kind == "workflow" && sel.Revision == 0 {
		status, statusFailure := humanCatalogCall[controller.CreationOwnerStatus](p, ctx, s, "creation_status", map[string]string{"id": sel.ID})
		if statusFailure == nil {
			v.Ops.ConnectionStatus = &status
		}
		v.Ops.ConnectionStatusFailure = statusFailure
	}
	if v.Ops.Connection == nil && v.Ops.ConnectionStatus == nil {
		setHumanCatalogFailure(&v, detailFailure)
		p.render(w, r, v, detailFailure.Status)
		return
	}
	v.Ops.ConnectionEvidenceFailure = detailFailure
	v.Ops.ReadComplete = detailFailure == nil && v.Ops.ConnectionStatusFailure == nil
	p.fillConnectionTraffic(ctx, r, s, &v)
	p.fillConnectionCorrection(ctx, s, &v)
	p.render(w, r, v, http.StatusOK)
}
