package main

import (
	"crypto/hmac"
	"encoding/json"
	"net/http"

	"github.com/AChWorks/nodrix/internal/controller"
)

type panelConnectionRetirement struct {
	Review         controller.ConnectionRetirementReview
	Raw, Signature string
}

func (p *panel) operationalConnectionRetirement(w http.ResponseWriter, r *http.Request, s panelSession) {
	if !panelForm(w, r, s) {
		return
	}
	v, ok := p.livePage(w, r, s, "connection_detail")
	if !ok {
		return
	}
	ctx, cancel := p.operationContext(r)
	defer cancel()
	id := r.PathValue("id")
	fail := func(err error) { p.fail(w, r, v, "connections.retirement", err) }
	switch r.PostForm.Get("action") {
	case "review":
		if err := p.connectionDetail(ctx, &v, "workflow", id, 0); err != nil {
			fail(err)
			return
		}
		plan, err := catalogRevision(r.PostForm.Get("plan_revision"))
		if err != nil {
			fail(err)
			return
		}
		stage, err := catalogRevision(r.PostForm.Get("stage_revision"))
		if err != nil {
			fail(err)
			return
		}
		sel := controller.ConnectionRetirementSelection{WorkflowID: id, PlanRevision: plan, StageRevision: stage, WriterGeneration: r.PostForm.Get("writer_generation")}
		review, err := p.backup.store.PreviewPanelConnectionRetirement(ctx, sel, p.cfg.Owner)
		if err != nil {
			fail(err)
			return
		}
		raw, err := json.Marshal(review)
		if err != nil {
			fail(err)
			return
		}
		v.Ops.ConnectionRetirement = &panelConnectionRetirement{Review: review, Raw: string(raw), Signature: operationSignature(s.ViewKey, "connection-retirement\x00"+string(raw))}
		p.render(w, r, v, 200)
	case "confirm":
		raw, sig := r.PostForm.Get("prepared"), r.PostForm.Get("signature")
		var review controller.ConnectionRetirementReview
		if !hmac.Equal([]byte(operationSignature(s.ViewKey, "connection-retirement\x00"+raw)), []byte(sig)) || json.Unmarshal([]byte(raw), &review) != nil || review.Selection.WorkflowID != id {
			fail(connectionFormError("Review the exact connection retirement again."))
			return
		}
		v.Ops.ConnectionRetirement = &panelConnectionRetirement{Review: review, Raw: raw, Signature: sig}
		if r.PostForm.Get("confirm") != "yes" {
			fail(connectionFormError("Confirm the reviewed logical retirement."))
			return
		}
		_, err := p.backup.store.ConfirmPanelConnectionRetirement(ctx, review, r.PostForm.Get("mode"), p.cfg.Owner)
		if err != nil {
			fail(err)
			return
		}
		p.flash(r, "connection_detail", "connection_retired", id)
		p.redirect(w, r, connectionURL("workflow", id))
	default:
		fail(connectionFormError("Choose a connection retirement action."))
	}
}
