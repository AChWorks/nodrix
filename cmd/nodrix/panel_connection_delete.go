package main

import (
	"crypto/hmac"
	"encoding/json"
	"net/http"

	"github.com/AChWorks/nodrix/internal/controller"
)

type panelConnectionDelete struct {
	Review         controller.ConnectionDeleteReview
	Raw, Signature string
}

func (p *panel) operationalConnectionDelete(w http.ResponseWriter, r *http.Request, s panelSession) {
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
	fail := func(err error) { p.fail(w, r, v, "connections.delete", err) }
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
		review, err := p.backup.store.PreviewPanelConnectionDelete(ctx, sel, p.cfg.Owner)
		if err != nil {
			fail(err)
			return
		}
		raw, err := json.Marshal(review)
		if err != nil {
			fail(err)
			return
		}
		v.Ops.ConnectionDelete = &panelConnectionDelete{Review: review, Raw: string(raw), Signature: operationSignature(s.ViewKey, "connection-delete\x00"+string(raw))}
		p.render(w, r, v, 200)
	case "confirm":
		raw, sig := r.PostForm.Get("prepared"), r.PostForm.Get("signature")
		var review controller.ConnectionDeleteReview
		if !hmac.Equal([]byte(operationSignature(s.ViewKey, "connection-delete\x00"+raw)), []byte(sig)) || json.Unmarshal([]byte(raw), &review) != nil || review.Selection.WorkflowID != id {
			fail(connectionFormError("Review the exact connection deletion again."))
			return
		}
		v.Ops.ConnectionDelete = &panelConnectionDelete{Review: review, Raw: raw, Signature: sig}
		if r.PostForm.Get("confirm") != "yes" {
			fail(connectionFormError("Confirm the reviewed connection deletion."))
			return
		}
		_, err := p.backup.store.ConfirmPanelConnectionDelete(ctx, review, p.cfg.Owner)
		if err != nil {
			fail(err)
			return
		}
		p.flash(r, "connection_detail", "connection_delete_confirmed", id)
		p.redirect(w, r, connectionURL("workflow", id))
	default:
		fail(connectionFormError("Choose a connection deletion action."))
	}
}
