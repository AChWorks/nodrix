package main

import (
	"context"
	"crypto/hmac"
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// The ordinary form is shared with Owner. Advisory reads have their own
// independent grants; none is a prerequisite to an authorized preview,
// confirmation, or logical save.
func (p *panel) fillHumanConnectionDraft(ctx context.Context, s panelSession, d *panelConnectionDraft) {
	defer qualifyConnectionChoices(d)
	d.Capabilities = nil
	nodes, failed := humanCatalogCall[controller.BrowsePage[protocol.NodeInventory]](p, ctx, s, "nodes", humanBrowseInput(controller.BrowseQuery{Limit: 25}))
	if failed == nil {
		d.Nodes = nodes.Items
	} else {
		d.AdvisoryIncomplete = true
	}
	for _, node := range []string{d.Values.Get("node_a"), d.Values.Get("node_b")} {
		if !protocol.ValidID(node) {
			continue
		}
		discovery, failed := humanCatalogCall[controller.NodeDiscovery](p, ctx, s, "capabilities", map[string]string{"node": node})
		if failed == nil {
			d.Capabilities = append(d.Capabilities, connectionCapability(node, &discovery))
		} else {
			d.AdvisoryIncomplete = true
			d.Capabilities = append(d.Capabilities, connectionCapability(node, nil))
		}
	}
	transfer := d.Values.Get("transfer")
	fillConnectionReuseChoices(d, func(q controller.BrowseQuery) (controller.BrowsePage[controller.InspectSelection], error) {
		return p.humanAccess.ConnectionReuseSelections(ctx, *s.Human, q, transfer != "" && transfer != "none")
	})
}

func humanConnectionServiceURL(v *panelHumanView, sel controller.InspectSelection) string {
	if v.CanServices {
		return serviceBase(true) + "?" + url.Values{"attach": {selectionJSON(sel)}}.Encode()
	}
	return serviceEditLink(true, "", selectionJSON(sel))
}

func humanConnectionCanCorrect(v *panelHumanView, status *controller.CreationOwnerStatus) bool {
	// A presentation hint only. The native operation owns eligibility,
	// including revision, remaining effects, principal and current grants.
	if v == nil || v.Selected == nil || !v.CanConnectionCorrect || status == nil ||
		status.Plan.HumanAuthority == nil || status.Plan.HumanAuthority.Account != v.Selected.ID {
		return false
	}
	return len(status.CorrectionRemainingStages()) != 0
}

func (p *panel) humanConnectionPage(w http.ResponseWriter, r *http.Request, s panelSession) (panelPage, bool) {
	v, ok := p.humanCatalogPage(w, r, s, "connection_new", connectionBase(true))
	if ok {
		catalogLanguageLinks(&v, connectionBase(true)+"/new")
	}
	return v, ok
}

func (p *panel) humanConnectionNew(w http.ResponseWriter, r *http.Request, s panelSession) {
	v, ok := p.humanConnectionPage(w, r, s)
	if !ok {
		return
	}
	if !v.HumanView.CanConnectionNew {
		setHumanCatalogFailure(&v, &humanCatalogFailure{Status: http.StatusForbidden, Class: "denied"})
		p.render(w, r, v, http.StatusForbidden)
		return
	}
	d := newPanelConnectionDraft(r.URL.Query())
	ctx, cancel := p.operationContext(r)
	defer cancel()
	p.fillHumanConnectionDraft(ctx, s, d)
	p.fillConnectionSuggestions(ctx, s, d, true)
	v.Ops.ConnectionDraft = d
	catalogLanguageLinks(&v, connectionBase(true)+"/new?"+r.URL.Query().Encode())
	p.render(w, r, v, http.StatusOK)
}

func humanConnectionSignature(s panelSession, revision, raw string) string {
	return operationSignature(s.ViewKey, "human-connection\x00"+revision+"\x00"+raw)
}

func prepareHumanConnection(d *panelConnectionDraft, review controller.CreationOwnerReview, s panelSession, revision string) error {
	raw, err := json.Marshal(review)
	if err != nil {
		return err
	}
	d.Review, d.Raw, d.ReviewRevision = &review, string(raw), revision
	d.Signature = humanConnectionSignature(s, revision, d.Raw)
	return nil
}

// Locale switches retain only submitted values and the exact prepared
// view, never scoped list or capability observations. Current account
// revision protects presentation, not the native confirmation contract.
type humanConnectionView struct {
	Batch                                   bool                            `json:",omitempty"`
	BatchResult                             *controller.CreationBatchResult `json:",omitempty"`
	AccountRevision                         string
	Values                                  url.Values
	Raw, Signature, ReviewRevision, Outcome string
	Group                                   *controller.ConnectionChange
	Failure                                 *humanCatalogFailure
}

func (p *panel) renderHumanConnection(w http.ResponseWriter, r *http.Request, s panelSession, v panelPage, d *panelConnectionDraft, failure *humanCatalogFailure, revision string) {
	status := http.StatusOK
	if failure != nil {
		status = failure.Status
		setHumanCatalogFailure(&v, failure)
		if failure.Outcome == "submission_unknown" {
			v.ErrorGuidance = panelText(v.Lang, "ops_guidance_submission")
		}
	}
	// Do not echo a formerly authorized server review after scope change.
	// Confirmation itself always calls the actual current native authority.
	fresh := &panelHumanView{Base: v.HumanView.Base, Back: v.HumanView.Back}
	if err := p.ownHumanView(r, s, fresh); err != nil {
		p.humanFailure(w, r, v, err)
		return
	}
	v.HumanView = fresh
	if d != nil && failure == nil && fresh.Selected.Revision != revision {
		failure = &humanCatalogFailure{Status: http.StatusConflict, Class: "conflict"}
		status = failure.Status
		setHumanCatalogFailure(&v, failure)
	}
	if d != nil && (failure == nil || status != http.StatusForbidden) && fresh.Selected.Revision == revision {
		if d.Review == nil && d.Batch == nil && d.Group == nil && d.Values != nil {
			ctx, cancel := p.operationContext(r)
			p.fillHumanConnectionDraft(ctx, s, d)
			if d.Suggestions == nil {
				p.fillConnectionSuggestions(ctx, s, d, false)
			}
			cancel()
		}
		v.Ops.ConnectionDraft = d
		view := humanConnectionView{Batch: d.Batch != nil, BatchResult: d.BatchResult, AccountRevision: revision, Values: d.Values, Raw: d.Raw, Signature: d.Signature, ReviewRevision: d.ReviewRevision, Outcome: d.Outcome, Group: d.Group, Failure: failure}
		if raw, err := json.Marshal(view); err == nil && s.ViewKey != "" && (view.Values != nil || view.Raw != "" || view.Group != nil) {
			v.ViewState = string(raw)
			v.ViewSignature = viewSignature(s.ViewKey, "human-connection:"+v.ViewState)
		}
	}
	p.render(w, r, v, status)
}

// Shared language route dispatches this signed presentation-only state
// separately from the existing service/node metadata state.
func (p *panel) humanConnectionLanguage(w http.ResponseWriter, r *http.Request, s panelSession, raw, signature string) bool {
	if s.ViewKey == "" || !hmac.Equal([]byte(viewSignature(s.ViewKey, "human-connection:"+raw)), []byte(signature)) {
		return false
	}
	var view humanConnectionView
	if json.Unmarshal([]byte(raw), &view) != nil || view.AccountRevision == "" {
		http.Error(w, panelText(panelLang(r), "selection_changed"), http.StatusBadRequest)
		return true
	}
	v, ok := p.humanConnectionPage(w, r, s)
	if !ok {
		return true
	}
	if view.AccountRevision != v.HumanView.Selected.Revision {
		setHumanCatalogFailure(&v, &humanCatalogFailure{Status: http.StatusConflict, Class: "conflict"})
		p.render(w, r, v, http.StatusConflict)
		return true
	}
	d := &panelConnectionDraft{Values: view.Values, Group: view.Group, Raw: view.Raw, Signature: view.Signature, ReviewRevision: view.ReviewRevision, Outcome: view.Outcome}
	if view.Batch {
		if !d.verifyBatch(s) {
			http.Error(w, panelText(panelLang(r), "selection_changed"), http.StatusBadRequest)
			return true
		}
		d.setBatchResult(view.BatchResult, s)
	} else if view.Raw != "" {
		var review controller.CreationOwnerReview
		if !hmac.Equal([]byte(humanConnectionSignature(s, view.ReviewRevision, view.Raw)), []byte(view.Signature)) || json.Unmarshal([]byte(view.Raw), &review) != nil {
			http.Error(w, panelText(panelLang(r), "selection_changed"), http.StatusBadRequest)
			return true
		}
		d.Review = &review
	} else if view.Group == nil {
		d = newPanelConnectionDraft(view.Values)
	}
	p.renderHumanConnection(w, r, s, v, d, view.Failure, view.AccountRevision)
	return true
}

func (p *panel) humanConnectionPreview(w http.ResponseWriter, r *http.Request, s panelSession) {
	if !panelForm(w, r, s) {
		return
	}
	v, ok := p.humanConnectionPage(w, r, s)
	if !ok {
		return
	}
	revision := v.HumanView.Selected.Revision
	d, editing, apply, rowErr := postedConnectionDraft(r.PostForm, v.HumanView.CanConnectionNew)
	if editing || strings.HasSuffix(r.URL.Path, "/suggest") {
		if !v.HumanView.CanConnectionNew {
			p.renderHumanConnection(w, r, s, v, nil, &humanCatalogFailure{Status: http.StatusForbidden, Class: "denied"}, revision)
			return
		}
		ctx, cancel := p.operationContext(r)
		p.fillConnectionSuggestions(ctx, s, d, apply)
		cancel()
		var failure *humanCatalogFailure
		if rowErr != nil {
			failure = localCatalogFailure(rowErr)
		}
		p.renderHumanConnection(w, r, s, v, d, failure, revision)
		return
	}
	if d.Values.Has(stagedPath) {
		draft, err := d.batchDraft()
		var failure *humanCatalogFailure
		if err != nil {
			failure = localCatalogFailure(err)
		} else {
			ctx, cancel := p.operationContext(r)
			review, failed := humanCatalogCall[controller.CreationBatchReview](p, ctx, s, "creation_batch_preview", draft)
			cancel()
			failure = failed
			if failure == nil {
				if err = d.prepareBatch(review, s, revision); err != nil {
					failure = localCatalogFailure(err)
				}
			}
		}
		p.renderHumanConnection(w, r, s, v, d, failure, revision)
		return
	}
	draft, err := connectionFormDraft(d.Values)
	var failure *humanCatalogFailure
	if err != nil {
		failure = localCatalogFailure(err)
	} else if !connectionHasEffects(draft) {
		// Preview is only the submitted logical association, not an
		// authorized save or a native Job. Use the verified session writer.
		group := connectionGroupDraft(draft, s.Human.WriterGeneration())
		d.Group = &group
	} else {
		ctx, cancel := p.operationContext(r)
		review, failed := humanCatalogCall[controller.CreationOwnerReview](p, ctx, s, "creation_pair_preview", draft)
		cancel()
		failure = failed
		if failure == nil {
			if err = prepareHumanConnection(d, review, s, revision); err != nil {
				failure = localCatalogFailure(err)
			}
		}
	}
	p.renderHumanConnection(w, r, s, v, d, failure, revision)
}

func (p *panel) humanConnectionConfirm(w http.ResponseWriter, r *http.Request, s panelSession) {
	if !panelForm(w, r, s) {
		return
	}
	v, ok := p.humanConnectionPage(w, r, s)
	if !ok {
		return
	}
	raw, sig, rev := r.PostForm.Get("prepared"), r.PostForm.Get("signature"), r.PostForm.Get("review_revision")
	if r.PostForm.Get("batch") == "yes" {
		d := &panelConnectionDraft{Raw: raw, Signature: sig, ReviewRevision: rev}
		if !d.verifyBatch(s) {
			p.renderHumanConnection(w, r, s, v, nil, localCatalogFailure(connectionFormError("Review the exact paths again.")), rev)
			return
		}
		if r.PostForm.Get("confirm") != "yes" {
			p.renderHumanConnection(w, r, s, v, d, localCatalogFailure(connectionFormError("Confirm the reviewed paths.")), rev)
			return
		}
		ctx, cancel := p.operationContext(r)
		defer cancel()
		result, failure := humanCatalogCall[controller.CreationBatchResult](p, ctx, s, "creation_batch_confirm", *d.Batch)
		if failure == nil {
			d.setBatchResult(&result, s)
		} else {
			d.Outcome = "submission_rejected"
			if failure.Outcome == "submission_unknown" {
				d.Outcome = "submission_uncertain"
			}
		}
		p.renderHumanConnection(w, r, s, v, d, failure, rev)
		return
	}
	var review controller.CreationOwnerReview
	if s.ViewKey == "" || rev == "" || !hmac.Equal([]byte(humanConnectionSignature(s, rev, raw)), []byte(sig)) || json.Unmarshal([]byte(raw), &review) != nil {
		p.renderHumanConnection(w, r, s, v, nil, localCatalogFailure(connectionFormError("Review the exact connection again.")), rev)
		return
	}
	d := &panelConnectionDraft{Review: &review, Raw: raw, Signature: sig, ReviewRevision: rev}
	if r.PostForm.Get("confirm") != "yes" {
		p.renderHumanConnection(w, r, s, v, d, localCatalogFailure(connectionFormError("Confirm the reviewed connection.")), rev)
		return
	}
	ctx, cancel := p.operationContext(r)
	defer cancel()
	plan, failure := humanCatalogCall[controller.CreationPlanRecord](p, ctx, s, "creation_confirm", review)
	if failure != nil {
		d.Outcome = "submission_rejected"
		if failure.Outcome == "submission_unknown" {
			d.Outcome = "submission_uncertain"
		}
		p.renderHumanConnection(w, r, s, v, d, failure, rev)
		return
	}
	p.humanConnectionReceipt(w, r, s, v, ctx, "workflow", plan.WorkflowID, plan.Revision, "connection_confirmed")
}

func (p *panel) humanConnectionCorrection(w http.ResponseWriter, r *http.Request, s panelSession) {
	if !panelForm(w, r, s) {
		return
	}
	v, ok := p.humanConnectionPage(w, r, s)
	if !ok {
		return
	}
	revision := v.HumanView.Selected.Revision
	draft, err := readConnectionCorrection(r.PostForm)
	d := &panelConnectionDraft{}
	var failure *humanCatalogFailure
	if err != nil {
		failure = localCatalogFailure(err)
	} else {
		ctx, cancel := p.operationContext(r)
		defer cancel()
		typed := hasCorrectionFields(r.PostForm)
		if typed {
			if err = applySignedCorrectionFields(s, &draft, r.PostForm); err != nil {
				failure = localCatalogFailure(err)
				failure.SelectionMessage = diagnostic.Describe(err).Cause
			}
		}
		if failure == nil {
			review, failed := humanCatalogCall[controller.CreationOwnerReview](p, ctx, s, "creation_correction_preview", draft)
			failure = failed
			if failure == nil {
				if err = prepareHumanConnection(d, review, s, revision); err != nil {
					failure = localCatalogFailure(err)
				}
			}
		}
		if typed && failure != nil && failure.Status != http.StatusForbidden {
			// Scoped read and account generation are rechecked. Keep
			// the values only on the same currently correctable revision.
			fresh := &panelHumanView{Base: v.HumanView.Base, Back: v.HumanView.Back}
			if e := p.ownHumanView(r, s, fresh); e == nil && fresh.Selected.Revision == revision {
				status, failed := humanCatalogCall[controller.CreationOwnerStatus](p, ctx, s, "creation_status", map[string]string{"id": draft.WorkflowID})
				if failed == nil && humanConnectionCanCorrect(fresh, &status) && status.Plan.Revision == draft.ExpectedPlanRevision && status.History.Revision == draft.ExpectedStageRevision {
					v.Page, v.HumanView = "connection_detail", fresh
					v.Ops.ConnectionStatus, v.Ops.CorrectionValues = &status, r.PostForm
					p.fillConnectionCorrection(ctx, s, &v)
					setHumanCatalogFailure(&v, failure)
					p.render(w, r, v, failure.Status)
					return
				}
			}
		}
	}
	if failure != nil {
		d = nil
	}
	p.renderHumanConnection(w, r, s, v, d, failure, revision)
}

func (p *panel) humanConnectionGroupSave(w http.ResponseWriter, r *http.Request, s panelSession) {
	if !panelForm(w, r, s) {
		return
	}
	v, ok := p.humanConnectionPage(w, r, s)
	if !ok {
		return
	}
	revision := v.HumanView.Selected.Revision
	change, err := readConnectionGroup(r.PostForm)
	if err == nil && r.PostForm.Get("confirm") != "yes" {
		err = connectionFormError("Confirm the selected metadata change.")
	}
	d := &panelConnectionDraft{Group: &change}
	if err != nil {
		p.renderHumanConnection(w, r, s, v, d, localCatalogFailure(err), revision)
		return
	}
	ctx, cancel := p.operationContext(r)
	defer cancel()
	saved, failure := humanCatalogCall[controller.ConnectionRecord](p, ctx, s, "connection_save", change)
	if failure != nil {
		p.renderHumanConnection(w, r, s, v, d, failure, revision)
		return
	}
	kind, key := "group", "connection_saved"
	if saved.Kind == "workflow" {
		kind, key = "workflow", "connection_name_saved"
	}
	p.humanConnectionReceipt(w, r, s, v, ctx, kind, saved.ID, saved.Revision, key)
}

func (p *panel) humanConnectionReceipt(w http.ResponseWriter, r *http.Request, s panelSession, v panelPage, ctx context.Context, kind, id string, revision int64, key string) {
	// Successful admission/save is distinct from optional independent
	// readback. Do not replace a known recorded receipt with a read error.
	_, readFailed := humanCatalogCall[controller.ConnectionDetail](p, ctx, s, "connection_detail", controller.ConnectionSelection{Kind: kind, ID: id})
	if readFailed != nil && kind == "workflow" {
		_, readFailed = humanCatalogCall[controller.CreationOwnerStatus](p, ctx, s, "creation_status", map[string]string{"id": id})
	}
	if readFailed == nil {
		p.flash(r, "connection_detail", key, id)
		p.redirect(w, r, connectionLink(true, kind, id))
		return
	}
	v.Notice, v.NoticeID = panelText(v.Lang, key), id+" / "+strconv.FormatInt(revision, 10)
	v.Ops.ConnectionReceipt = true
	v.Ops.ConnectionReceiptInitial = revision == 1 && (key == "connection_confirmed" || key == "connection_saved")
	p.render(w, r, v, http.StatusOK)
}
