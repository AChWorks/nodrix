package main

import (
	"context"
	"crypto/hmac"
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// These adapters expose the existing logical catalog (no native effects).
// The typed application registry owns every scope and transaction check.
type humanCatalogFailure struct {
	Status                           int
	RequestID, Stage, Class, Outcome string
	SelectionMessage                 string
	EntryRow                         missingBackhaulEntry `json:",omitempty"`
}

func humanCatalogCall[T any](p *panel, ctx context.Context, s panelSession, operation string, input any) (T, *humanCatalogFailure) {
	var out T
	raw, err := json.Marshal(input)
	if err != nil {
		return out, localCatalogFailure(err)
	}
	status, result := p.humanAccess.Invoke(ctx, *s.Human, operation, raw)
	if status == http.StatusOK {
		if value, ok := result.Result.(T); ok {
			return value, nil
		}
		return out, &humanCatalogFailure{Status: http.StatusServiceUnavailable, RequestID: result.RequestID, Class: "internal_error", Outcome: "read_failed"}
	}
	f := &humanCatalogFailure{Status: status, RequestID: result.RequestID, Outcome: result.Outcome}
	if result.Error != nil {
		f.Stage, f.Class = result.Error.Stage, result.Error.Class
		if (f.Stage == "creation.preview.bind_conflict" && f.Class == "validation") || (f.Class == "conflict" && (controller.IsCreationCleanupConflictDiagnostic(result.Error.Message) || controller.IsCreationRetainedMemberConflictDiagnostic(result.Error.Message))) {
			f.SelectionMessage = result.Error.Message
		}
	}
	return out, f
}

func localCatalogFailure(err error) *humanCatalogFailure {
	d := diagnostic.Describe(err)
	return &humanCatalogFailure{Status: http.StatusUnprocessableEntity, EntryRow: backhaulEntryRow(err), Stage: d.Stage, Class: "validation", Outcome: "request_rejected"}
}

func setHumanCatalogFailure(v *panelPage, f *humanCatalogFailure) {
	v.RequestID, v.FailureStage, v.FailureClass = f.RequestID, f.Stage, f.Class
	key, guidance := "read_unavailable", "ops_guidance_read"
	switch f.Status {
	case http.StatusForbidden:
		key, guidance = "human_owner_required", "ops_guidance_authority"
	case http.StatusConflict:
		key, guidance = "selection_changed", "catalog_draft_help"
	case http.StatusBadRequest, http.StatusUnprocessableEntity:
		key, guidance = "human_catalog_invalid", "catalog_draft_help"
	default:
		if f.Outcome == "submission_unknown" {
			key, guidance = "human_change_failed", "catalog_draft_help"
		}
	}
	v.Error, v.ErrorGuidance = panelText(v.Lang, key), panelText(v.Lang, guidance)
	if key := serviceValidationKey(f.Stage, f.Class); key != "" {
		v.Error, v.ErrorGuidance = panelText(v.Lang, key), panelText(v.Lang, "catalog_input_help")
	}
	if key := connectionBatchError(f.Stage, f.Class); key != "" {
		v.Error = panelText(v.Lang, key)
	}
	if connectionExistingEndpointMissing(f.Stage, f.Class) {
		v.Error = panelText(v.Lang, "connection_existing_endpoint_missing")
		v.ErrorGuidance = panelText(v.Lang, "connection_endpoint_help_existing")
	}
	if f.EntryRow > 0 {
		v.Error = f.EntryRow.message(v.Lang)
	}
	if f.SelectionMessage != "" {
		if controller.IsCreationCleanupConflictDiagnostic(f.SelectionMessage) {
			v.Error = panelText(v.Lang, "connection_cleanup_conflict") + ": " + f.SelectionMessage
			v.ErrorGuidance = panelText(v.Lang, "connection_cleanup_guidance")
		} else if controller.IsCreationRetainedMemberConflictDiagnostic(f.SelectionMessage) {
			v.Error = panelText(v.Lang, "selection_changed") + ": " + f.SelectionMessage
			v.ErrorGuidance = panelText(v.Lang, "connection_retained_member_guidance")
		} else if f.Stage == "creation.preview.bind_conflict" {
			v.Error = panelText(v.Lang, "connection_bind_conflict") + ": " + f.SelectionMessage
		} else {
			v.Error = v.Error + ": " + f.SelectionMessage
		}
	}
}

func catalogLanguageLinks(v *panelPage, path string) {
	u, err := url.Parse(path)
	if err != nil {
		return
	}
	q := u.Query()
	q.Set("lang", "en")
	u.RawQuery = q.Encode()
	v.LanguageEN = u.String()
	q.Set("lang", "fa")
	u.RawQuery = q.Encode()
	v.LanguageFA = u.String()
}

func (p *panel) humanCatalogPage(w http.ResponseWriter, r *http.Request, s panelSession, page, back string) (panelPage, bool) {
	v := p.humanPage(r, s, page)
	v.Ops = &panelOperations{}
	v.HumanView.Back = back
	if err := p.ownHumanView(r, s, v.HumanView); err != nil {
		p.humanFailure(w, r, v, err)
		return v, false
	}
	return v, true
}

func (p *panel) humanServices(w http.ResponseWriter, r *http.Request, s panelSession) {
	v, ok := p.humanCatalogPage(w, r, s, "services", serviceBase(true))
	if !ok {
		return
	}
	q := r.URL.Query()
	attach := q.Get("attach")
	q.Del("attach")
	copy := r.Clone(r.Context())
	u := *r.URL
	u.RawQuery = q.Encode()
	copy.URL = &u
	browse, err := opQuery(copy, "services")
	v.Ops.Query = browse
	if err == nil {
		v.Ops.ServiceAttachment, err = parseServiceAttach(attach)
	}
	if err != nil {
		setHumanCatalogFailure(&v, localCatalogFailure(err))
		p.render(w, r, v, http.StatusUnprocessableEntity)
		return
	}
	v.Ops.ServiceAttach = attach
	ctx, cancel := p.operationContext(r)
	defer cancel()
	page, failure := humanCatalogCall[controller.BrowsePage[controller.ServiceSummary]](p, ctx, s, "services", humanBrowseInput(browse))
	if failure != nil {
		setHumanCatalogFailure(&v, failure)
		p.render(w, r, v, failure.Status)
		return
	}
	v.Ops.ReadComplete, v.Ops.Services, v.Ops.AsOf = true, page.Items, page.AsOf
	if page.NextCursor != "" {
		browse.Cursor = page.NextCursor
		next := browse.Values()
		if attach != "" {
			next.Set("attach", attach)
		}
		v.Ops.Next = "?" + next.Encode()
	}
	p.render(w, r, v, http.StatusOK)
}

func (p *panel) humanServiceEdit(w http.ResponseWriter, r *http.Request, s panelSession) {
	v, ok := p.humanCatalogPage(w, r, s, "service_edit", serviceBase(true))
	if !ok {
		return
	}
	id := r.URL.Query().Get("id")
	revision := int64(0)
	var err error
	if raw := r.URL.Query().Get("revision"); raw != "" {
		revision, err = catalogRevision(raw)
	}
	var attachment *controller.InspectSelection
	if err == nil {
		attachment, err = parseServiceAttach(r.URL.Query().Get("attach"))
	}
	if err == nil && id == "" && revision != 0 {
		err = panelError("service.revision", "Select a service identity first.")
	}
	if err != nil {
		setHumanCatalogFailure(&v, localCatalogFailure(err))
		p.render(w, r, v, http.StatusUnprocessableEntity)
		return
	}
	ctx, cancel := p.operationContext(r)
	defer cancel()
	if id == "" {
		if !v.HumanView.CanServiceSave {
			setHumanCatalogFailure(&v, &humanCatalogFailure{Status: http.StatusForbidden, Class: "denied"})
			p.render(w, r, v, http.StatusForbidden)
			return
		}
		// A save-only grant must not require an additional list grant.
		v.Ops.ServiceDraft = newServiceDraft(s.Human.WriterGeneration())
	} else {
		view, failure := humanCatalogCall[controller.ServiceView](p, ctx, s, "service", controller.ServiceSelection{ID: id, Revision: revision})
		if failure != nil {
			setHumanCatalogFailure(&v, failure)
			p.render(w, r, v, failure.Status)
			return
		}
		v.Ops.Service = &view
		if v.HumanView.CanEditService(&view) {
			v.Ops.ServiceDraft = retainedServiceDraft(view)
		}
	}
	if v.Ops.ServiceDraft != nil {
		appendServiceAttachment(v.Ops.ServiceDraft, attachment)
	}
	p.render(w, r, v, http.StatusOK)
}

// The language-only view retains submitted form values and any scoped draft
// picker page. A current grant edit invalidates the presentation; it never
// changes the native save or retry contract.
type humanCatalogAttempt struct {
	AccountRevision string
	Node            string
	Metadata        *nodeMetadataDraft
	Service         *serviceDraft
	Failure         humanCatalogFailure
	DraftOnly       bool
}

func (attempt humanCatalogAttempt) validLanguageState() bool {
	return (attempt.Metadata == nil) != (attempt.Service == nil) &&
		((attempt.DraftOnly && attempt.Service != nil && attempt.Failure.Status == http.StatusOK) ||
			(!attempt.DraftOnly && (attempt.Failure.Status == 400 || attempt.Failure.Status == 409 || attempt.Failure.Status == 422 || attempt.Failure.Status == 503)))
}

func (p *panel) humanServiceSave(w http.ResponseWriter, r *http.Request, s panelSession) {
	if !panelForm(w, r, s) {
		return
	}
	v, ok := p.humanCatalogPage(w, r, s, "service_edit", serviceBase(true))
	if !ok {
		return
	}
	d, err := readServiceForm(r.PostForm)
	action := serviceFormAction(r.PostForm)
	if err == nil && action != "" && action != "save" {
		allowed := v.HumanView.Selected != nil && ((!d.Existing && d.Revision == "0" && v.HumanView.CanServiceSave) ||
			((d.Existing || d.Revision != "0") && v.HumanView.Selected.Allows("service_save", "*", "service:"+d.ID, "")))
		if !allowed {
			setHumanCatalogFailure(&v, &humanCatalogFailure{Status: http.StatusForbidden, Class: "denied"})
			p.render(w, r, v, http.StatusForbidden)
			return
		}
		ctx, cancel := p.operationContext(r)
		defer cancel()
		failure, e := p.serviceDraftAction(ctx, s, d, r.PostForm)
		if failure != nil {
			p.renderHumanCatalogAttempt(w, r, s, v, humanCatalogAttempt{AccountRevision: v.HumanView.Selected.Revision, Service: d, Failure: *failure})
			return
		}
		if e != nil {
			failure = localCatalogFailure(e)
			p.renderHumanCatalogAttempt(w, r, s, v, humanCatalogAttempt{AccountRevision: v.HumanView.Selected.Revision, Service: d, Failure: *failure})
			return
		}
		p.renderHumanCatalogAttempt(w, r, s, v, humanCatalogAttempt{
			AccountRevision: v.HumanView.Selected.Revision, Service: d,
			Failure: humanCatalogFailure{Status: http.StatusOK}, DraftOnly: true,
		})
		return
	}
	var change controller.ServiceChange
	if err == nil {
		change, err = parseServiceDraft(d)
	}
	var failure *humanCatalogFailure
	var saved controller.ServiceRecord
	ctx, cancel := p.operationContext(r)
	defer cancel()
	if err != nil {
		failure = localCatalogFailure(err)
	} else {
		saved, failure = humanCatalogCall[controller.ServiceRecord](p, ctx, s, "service_save", change)
	}
	if failure != nil {
		p.renderHumanCatalogAttempt(w, r, s, v, humanCatalogAttempt{AccountRevision: v.HumanView.Selected.Revision, Service: d, Failure: *failure})
		return
	}
	// The exact save is already recorded. Independent detail authority is
	// optional; a failed readback must never be presented as a failed save.
	_, readFailure := humanCatalogCall[controller.ServiceView](p, ctx, s, "service", controller.ServiceSelection{ID: saved.ID})
	if readFailure == nil {
		p.flash(r, "service_edit", "service_saved", saved.ID)
		p.redirect(w, r, serviceEditLink(true, saved.ID, ""))
		return
	}
	v.Notice, v.NoticeID = panelText(v.Lang, "service_saved"), saved.ID+" / "+strconv.FormatInt(saved.Revision, 10)
	catalogLanguageLinks(&v, serviceEditLink(true, "", ""))
	p.render(w, r, v, http.StatusOK)
}

func (p *panel) renderHumanCatalogAttempt(w http.ResponseWriter, r *http.Request, s panelSession, v panelPage, attempt humanCatalogAttempt) {
	f := &attempt.Failure
	if f.RequestID == "" {
		f.RequestID = w.Header().Get(diagnostic.RequestIDHeader)
	}
	if !attempt.DraftOnly {
		setHumanCatalogFailure(&v, f)
	}
	// On a denied save do not echo a prior record or its derived draft.
	// The exact read and current grants are re-evaluated for other failures.
	if attempt.Node != "" {
		catalogLanguageLinks(&v, "/human/nodes/"+url.PathEscape(attempt.Node))
	} else if attempt.Service != nil {
		catalogLanguageLinks(&v, serviceEditLink(true, attempt.Service.ID, ""))
	}
	if f.Status == http.StatusForbidden || p.ownHumanView(r, s, v.HumanView) != nil ||
		v.HumanView.Selected.Revision != attempt.AccountRevision {
		p.render(w, r, v, f.Status)
		return
	}
	ctx, cancel := p.operationContext(r)
	defer cancel()
	retained := false
	// The caller's submitted draft and a current server observation have
	// independent authority. Keep the original expected revision and
	// entered fields without inventing a node or service readback. These
	// presentation checks do not authorize a subsequent native save.
	if attempt.Metadata != nil && attempt.Node != "" {
		if v.HumanView.Selected.Allows("node_metadata_save", attempt.Node, "*", "") {
			v.HumanView.Metadata, v.HumanView.MetadataNode, retained = attempt.Metadata, attempt.Node, true
		}
		node, failed := humanCatalogCall[protocol.NodeInventory](p, ctx, s, "node", map[string]string{"node": attempt.Node})
		if failed == nil {
			v.HumanView.Node, v.HumanView.Observed = &node, true
		} else if retained {
			v.ErrorGuidance = panelText(v.Lang, "catalog_read_missing")
		}
	} else if d := attempt.Service; d != nil {
		if d.Existing || d.Revision != "0" {
			if v.HumanView.Selected.Allows("service_save", "*", "service:"+d.ID, "") {
				v.Ops.ServiceDraft, retained = d, true
			}
			view, failed := humanCatalogCall[controller.ServiceView](p, ctx, s, "service", controller.ServiceSelection{ID: d.ID})
			if failed == nil {
				v.Ops.Service = &view
			} else if retained {
				v.ErrorGuidance = panelText(v.Lang, "catalog_read_missing")
			}
		} else if v.HumanView.CanServiceSave {
			// Only the caller's attempted new-service fields are present.
			v.Ops.ServiceDraft, retained = d, true
		}
	}
	if retained && s.ViewKey != "" {
		raw, err := json.Marshal(attempt)
		if err == nil {
			v.ViewState = string(raw)
			v.ViewSignature = viewSignature(s.ViewKey, "human-catalog:"+v.ViewState)
		}
	}
	p.render(w, r, v, f.Status)
}

func (p *panel) humanCatalogLanguage(w http.ResponseWriter, r *http.Request, s panelSession) {
	if !panelForm(w, r, s) {
		return
	}
	raw := r.PostForm.Get("view_state")
	if p.configurationDraftLanguage(w, r, s, raw, r.PostForm.Get("view_signature"), true) || p.humanNativeLanguage(w, r, s, raw, r.PostForm.Get("view_signature")) || p.humanConnectionLanguage(w, r, s, raw, r.PostForm.Get("view_signature")) {
		return
	}
	var attempt humanCatalogAttempt
	if s.ViewKey == "" || !hmac.Equal([]byte(viewSignature(s.ViewKey, "human-catalog:"+raw)), []byte(r.PostForm.Get("view_signature"))) ||
		json.Unmarshal([]byte(raw), &attempt) != nil ||
		!attempt.validLanguageState() {
		http.Error(w, panelText(panelLang(r), "selection_changed"), http.StatusBadRequest)
		return
	}
	name := "human_node"
	if attempt.Service != nil {
		name = "service_edit"
	}
	v := p.humanPage(r, s, name)
	if name == "service_edit" {
		v.Ops = &panelOperations{}
		v.HumanView.Back = serviceBase(true)
	}
	p.renderHumanCatalogAttempt(w, r, s, v, attempt)
}
