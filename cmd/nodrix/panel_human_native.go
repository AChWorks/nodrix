package main

import (
	"context"
	"crypto/hmac"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// Native operations use the same typed application boundary as API/MCP.
// The human presentation does not confer authority through a connection.
func (p *panel) humanNativePage(w http.ResponseWriter, r *http.Request, s panelSession) (panelPage, bool) {
	v, ok := p.humanCatalogPage(w, r, s, "operation_new", "/human/settings")
	if ok {
		v.Ops.Form = make(map[string]string)
		if v.HumanView.CanJobs {
			v.HumanView.Back = "/human/jobs"
		} else if v.HumanView.CanConnections {
			v.HumanView.Back = "/human/connections"
		} else if v.HumanView.CanResources {
			v.HumanView.Back = "/human/resources"
		}
		catalogLanguageLinks(&v, v.HumanView.Back)
	}
	return v, ok
}

func (p *panel) humanInspect(w http.ResponseWriter, r *http.Request, s panelSession) {
	if !panelForm(w, r, s) {
		return
	}
	v, ok := p.humanNativePage(w, r, s)
	if !ok {
		return
	}
	sel, err := readInspectSelection(r.PostForm)
	if err != nil {
		f := localCatalogFailure(err)
		setHumanCatalogFailure(&v, f)
		p.render(w, r, v, f.Status)
		return
	}
	ctx, cancel := p.operationContext(r)
	defer cancel()
	_, f := humanCatalogCall[any](p, ctx, s, "inspect", sel)
	if f != nil {
		setHumanCatalogFailure(&v, f)
		// The selected identity can reconcile an uncertain admission.
		v.Ops.DraftID = sel.ID
		if f.Outcome == "submission_unknown" {
			v.Ops.SubmissionOutcome = "submission_uncertain"
		}
		p.render(w, r, v, f.Status)
		return
	}
	p.humanNativeAdmitted(w, r, s, v, ctx, sel.ID)
}

func (p *panel) humanNativeAdmitted(w http.ResponseWriter, r *http.Request, s panelSession, v panelPage, ctx context.Context, id string) {
	// Admission is already known. Use the authoritative Job read under
	// current human authority, including every participant, only to
	// decide whether detail is available. A failed optional read cannot
	// turn successful admission into a failure or trigger another write.
	_, readFailed := humanCatalogCall[controller.Job](p, ctx, s, "job", map[string]string{"id": id})
	if readFailed == nil {
		p.flash(r, "human_job", "operation_queued", id)
		p.redirect(w, r, "/human/jobs/"+url.PathEscape(id))
		return
	}
	v.Notice, v.NoticeID = panelText(v.Lang, "operation_queued"), id
	p.render(w, r, v, http.StatusOK)
}

type humanNativeReview struct {
	Revision, Raw, Signature, Outcome string
	ConfigurationInspectionID         string
	Failure                           *humanCatalogFailure
}

func humanNativeSignature(s panelSession, revision, raw string) string {
	return operationSignature(s.ViewKey, "human-native:"+revision+"\x00"+raw)
}

func (p *panel) renderHumanNativeReview(w http.ResponseWriter, r *http.Request, s panelSession, v panelPage, review humanNativeReview) {
	status := http.StatusOK
	if review.Failure != nil {
		status = review.Failure.Status
		setHumanCatalogFailure(&v, review.Failure)
	}
	// Re-read current scope before redisplaying server-derived information.
	// A changed revision does not invalidate an otherwise authorized submit.
	fresh := &panelHumanView{Base: v.HumanView.Base, Back: v.HumanView.Back}
	if err := p.ownHumanView(r, s, fresh); err != nil {
		p.humanFailure(w, r, v, err)
		return
	}
	v.HumanView = fresh
	if fresh.Selected.Revision != review.Revision {
		if review.Failure == nil {
			status = http.StatusConflict
			setHumanCatalogFailure(&v, &humanCatalogFailure{Status: status, Class: "conflict"})
		}
		p.render(w, r, v, status)
		return
	}
	var command protocol.Command
	if status != http.StatusForbidden && review.Raw != "" && s.ViewKey != "" &&
		hmac.Equal([]byte(humanNativeSignature(s, review.Revision, review.Raw)), []byte(review.Signature)) &&
		json.Unmarshal([]byte(review.Raw), &command) == nil {
		setPrepared(v.Ops, command, review.Raw, review.Signature)
		v.Ops.ReviewRevision, v.Ops.SubmissionOutcome = review.Revision, review.Outcome
		v.Ops.ConfigurationInspectionID = review.ConfigurationInspectionID
		if raw, err := json.Marshal(review); err == nil {
			v.ViewState = string(raw)
			v.ViewSignature = viewSignature(s.ViewKey, "human-native:"+v.ViewState)
		}
	}
	p.render(w, r, v, status)
}

func (p *panel) humanLifecyclePreview(w http.ResponseWriter, r *http.Request, s panelSession) {
	if !panelForm(w, r, s) {
		return
	}
	v, ok := p.humanNativePage(w, r, s)
	if !ok {
		return
	}
	ctx, cancel := p.operationContext(r)
	defer cancel()
	c, f := humanCatalogCall[protocol.Command](p, ctx, s, "instance_lifecycle_preview", controller.InstanceLifecyclePreview{
		InspectionID: r.PathValue("id"), OperationID: r.PostForm.Get("id"), Action: r.PostForm.Get("action"),
	})
	p.humanReviewCommand(w, r, s, v, c, f)
}

func (p *panel) humanReviewCommand(w http.ResponseWriter, r *http.Request, s panelSession, v panelPage, c protocol.Command, f *humanCatalogFailure) {
	review := humanNativeReview{Revision: v.HumanView.Selected.Revision, Failure: f}
	if c.ConfigurationApplication != nil {
		review.ConfigurationInspectionID = r.PathValue("id")
	}
	if f == nil {
		raw, err := json.Marshal(c)
		if err != nil {
			review.Failure = localCatalogFailure(err)
		} else {
			review.Raw = string(raw)
			review.Signature = humanNativeSignature(s, review.Revision, review.Raw)
		}
	}
	p.renderHumanNativeReview(w, r, s, v, review)
}

func (p *panel) humanNativeSubmit(w http.ResponseWriter, r *http.Request, s panelSession) {
	if !panelForm(w, r, s) {
		return
	}
	v, ok := p.humanNativePage(w, r, s)
	if !ok {
		return
	}
	review := humanNativeReview{Revision: r.PostForm.Get("review_revision"), Raw: r.PostForm.Get("prepared"), Signature: r.PostForm.Get("signature")}
	var c protocol.Command
	if s.ViewKey == "" || review.Revision == "" || !hmac.Equal([]byte(humanNativeSignature(s, review.Revision, review.Raw)), []byte(review.Signature)) || json.Unmarshal([]byte(review.Raw), &c) != nil {
		f := localCatalogFailure(errors.New("review the exact operation again"))
		setHumanCatalogFailure(&v, f)
		p.render(w, r, v, f.Status)
		return
	}
	if r.PostForm.Get("confirm") != "yes" {
		review.Failure = localCatalogFailure(errors.New("confirm the exact prepared operation"))
		review.Outcome = "submission_rejected"
		p.renderHumanNativeReview(w, r, s, v, review)
		return
	}
	ctx, cancel := p.operationContext(r)
	defer cancel()
	_, f := humanCatalogCall[any](p, ctx, s, "operation_submit", c)
	if f != nil {
		review.Failure, review.Outcome = f, "submission_rejected"
		if f.Outcome == "submission_unknown" {
			review.Outcome = "submission_uncertain"
		}
		p.renderHumanNativeReview(w, r, s, v, review)
		return
	}
	p.humanNativeAdmitted(w, r, s, v, ctx, c.ID)
}

func (p *panel) humanNativeLanguage(w http.ResponseWriter, r *http.Request, s panelSession, raw, signature string) bool {
	if s.ViewKey == "" || !hmac.Equal([]byte(viewSignature(s.ViewKey, "human-native:"+raw)), []byte(signature)) {
		return false
	}
	var review humanNativeReview
	if json.Unmarshal([]byte(raw), &review) != nil || review.Revision == "" {
		http.Error(w, panelText(panelLang(r), "selection_changed"), http.StatusBadRequest)
		return true
	}
	v, ok := p.humanNativePage(w, r, s)
	if ok {
		p.renderHumanNativeReview(w, r, s, v, review)
	}
	return true
}

// UI hints for the exact same lifecycle choices as the owner workflow.
// Actual preview and submit independently recheck full dependencies.
func humanLifecycleAvailable(account *controller.HumanAccount, job *controller.Job) bool {
	if account == nil || job == nil || job.Receipt == nil {
		return false
	}
	r := job.Receipt
	var actions []string
	if r.DesiredLifecycle == "active" || r.DesiredLifecycle == "stopped" {
		if r.LifecycleRevision != "" && r.NativeInstanceIdentity != "" {
			actions = []string{"start", "stop", "restart"}
			if r.NativeLifecycle == "active" || r.NativeLifecycle == "stopped" {
				actions = append(actions, "detach")
			}
		}
	} else if r.NativeLifecycle == "active" || r.NativeLifecycle == "stopped" {
		actions = []string{"adopt"}
	}
	for _, action := range actions {
		if account.Allows("instance_lifecycle_preview", job.Command.Node, job.Command.Resource.Key(), action) {
			return true
		}
	}
	return false
}

func (p *panel) humanRepairPreview(w http.ResponseWriter, r *http.Request, s panelSession) {
	if !panelForm(w, r, s) {
		return
	}
	v, ok := p.humanNativePage(w, r, s)
	if !ok {
		return
	}
	sel, err := readInspectSelection(r.PostForm)
	if err != nil {
		p.humanReviewCommand(w, r, s, v, protocol.Command{}, localCatalogFailure(err))
		return
	}
	ctx, cancel := p.operationContext(r)
	defer cancel()
	status, result := p.humanAccess.PreviewSelectedRepair(ctx, *s.Human, sel, r.PostForm.Get("repair_revision"))
	if status == http.StatusOK {
		if command, ok := result.Result.(protocol.Command); ok {
			p.humanReviewCommand(w, r, s, v, command, nil)
			return
		}
		status = http.StatusServiceUnavailable
	}
	f := &humanCatalogFailure{Status: status, RequestID: result.RequestID, Outcome: result.Outcome}
	if result.Error != nil {
		f.Stage, f.Class = result.Error.Stage, result.Error.Class
	}
	p.humanReviewCommand(w, r, s, v, protocol.Command{}, f)
}

// A selected setting is a native transaction, never a replacement Ensure.
func readNativeTuning(form url.Values) (protocol.STLTuning, error) {
	var request protocol.STLTuning
	switch form.Get("setting") {
	case "mtu":
		m := &protocol.STLMTUPolicy{Mode: form.Get("mtu_mode")}
		if m.Mode == "manual" {
			n, err := strconv.ParseUint(form.Get("mtu_bytes"), 10, 32)
			if err != nil {
				return request, panelError("tuning.mtu", "Enter the selected manual MTU.")
			}
			m.Bytes = int(n)
		}
		request.MTU = m
	case "tx_queue":
		q := &protocol.STLTXQueuePolicy{Managed: form.Get("queue_mode") == "managed"}
		if mode := form.Get("queue_mode"); mode != "managed" && mode != "unmanaged" {
			return request, panelError("tuning.queue", "Select the native queue policy.")
		}
		if q.Managed {
			n, err := strconv.ParseUint(form.Get("queue_packets"), 10, 32)
			if err != nil {
				return request, panelError("tuning.queue", "Enter the selected packet count.")
			}
			q.Packets = uint32(n)
		}
		request.TXQueue = q
	default:
		return request, panelError("tuning.selection", "Select one native setting.")
	}
	request.AllowDependent = form.Get("allow_dependent") == "yes"
	request.ExpectedDependents = strings.FieldsFunc(form.Get("expected_dependents"), func(r rune) bool { return r == ',' || r == ' ' || r == '\n' || r == '\r' || r == '\t' })
	slices.Sort(request.ExpectedDependents)
	return request, nil
}

func (p *panel) humanTuningPreview(w http.ResponseWriter, r *http.Request, s panelSession) {
	if !panelForm(w, r, s) {
		return
	}
	v, ok := p.humanNativePage(w, r, s)
	if !ok {
		return
	}
	request, err := readNativeTuning(r.PostForm)
	if err != nil {
		p.humanReviewCommand(w, r, s, v, protocol.Command{}, localCatalogFailure(err))
		return
	}
	ctx, cancel := p.operationContext(r)
	defer cancel()
	status, result := p.humanAccess.PreviewSelectedSTLTuning(ctx, *s.Human, r.PathValue("id"), r.PostForm.Get("id"), request)
	if status == http.StatusOK {
		if c, ok := result.Result.(protocol.Command); ok {
			p.humanReviewCommand(w, r, s, v, c, nil)
			return
		}
		status = http.StatusServiceUnavailable
	}
	f := &humanCatalogFailure{Status: status, RequestID: result.RequestID, Outcome: result.Outcome}
	if result.Error != nil {
		f.Stage, f.Class = result.Error.Stage, result.Error.Class
	}
	p.humanReviewCommand(w, r, s, v, protocol.Command{}, f)
}
