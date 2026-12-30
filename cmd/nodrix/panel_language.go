package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strings"
)

// The language-only POST carries an authenticated, session-bound rendering
// context, not an operation request. It performs no mutation. Avoid putting
// prepared specifications or failed input in URL history, and retain only
// data already intended for the authenticated operator's view. The signing
// key is server-side and disappears with the existing session.
type storageLanguageView struct {
	Catalog, Age, Count, Cutoff, Digest string
	Attempt                             *panelCleanupAttempt
}

type languageView struct {
	EntryRow                             missingBackhaulEntry `json:",omitempty"`
	Storage                              *storageLanguageView `json:",omitempty"`
	Page, Error, Stage, Class, RequestID string
	Status                               int
	Ops                                  *panelOperations
	Policy                               *panelPolicyAttempt
	Access                               *panelAccessView
	AlertPrepared, AlertSignature        string `json:",omitempty"`
}

func viewSignature(key, raw string) string {
	h := hmac.New(sha256.New, []byte(key))
	h.Write([]byte("nodrix/language-view/v1\x00" + raw))
	return hex.EncodeToString(h.Sum(nil))
}

func (p *panel) prepareLanguageView(r *http.Request, v *panelPage, status int) {
	if v.ViewState != "" {
		return
	}
	// Human catalog attempts have their own session-bound, current-grant
	// checked language renderer. Never serialize Owner rendering context
	// or stale server observations into a human view.
	if v.Human {
		return
	}
	// The FRP correlation GET is read-only. Re-read its exact query in the new locale,
	// instead of serializing observations or an incomplete selection view.
	if v.Page == "frp_registration" && r.Method == http.MethodGet {
		return
	}
	var storage *storageLanguageView
	if v.Page == "storage" && r.Method == http.MethodPost {
		storage = &storageLanguageView{v.Catalog, v.RetentionAge, v.RetentionCount, v.RetentionCutoff, v.RetentionDigest, v.CleanupAttempt}
	}
	if v.Ops == nil && v.PolicyAttempt == nil && v.Access == nil && storage == nil && v.DailyAlerts == nil {
		return
	}
	if r.Method != "POST" && v.Error == "" {
		return
	}
	session, ok := p.session(r)
	if !ok || session.ViewKey == "" {
		return
	}
	var ops *panelOperations
	if o := v.Ops; o != nil {
		// Only retain the small view context needed for the affected form,
		// the exact signed prepared operation, selected inspection and safe
		// list readback (for inspection failures). Never embed raw telemetry,
		// job receipts, policy configuration, or protected credentials.
		ops = &panelOperations{
			Updates: o.Updates, ManagementPaths: o.ManagementPaths, TelemetryConfiguration: o.TelemetryConfiguration, ProbeEditing: o.ProbeEditing, Monitor: o.Monitor, ProbeDependencyRows: o.ProbeDependencyRows, FRPProxyRows: o.FRPProxyRows, FRPPortRows: o.FRPPortRows, BackhaulMappings: o.BackhaulMappings, Form: o.Form, Engine: o.Engine, Resource: o.Resource, Node: o.Node,
			Prepared: o.Prepared, PathPrepared: o.PathPrepared, PreparedJSON: o.PreparedJSON, Signature: o.Signature, ResourceJSON: o.ResourceJSON, TargetResourceJSON: o.TargetResourceJSON, ConfigurationInspectionID: o.ConfigurationInspectionID,
			DraftID: o.DraftID, SubmissionOutcome: o.SubmissionOutcome,
			InspectSelection: o.InspectSelection, InspectRetry: o.InspectRetry,
			Query: o.Query, QueryAttempt: o.QueryAttempt,
			ConnectionDraft: o.ConnectionDraft, ConnectionRetirement: o.ConnectionRetirement, ConnectionDelete: o.ConnectionDelete, NodeMetadata: o.NodeMetadata, Service: o.Service, ServiceDraft: o.ServiceDraft, ServiceAttach: o.ServiceAttach, ServiceAttachment: o.ServiceAttachment,
		}
		if o.InspectSelection != nil {
			ops.ReadComplete, ops.Resources, ops.AsOf, ops.Next = o.ReadComplete, o.Resources, o.AsOf, o.Next
			ops.Epoch, ops.WriterGeneration = o.Epoch, o.WriterGeneration
		}
	}
	var access *panelAccessView
	if a := v.Access; a != nil {
		// Only nonsecret draft and exact signed change, not the one-time bearer.
		access = &panelAccessView{Draft: a.Draft, Prepared: a.Prepared, Raw: a.Raw, Signature: a.Signature, Outcome: a.Outcome}
	}
	// Keep only the signed request already shown for approval. Never
	// serialize channels, history or configuration into the language form.
	var prepared, signature string
	if a := v.DailyAlerts; a != nil && a.Preview != nil {
		prepared, signature = a.Prepared, a.Signature
	}
	raw, err := json.Marshal(languageView{AlertPrepared: prepared, AlertSignature: signature, EntryRow: v.EntryRow, Storage: storage, Page: v.Page, Error: v.Error, Stage: v.FailureStage, Class: v.FailureClass, RequestID: v.RequestID, Status: status, Ops: ops, Policy: v.PolicyAttempt, Access: access})
	if err != nil {
		return
	}
	v.ViewState = string(raw)
	v.ViewSignature = viewSignature(session.ViewKey, v.ViewState)
}

func (v languageView) monitorConflict() bool {
	return v.Status == http.StatusConflict && v.Page == "probe_definition_form" &&
		v.Ops != nil && v.Ops.Monitor != nil && v.Ops.Monitor.Pending && v.Ops.Prepared == nil
}

func (p *panel) viewLanguage(w http.ResponseWriter, r *http.Request, s panelSession) {
	if !panelForm(w, r, s) {
		return
	}
	raw := r.PostForm.Get("view_state")
	if p.configurationDraftLanguage(w, r, s, raw, r.PostForm.Get("view_signature"), false) {
		return
	}
	var view languageView
	if s.ViewKey == "" || !hmac.Equal([]byte(viewSignature(s.ViewKey, raw)), []byte(r.PostForm.Get("view_signature"))) ||
		json.Unmarshal([]byte(raw), &view) != nil || (view.Status != 200 && view.Status != 422 && !view.monitorConflict()) {
		http.Error(w, "View expired or invalid. Open the selected workspace again.", http.StatusBadRequest)
		return
	}
	v := p.page(r, s, view.Page)
	v.Ops, v.PolicyAttempt, v.Access = view.Ops, view.Policy, view.Access
	if view.Page == "settings_alerts" {
		v.DailyAlerts = &dailyAlertView{}
		if view.AlertPrepared != "" {
			var q dailyAlertRequest
			if json.Unmarshal([]byte(view.AlertPrepared), &q) != nil {
				http.Error(w, "Invalid alert review.", http.StatusBadRequest)
				return
			}
			v.DailyAlerts.Prepared, v.DailyAlerts.Signature, v.DailyAlerts.Preview = view.AlertPrepared, view.AlertSignature, &q
		}
	}
	if v.Access != nil {
		if p.backup == nil || p.backup.store == nil {
			http.Error(w, "Active Controller required.", http.StatusConflict)
			return
		}
		p.fillAccessContext(v.Access)
	}
	v.Error, v.FailureStage, v.FailureClass, v.RequestID = view.Error, view.Stage, view.Class, view.RequestID
	if view.EntryRow > 0 {
		v.EntryRow = view.EntryRow
		v.Error = view.EntryRow.message(v.Lang)
	}
	if key := serviceValidationKey(v.FailureStage, v.FailureClass); key != "" {
		v.Error = panelText(v.Lang, key)
	}
	if key := connectionBatchError(v.FailureStage, v.FailureClass); key != "" {
		v.Error = panelText(v.Lang, key)
	}
	if connectionExistingEndpointMissing(v.FailureStage, v.FailureClass) {
		v.Error = panelText(v.Lang, "connection_existing_endpoint_missing")
	}
	if v.PolicyAttempt != nil {
		if v.Page == "monitoring_retention" {
			p.fillTelemetryRetention(&v)
		} else {
			v.Catalogs = p.catalogs()
			p.fillPolicies(&v)
		}
		v.PolicyAttempt.SameRevision = v.Revision == v.PolicyAttempt.OriginalRevision
	}
	if a := view.Storage; a != nil && v.Page == "storage" {
		if v.PolicyAttempt == nil {
			p.fillPolicies(&v)
		}
		v.RetentionAge, v.RetentionCount, v.CleanupAttempt = a.Age, a.Count, a.Attempt
		path, err := p.catalog(&v, a.Catalog)
		if err == nil {
			if e := p.observeStorage(r, &v); v.HistoryUnavailable && a.Digest != "" {
				p.fail(w, r, v, "retention.history", e)
				return
			}
		}
		if err == nil && a.Digest != "" {
			preview, e := checkedRetentionPreview(r, path, a.Cutoff, a.Count, a.Digest)
			if e != nil {
				p.fail(w, r, v, "retention", e)
				return
			}
			v.RetentionPreview, v.RetentionCutoff, v.RetentionDigest = &preview, a.Cutoff, a.Digest
		}
		if err != nil && v.Error == "" {
			p.fail(w, r, v, "storage", err)
			return
		}
	}
	if p.backup != nil && v.Ops != nil {
		// Re-read the current policy instead of embedding fleet observations
		// or a disclosure confirmation in the language-switch payload.
		if v.Page == "overview" && v.Ops.Form["automatic_error"] != "" && p.backup.store != nil {
			v.Error = panelText(v.Lang, v.Ops.Form["automatic_error"])
			p.renderOverview(w, r, v, view.Status)
			return
		}
		if v.Page == "path_new" && v.Ops.PathPrepared != nil {
			p.pathScheduleSettings(&v)
		}
		if v.Page == "path_runs" {
			ctx, cancel := p.operationContext(r)
			p.fillPathScheduleList(ctx, &v)
			cancel()
		}
	}
	if view.monitorConflict() {
		v.Error = panelText(v.Lang, "monitor_changed")
	} else if v.Ops != nil && v.Ops.Monitor != nil && v.Ops.Monitor.ErrorKey != "" {
		v.Error = panelText(v.Lang, v.Ops.Monitor.ErrorKey)
	} else if v.Error != "" {
		v.ErrorGuidance = viewFailureGuidance(v)
	}
	p.render(w, r, v, view.Status)
}

func viewFailureGuidance(v panelPage) string {
	if serviceRevisionConflict(v.FailureStage, v.FailureClass) {
		return panelText(v.Lang, "service_revision_help")
	}
	if connectionExistingEndpointMissing(v.FailureStage, v.FailureClass) {
		return panelText(v.Lang, "connection_endpoint_help_existing")
	}
	if v.Access != nil && v.Access.Outcome != "" {
		if v.Access.Outcome == "submission_rejected" {
			return panelText(v.Lang, "ops_guidance_rejected")
		}
		return panelText(v.Lang, "access_reconcile")
	}
	if v.Ops == nil {
		return panelFailureGuidance(v.Lang, v.FailureStage, v.FailureClass)
	}
	key := "ops_guidance_read"
	if v.Ops.SubmissionOutcome != "" {
		key = "ops_guidance_submission"
		if v.Ops.SubmissionOutcome == "submission_rejected" {
			key = "ops_guidance_rejected"
		}
	} else if v.FailureClass == "denied" || v.FailureClass == "conflict" {
		key = "ops_guidance_authority"
	} else if v.Page == "service_edit" && v.Ops.ServiceDraft != nil && strings.HasPrefix(v.FailureStage, "panel.service.save") &&
		(v.FailureClass == "validation" || v.FailureClass == "invalid_json" || v.FailureClass == "configuration") {
		key = "catalog_input_help"
	} else if (strings.Contains(v.FailureStage, "preview") || v.Page == "register" || v.Page == "node" || v.Page == "probe_definition_form") &&
		(v.FailureClass == "validation" || v.FailureClass == "invalid_json" || v.FailureClass == "configuration") {
		key = "ops_guidance_spec"
	} else if v.Page == "job" && v.FailureClass == "not_found" {
		key = "ops_guidance_lookup"
	} else if v.FailureClass == "validation" || v.FailureClass == "invalid_json" {
		key = "ops_guidance_query"
	}
	return panelText(v.Lang, key)
}
