package main

import (
	"crypto/hmac"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"reflect"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
)

type nativeEditDraft struct {
	Resource    protocol.Resource
	Values      url.Values
	Mappings    []map[string]string
	TunnelError string
}

func configurationAvailable(j controller.Job) bool {
	return controller.NativeConfigurationAvailable(j)
}

func fillConfigurationForm(o *panelOperations, j controller.Job) {
	if !configurationAvailable(j) {
		return
	}
	r := j.Command.Resource
	o.NativeEdit = &nativeEditDraft{Resource: r, Values: make(url.Values)}
	if o.Form == nil {
		o.Form = make(map[string]string)
	}
	if r.FRP != nil {
		fillFRPOperationForm(o, *r.FRP)
		return
	}
	b := r.Backhaul
	v := o.NativeEdit.Values
	v.Set("tunnel", b.Tunnel)
	if b.Native == nil {
		v.Set("entry", b.Entry)
		v.Set("backend_endpoint", b.Backend)
	}
	if b.UDP {
		v.Set("accept_udp", "yes")
	}
	if b.Native != nil {
		for k, values := range backhaulOptionValues(*b) {
			v[k] = values
		}
		o.NativeEdit.Mappings = backhaulMappingRows(*b)
	}
}

// Preserve retained resource identity, credential references, role and
// native configuration representation. The engine independently verifies
// the material/layout boundary and exact on-host snapshot before effect.
func readNativeConfigurationTarget(from protocol.Resource, v url.Values) (protocol.Resource, error) {
	to := from
	switch {
	case from.Backhaul != nil:
		b := *from.Backhaul
		b.Tunnel = v.Get("tunnel")
		b.UDP = v.Get("accept_udp") == "yes"
		if b.Native != nil {
			opts, err := parseBackhaulOptions(v, b.Transport, b.Role)
			if err != nil {
				return to, err
			}
			n := *b.Native
			n.Options = opts
			n.Mappings, err = parseBackhaulMappings(v)
			if err != nil {
				return to, err
			}
			b.Native = &n
		} else {
			b.Entry, b.Backend = v.Get("entry"), v.Get("backend_endpoint")
		}
		to.Backhaul = &b
	case from.FRP != nil:
		o := &panelOperations{Form: make(map[string]string)}
		fillFRPOperationForm(o, *from.FRP)
		// Reuse the complete FRP field codec. Material and role are
		// retained from the inspection, not a browser-supplied reference.
		f := retainFRPOptions(o, v)
		for _, k := range []string{"frp_certificate", "frp_key", "frp_trusted_ca", "frp_registration_credential"} {
			f.Set(k, o.Form[k])
		}
		if from.FRP.Server != nil {
			o.Form["role"] = "server"
		} else {
			o.Form["role"] = "client"
		}
		result, err := parseFRPOperationForm(o, f)
		if err != nil {
			return to, err
		}
		to.FRP = &result
	default:
		return to, connectionFormError("No configuration editor for selected engine.")
	}
	return to, to.Validate()
}

// Match the controls rendered for the inspected representation, not the
// browser-supplied role, transport or engine.
func configurationEditableFields(r protocol.Resource) (fields, rows []string) {
	if b := r.Backhaul; b != nil {
		fields = append(fields, "tunnel")
		if b.Role == "server" {
			if connectionAcceptUDP("backhaul:" + b.Transport) {
				fields = append(fields, "accept_udp")
			}
			if b.Native == nil {
				fields = append(fields, "entry", "backend_endpoint")
			} else {
				rows = backhaulMappingFields
			}
		}
		if b.Native != nil {
			for _, field := range backhaulFormFields(b.Transport, b.Role) {
				fields = append(fields, field.Key)
			}
		}
	} else if f := r.FRP; f != nil {
		if f.Server != nil {
			fields = []string{"frp_control", "frp_proxy_bind", "frp_force_tls", "frp_registration_bind"}
			fields = append(fields, frpServerOptionKeys...)
			rows = frpPortFields
		} else if f.Client != nil {
			fields = []string{"frp_server", "frp_source", "frp_enable_tls", "frp_server_name", "frp_system_ca", "frp_login_fail_exit", "frp_client_id", "frp_user", "frp_proxies_empty"}
			fields = append(fields, frpClientOptionKeys...)
			rows = frpProxyFields
		}
	}
	return fields, rows
}

// Project only editable public fields. In particular, never copy submitted
// credential or TLS material into the response.
func fillSubmittedConfiguration(o *panelOperations, j controller.Job, values url.Values) {
	fillConfigurationForm(o, j)
	if o.NativeEdit == nil {
		return
	}
	if protocol.ValidID(values.Get("id")) {
		o.DraftID = values.Get("id")
	}
	keys, rows := configurationEditableFields(j.Command.Resource)
	if j.Command.Resource.Backhaul != nil {
		for _, key := range keys {
			o.NativeEdit.Values[key] = append([]string(nil), values[key]...)
		}
		if len(rows) != 0 {
			o.NativeEdit.Mappings, _ = nativeFormRows(values, rows)
		}
		return
	}
	values = retainFRPOptions(o, values)
	for _, key := range keys {
		o.Form[key] = values.Get(key)
	}
	if f := j.Command.Resource.FRP; f != nil && f.Server != nil {
		o.FRPPortRows, _ = nativeFormRows(values, rows)
	} else if f != nil && f.Client != nil {
		o.FRPProxyRows, _ = nativeFormRows(values, rows)
	}
}

// The signed language state contains only editable fields and inspection
// identity. The retained resource, including material references, is re-read.
type configurationLanguageDraft struct {
	EntryRow     missingBackhaulEntry `json:",omitempty"`
	InspectionID string
	Values       url.Values
	Reopened     bool `json:",omitempty"`
}

func configurationLanguageValues(o *panelOperations) url.Values {
	all := editNativeFieldValues(o)
	safe := make(url.Values)
	copyField := func(key string) {
		if values, ok := all[key]; ok {
			safe[key] = append([]string(nil), values...)
		}
	}
	fields, rows := configurationEditableFields(o.NativeEdit.Resource)
	for _, key := range fields {
		copyField(key)
	}
	for _, key := range rows {
		copyField(key)
	}
	if o.DraftID != "" {
		safe.Set("id", o.DraftID)
	}
	return safe
}

func configurationLanguageDomain(human bool) string {
	if human {
		return "human-configuration-draft:"
	}
	return "owner-configuration-draft:"
}

func (p *panel) configurationDraftLanguage(w http.ResponseWriter, r *http.Request, s panelSession, raw, signature string, human bool) bool {
	if s.ViewKey == "" || !hmac.Equal([]byte(viewSignature(s.ViewKey, configurationLanguageDomain(human)+raw)), []byte(signature)) {
		return false
	}
	var draft configurationLanguageDraft
	if json.Unmarshal([]byte(raw), &draft) != nil || !protocol.ValidID(draft.InspectionID) {
		http.Error(w, panelText(panelLang(r), "selection_changed"), http.StatusBadRequest)
		return true
	}
	var v panelPage
	var ok bool
	if human {
		v, ok = p.humanNativePage(w, r, s)
	} else {
		v, ok = p.livePage(w, r, s, "operation_new")
	}
	if !ok {
		return true
	}
	ctx, cancel := p.operationContext(r)
	defer cancel()
	var j controller.Job
	if human {
		var f *humanCatalogFailure
		j, f = humanCatalogCall[controller.Job](p, ctx, s, "job", map[string]string{"id": draft.InspectionID})
		if f != nil {
			p.humanReviewCommand(w, r, s, v, protocol.Command{}, f)
			return true
		}
	} else {
		var err error
		j, err = p.backup.store.Job(ctx, draft.InspectionID)
		if err != nil {
			p.fail(w, r, v, "configuration.preview", err)
			return true
		}
	}
	copy := r.Clone(r.Context())
	copy.SetPathValue("id", draft.InspectionID)
	copy.PostForm = draft.Values
	var inputErr error
	if !draft.Reopened {
		inputErr = errors.New("invalid native configuration")
		if draft.EntryRow > 0 {
			inputErr = diagnostic.Known("native.form", "validation", draft.EntryRow)
		}
	}
	p.configurationDraftFailure(w, copy, s, v, j, inputErr, human)
	return true
}

func signConfigurationLanguageDraft(s panelSession, v *panelPage, j controller.Job, human, reopened bool) {
	if s.ViewKey == "" {
		return
	}
	draft := configurationLanguageDraft{EntryRow: v.EntryRow, InspectionID: j.Command.ID, Values: configurationLanguageValues(v.Ops), Reopened: reopened}
	if raw, err := json.Marshal(draft); err == nil {
		v.ViewState = string(raw)
		v.ViewSignature = viewSignature(s.ViewKey, configurationLanguageDomain(human)+v.ViewState)
	}
}

// Redisplay only after rechecking the original inspection and, for a Human,
// the current Job and preview grants. Neither the proposed values nor the
// inspection are used to confer authority.
func (p *panel) configurationDraftFailure(w http.ResponseWriter, r *http.Request, s panelSession, v panelPage, j controller.Job, err error, human bool) {
	ctx, cancel := p.operationContext(r)
	defer cancel()
	if human {
		current, f := humanCatalogCall[controller.Job](p, ctx, s, "job", map[string]string{"id": r.PathValue("id")})
		if f != nil {
			p.humanReviewCommand(w, r, s, v, protocol.Command{}, f)
			return
		}
		if !reflect.DeepEqual(current, j) {
			p.humanReviewCommand(w, r, s, v, protocol.Command{}, &humanCatalogFailure{Status: http.StatusConflict, Class: "conflict"})
			return
		}
	}
	checked, checkErr := p.backup.store.CheckNativeConfigurationInspection(ctx, j.Command.ID, "panel-owner:"+p.cfg.Owner)
	if checkErr != nil || !reflect.DeepEqual(checked, j) {
		if checkErr == nil {
			checkErr = errors.New("review the exact configuration again")
		}
		if human {
			p.humanReviewCommand(w, r, s, v, protocol.Command{}, &humanCatalogFailure{Status: http.StatusConflict, Class: "conflict"})
		} else {
			p.fail(w, r, v, "configuration.preview", checkErr)
		}
		return
	}
	if human {
		fresh := &panelHumanView{Base: v.HumanView.Base, Back: v.HumanView.Back}
		if e := p.ownHumanView(r, s, fresh); e != nil {
			p.humanFailure(w, r, v, e)
			return
		}
		if fresh.Selected.Revision != v.HumanView.Selected.Revision ||
			!fresh.Selected.Allows("job", j.Command.Node, j.Command.Resource.Key(), "") ||
			!fresh.Selected.Allows("operation_preview", j.Command.Node, j.Command.Resource.Key(), protocol.NativeConfigurationAction) {
			v.HumanView = fresh
			p.humanReviewCommand(w, r, s, v, protocol.Command{}, &humanCatalogFailure{Status: http.StatusForbidden, Class: "denied"})
			return
		}
		v.HumanView = fresh
	}
	fillSubmittedConfiguration(v.Ops, j, r.PostForm)
	v.Ops.Job = &j
	if err == nil {
		if human {
			v.Page = "human_job"
			v.HumanView.Job = &j
			v.HumanView.Observed = true
		} else {
			v.Page = "job"
			b, _ := json.MarshalIndent(j.Command.Resource, "", "  ")
			v.Ops.ResourceJSON = string(b)
		}
		signConfigurationLanguageDraft(s, &v, j, human, true)
		p.render(w, r, v, http.StatusOK)
		return
	}
	v.Page = "native_configuration_draft"
	if b := j.Command.Resource.Backhaul; b != nil && v.Ops.NativeEdit != nil {
		check := *b
		check.Tunnel = r.PostForm.Get("tunnel")
		if !check.ValidTunnelEndpoint() {
			v.Ops.NativeEdit.TunnelError = panelText(v.Lang, "edit_tunnel_"+b.Role)
		}
	}
	v.EntryRow = backhaulEntryRow(err)
	signConfigurationLanguageDraft(s, &v, j, human, false)
	if human {
		f := localCatalogFailure(err)
		setHumanCatalogFailure(&v, f)
		p.render(w, r, v, f.Status)
	} else {
		// Some parser diagnostics include submitted field names. Keep those
		// out of the response while preserving the classified error.
		detail := panelText(v.Lang, "human_catalog_invalid")
		if v.Ops.NativeEdit != nil && v.Ops.NativeEdit.TunnelError != "" {
			detail = v.Ops.NativeEdit.TunnelError
		}
		err = diagnostic.WithDetail("configuration.input", "validation", detail, err)
		p.fail(w, r, v, "configuration.preview", err)
	}
}

func (p *panel) operationalConfigurationPreview(w http.ResponseWriter, r *http.Request, s panelSession) {
	if !panelForm(w, r, s) {
		return
	}
	if r.PostForm.Get("edit_draft") == "yes" {
		p.configurationBackEdit(w, r, s, false)
		return
	}
	v, ok := p.livePage(w, r, s, "operation_new")
	if !ok {
		return
	}
	ctx, cancel := p.operationContext(r)
	defer cancel()
	j, err := p.backup.store.Job(ctx, r.PathValue("id"))
	if err != nil {
		p.fail(w, r, v, "configuration.preview", err)
		return
	}
	target, err := readNativeConfigurationTarget(j.Command.Resource, r.PostForm)
	decodeFailed := err != nil
	var c protocol.Command
	if err == nil {
		c, err = p.backup.store.PreviewNativeConfiguration(ctx, controller.NativeConfigurationPreview{InspectionID: j.Command.ID, OperationID: r.PostForm.Get("id"), Target: target}, "panel-owner:"+p.cfg.Owner)
	}
	if err != nil {
		if decodeFailed || diagnostic.Describe(err).Class == "validation" {
			p.configurationDraftFailure(w, r, s, v, j, err, false)
			return
		}
		p.fail(w, r, v, "configuration.preview", err)
		return
	}
	raw, _ := json.Marshal(c)
	setPrepared(v.Ops, c, string(raw), operationSignature(s.ViewKey, string(raw)))
	v.Ops.ConfigurationInspectionID = j.Command.ID
	p.render(w, r, v, http.StatusOK)
}
func (p *panel) humanConfigurationPreview(w http.ResponseWriter, r *http.Request, s panelSession) {
	if !panelForm(w, r, s) {
		return
	}
	if r.PostForm.Get("edit_draft") == "yes" {
		p.configurationBackEdit(w, r, s, true)
		return
	}
	v, ok := p.humanNativePage(w, r, s)
	if !ok {
		return
	}
	ctx, cancel := p.operationContext(r)
	defer cancel()
	j, f := humanCatalogCall[controller.Job](p, ctx, s, "job", map[string]string{"id": r.PathValue("id")})
	if f != nil {
		p.humanReviewCommand(w, r, s, v, protocol.Command{}, f)
		return
	}
	target, err := readNativeConfigurationTarget(j.Command.Resource, r.PostForm)
	if err != nil {
		p.configurationDraftFailure(w, r, s, v, j, err, true)
		return
	}
	status, result := p.humanAccess.PreviewSelectedConfiguration(ctx, *s.Human, controller.NativeConfigurationPreview{InspectionID: j.Command.ID, OperationID: r.PostForm.Get("id"), Target: target})
	if status == http.StatusOK {
		if c, ok := result.Result.(protocol.Command); ok {
			p.humanReviewCommand(w, r, s, v, c, nil)
			return
		}
		status = http.StatusServiceUnavailable
	}
	failure := &humanCatalogFailure{Status: status, RequestID: result.RequestID, Outcome: result.Outcome}
	if result.Error != nil {
		failure.Stage, failure.Class = result.Error.Stage, result.Error.Class
	}
	if failure.Class == "validation" && (status == http.StatusUnprocessableEntity || status == http.StatusBadRequest) {
		p.configurationDraftFailure(w, r, s, v, j, errors.New("invalid native configuration"), true)
		return
	}
	p.humanReviewCommand(w, r, s, v, protocol.Command{}, failure)
}

// Reopen only a signed review of this exact inspection. Values come from the
// typed target, while the preview continues to resolve authority and revision
// from the retained inspection rather than from browser-supplied fields.
func configurationBackTarget(j controller.Job, c protocol.Command) (protocol.Resource, error) {
	if !configurationAvailable(j) || c.ConfigurationApplication == nil {
		return protocol.Resource{}, errors.New("review the exact configuration again")
	}
	expected, err := protocol.ConfigurationActionFromInspection(j.Command, *j.Receipt, c.ID, c.ConfigurationApplication.Target)
	if err != nil || c.Node != expected.Node || c.Fence != expected.Fence || c.Epoch != expected.Epoch ||
		c.WriterGeneration != expected.WriterGeneration || !reflect.DeepEqual(c.Resource, expected.Resource) ||
		!reflect.DeepEqual(c.ConfigurationApplication, expected.ConfigurationApplication) {
		return protocol.Resource{}, errors.New("review the exact configuration again")
	}
	return c.ConfigurationApplication.Target, nil
}

func (p *panel) configurationBackEdit(w http.ResponseWriter, r *http.Request, s panelSession, human bool) {
	var v panelPage
	var ok bool
	if human {
		v, ok = p.humanNativePage(w, r, s)
	} else {
		v, ok = p.livePage(w, r, s, "job")
	}
	if !ok {
		return
	}
	raw, sig := r.PostForm.Get("prepared"), r.PostForm.Get("signature")
	expected := operationSignature(s.ViewKey, raw)
	if human {
		revision := r.PostForm.Get("review_revision")
		if revision == "" || revision != v.HumanView.Selected.Revision {
			p.humanReviewCommand(w, r, s, v, protocol.Command{}, localCatalogFailure(errors.New("review the exact configuration again")))
			return
		}
		expected = humanNativeSignature(s, revision, raw)
	}
	var c protocol.Command
	if s.ViewKey == "" || !hmac.Equal([]byte(expected), []byte(sig)) || json.Unmarshal([]byte(raw), &c) != nil {
		if human {
			p.humanReviewCommand(w, r, s, v, protocol.Command{}, localCatalogFailure(errors.New("review the exact configuration again")))
		} else {
			p.fail(w, r, v, "configuration.edit", errors.New("review the exact configuration again"))
		}
		return
	}
	ctx, cancel := p.operationContext(r)
	defer cancel()
	var j controller.Job
	if human {
		var f *humanCatalogFailure
		j, f = humanCatalogCall[controller.Job](p, ctx, s, "job", map[string]string{"id": r.PathValue("id")})
		if f != nil {
			p.humanReviewCommand(w, r, s, v, protocol.Command{}, f)
			return
		}
		if !v.HumanView.Selected.Allows("operation_preview", j.Command.Node, j.Command.Resource.Key(), protocol.NativeConfigurationAction) {
			p.humanReviewCommand(w, r, s, v, protocol.Command{}, &humanCatalogFailure{Status: http.StatusForbidden, Class: "denied"})
			return
		}
	} else {
		var err error
		j, err = p.backup.store.Job(ctx, r.PathValue("id"))
		if err != nil {
			p.fail(w, r, v, "configuration.edit", err)
			return
		}
	}
	target, err := configurationBackTarget(j, c)
	if err != nil {
		if human {
			p.humanReviewCommand(w, r, s, v, protocol.Command{}, localCatalogFailure(err))
		} else {
			p.fail(w, r, v, "configuration.edit", err)
		}
		return
	}
	if human {
		fresh := &panelHumanView{Base: v.HumanView.Base, Back: v.HumanView.Back}
		if err := p.ownHumanView(r, s, fresh); err != nil {
			p.humanFailure(w, r, v, err)
			return
		}
		if fresh.Selected.Revision != v.HumanView.Selected.Revision ||
			!fresh.Selected.Allows("job", j.Command.Node, j.Command.Resource.Key(), "") ||
			!fresh.Selected.Allows("operation_preview", j.Command.Node, j.Command.Resource.Key(), protocol.NativeConfigurationAction) {
			v.HumanView = fresh
			p.humanReviewCommand(w, r, s, v, protocol.Command{}, &humanCatalogFailure{Status: http.StatusConflict, Class: "conflict"})
			return
		}
		v.HumanView = fresh
	}
	draft := j
	draft.Command.Resource = target
	fillConfigurationForm(v.Ops, draft)
	v.Ops.DraftID = c.ID
	if human {
		v.Page = "human_job"
		v.HumanView.Job = &j
		v.HumanView.Observed = true
	} else {
		v.Ops.Job = &j
		b, _ := json.MarshalIndent(j.Command.Resource, "", "  ")
		v.Ops.ResourceJSON = string(b)
	}
	signConfigurationLanguageDraft(s, &v, j, human, true)
	p.render(w, r, v, http.StatusOK)
}

// TUI field codec: retain the existing form's exact values, including
// omitted settings, until an operator selects a replacement value.
func editNativeFieldValues(o *panelOperations) url.Values {
	v := make(url.Values)
	if o.NativeEdit == nil {
		return v
	}
	for k, vs := range o.NativeEdit.Values {
		v[k] = append([]string(nil), vs...)
	}
	for k, s := range o.Form {
		v.Set(k, s)
	}
	for _, row := range o.NativeEdit.Mappings {
		for _, k := range backhaulMappingFields {
			v.Add(k, row[k])
		}
	}
	for _, row := range o.FRPPortRows {
		for _, k := range frpPortFields {
			v.Add(k, row[k])
		}
	}
	for _, row := range o.FRPProxyRows {
		for _, k := range frpProxyFields {
			v.Add(k, row[k])
		}
	}
	return v
}
