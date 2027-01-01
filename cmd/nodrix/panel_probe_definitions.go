package main

import (
	"context"
	"crypto/hmac"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
)

const probeDefinitionsPath = "/monitoring/reachability/definitions"

type panelProbeAction struct {
	Label, Raw, Signature string
}

func probeDefinitionURL(node, id string) string {
	return probeDefinitionsPath + "/" + url.PathEscape(node) + "/" + url.PathEscape(id)
}
func (p *panel) operationalProbeDefinitions(w http.ResponseWriter, r *http.Request, s panelSession) {
	v, ok := p.livePage(w, r, s, "probe_definitions")
	if !ok {
		return
	}
	q, err := opQuery(r, "probe_definitions")
	v.Ops.Query = q
	if err != nil {
		p.fail(w, r, v, "probe.definitions.query", err)
		return
	}
	ctx, cancel := p.operationContext(r)
	defer cancel()
	x, err := p.backup.store.ListProbeDefinitions(ctx, q)
	if err != nil {
		p.fail(w, r, v, "probe.definitions.list", err)
		return
	}
	v.Ops.ProbeDefinitions = x.Items
	v.Ops.AsOf = x.AsOf
	v.Ops.ReadComplete = true
	v.Ops.Next = nextBrowse(q, x.NextCursor)
	p.render(w, r, v, 200)
}
func (p *panel) operationalProbeDefinition(w http.ResponseWriter, r *http.Request, s panelSession) {
	v, ok := p.livePage(w, r, s, "probe_definition")
	if !ok {
		return
	}
	node, id := r.PathValue("node"), r.PathValue("id")
	v.Ops.Form["node"], v.Ops.Form["instance"] = node, id
	ctx, cancel := p.operationContext(r)
	defer cancel()
	row, err := p.backup.store.ReadProbeDefinition(ctx, node, id)
	if err != nil {
		p.fail(w, r, v, "probe.definition.read", err)
		return
	}
	v.Ops.ProbeDefinition = &row
	v.Ops.ProbeActions = p.probeActions(row, s)
	v.Ops.ReadComplete = true
	p.render(w, r, v, 200)
}
func (p *panel) probeActions(v controller.ProbeDefinitionRow, s panelSession) []panelProbeAction {
	var out []panelProbeAction
	if !v.Active {
		return out
	}
	add := func(label, action, rev string, d *protocol.ProbeDefinition) {
		if d == nil {
			return
		}
		c := protocol.Command{Version: protocol.Version, ID: diagnostic.NewRequestID(), Node: v.Node, Epoch: v.Epoch, WriterGeneration: v.WriterGeneration, Actor: "panel-owner:" + p.cfg.Owner, Action: action, Fence: v.Fence, PreviousProbeRevision: rev, Resource: protocol.Resource{Engine: "probe", Instance: v.ID, Probe: d}}
		if c.Validate() != nil {
			return
		}
		raw, err := json.Marshal(c)
		if err != nil {
			return
		}
		out = append(out, panelProbeAction{label, string(raw), operationSignature(s.ViewKey, string(raw))})
	}
	selected := v.SelectedDefinition()
	if protocol.ValidDigest(v.SelectedRevision()) {
		add("probe_run_now", "measure", v.SelectedRevision(), selected)
	}
	if v.LocalAuthority {
		return out
	}
	if v.Actual != nil && (v.Actual.State == "local" || v.Actual.State == "conflict") {
		add("probe_adopt", "adopt", v.PreviousRevision(), v.Actual.Local)
		return out
	}
	if selected != nil && protocol.ValidDigest(v.PreviousRevision()) {
		next := selected.Clone()
		if next.Paused {
			next.Paused = false
			add("probe_resume", "ensure", v.PreviousRevision(), &next)
		} else {
			next.Paused = true
			add("probe_pause", "ensure", v.PreviousRevision(), &next)
		}
		add("probe_retire", "remove", v.PreviousRevision(), selected)
	}
	return out
}

var probeDefinitionFields = []string{"node", "instance", "probe_kind", "probe_layer", "probe_address", "probe_port", "probe_interval", "probe_paused", "probe_target_id", "probe_bind_address", "probe_interface", "probe_host", "probe_http_path", "probe_expected_status", "probe_dns_query", "source_group", "source_country", "source_network", "source_asn", "target_group", "target_country", "target_network", "target_asn", "service_id", "service_revision", "path_id", "path_revision", "dependency_node", "dependency_epoch", "dependency_resource", "dependency_fence", "dependency_digest", "previous_revision", "probe_fence"}

var additionalDependencyFields = []string{"dependency_node", "dependency_epoch", "dependency_resource", "dependency_fence", "dependency_digest"}

func probeDependencyFormRow(d protocol.ProbeDependency) map[string]string {
	return map[string]string{"dependency_node": d.Node, "dependency_epoch": d.Epoch, "dependency_resource": d.Resource, "dependency_fence": strconv.FormatInt(d.Fence, 10), "dependency_digest": d.SpecSHA256}
}
func parseAdditionalDependencies(o *panelOperations, values url.Values) ([]protocol.ProbeDependency, error) {
	count := len(values["extra_dependency_node"])
	o.ProbeDependencyRows = make([]map[string]string, count)
	for i := range o.ProbeDependencyRows {
		o.ProbeDependencyRows[i] = map[string]string{}
	}
	for _, k := range additionalDependencyFields {
		values := values["extra_"+k]
		if len(values) != count {
			return nil, errors.New("incomplete dependency rows")
		}
		for i, v := range values {
			o.ProbeDependencyRows[i][k] = v
		}
	}
	var deps []protocol.ProbeDependency
	for i, f := range o.ProbeDependencyRows {
		empty := true
		for _, v := range f {
			if v != "" {
				empty = false
			}
		}
		if empty {
			continue
		}
		fence, e := strconv.ParseInt(f["dependency_fence"], 10, 64)
		if e != nil {
			return nil, fmt.Errorf("dependency %d: invalid fence", i+1)
		}
		d := protocol.ProbeDependency{Node: f["dependency_node"], Epoch: f["dependency_epoch"], Resource: f["dependency_resource"], Fence: fence, SpecSHA256: f["dependency_digest"]}
		if e = d.Validate(); e != nil {
			return nil, fmt.Errorf("dependency %d: %w", i+1, e)
		}
		deps = append(deps, d)
	}
	return deps, nil
}

func fillProbeDefinitionForm(o *panelOperations, row controller.ProbeDefinitionRow, d protocol.ProbeDefinition) {
	f := o.Form
	p := d.Spec
	f["node"], f["instance"] = row.Node, row.ID
	f["previous_revision"], f["probe_fence"] = row.PreviousRevision(), strconv.FormatInt(row.Fence, 10)
	f["probe_kind"], f["probe_layer"], f["probe_address"], f["probe_interval"] = p.Kind, p.Layer, p.Address, d.Interval
	f["probe_target_id"], f["probe_bind_address"], f["probe_interface"] = p.TargetID, p.BindAddress, p.Interface
	f["probe_host"], f["probe_http_path"], f["probe_dns_query"] = p.Host, p.Path, p.DNSQuery
	if p.Port != 0 {
		f["probe_port"] = fmt.Sprint(p.Port)
	}
	if p.ExpectedStatus != 0 {
		f["probe_expected_status"] = fmt.Sprint(p.ExpectedStatus)
	}
	if d.Paused {
		f["probe_paused"] = "yes"
	}
	for _, x := range []struct {
		key string
		l   protocol.ProbeLocation
	}{{"source", p.SourceLocation}, {"target", p.TargetLocation}} {
		f[x.key+"_group"], f[x.key+"_country"], f[x.key+"_network"] = x.l.Group, x.l.Country, x.l.Network
		if x.l.ASN != 0 {
			f[x.key+"_asn"] = fmt.Sprint(x.l.ASN)
		}
	}
	if p.Service != nil {
		f["service_id"], f["service_revision"] = p.Service.ID, p.Service.Revision
	}
	if p.PathRef != nil {
		f["path_id"], f["path_revision"] = p.PathRef.ID, p.PathRef.Revision
	}
	if p.Dependency != nil {
		x := p.Dependency
		f["dependency_node"], f["dependency_epoch"], f["dependency_resource"], f["dependency_digest"] = x.Node, x.Epoch, x.Resource, x.SpecSHA256
		f["dependency_fence"] = fmt.Sprint(x.Fence)
	}
	for _, d := range p.Dependencies {
		o.ProbeDependencyRows = append(o.ProbeDependencyRows, probeDependencyFormRow(d))
	}
}

func (p *panel) operationalProbeDefinitionForm(w http.ResponseWriter, r *http.Request, s panelSession) {
	v, ok := p.livePage(w, r, s, "probe_definition_form")
	if !ok {
		return
	}
	v.Ops.DraftID = diagnostic.NewRequestID()
	var edit controller.ConnectionProbeEdit
	var path *protocol.ProbeObjectRef
	f := v.Ops.Form
	f["node"] = r.URL.Query().Get("node")
	f["probe_kind"], f["probe_layer"], f["probe_interval"] = "tcp", "endpoint", "30s"
	if node, id := r.PathValue("node"), r.PathValue("id"); node != "" {
		ctx, cancel := p.operationContext(r)
		defer cancel()
		row, err := p.backup.store.ReadProbeDefinition(ctx, node, id)
		if err != nil {
			p.fail(w, r, v, "probe.definition.edit", err)
			return
		}
		f["node"], f["instance"] = node, id
		v.Ops.ProbeEditing = true
		d := row.EditableDefinition()
		if d == nil {
			p.fail(w, r, v, "probe.definition.edit", diagnostic.Known("probe.definition.edit", "conflict", errors.New("no editable managed record; review local ownership and reported revision")))
			return
		}
		fillProbeDefinitionForm(v.Ops, row, *d)
		edit = controller.ConnectionProbeEdit{Node: node, ID: id, Revision: row.PreviousRevision()}
		path = d.Spec.PathRef
	}
	if r.URL.Query().Get("connection") != "" {
		ctx, cancel := p.operationContext(r)
		defer cancel()
		if err := p.loadMonitor(ctx, v.Ops, r.URL.Query(), edit); err != nil {
			p.fail(w, r, v, "monitor.load", err)
			return
		}
		if m := v.Ops.Monitor; v.Ops.ProbeEditing && (path == nil || path.ID != m.ID || path.Revision != m.Revision) {
			v.Ops.Monitor = nil
		}
	}
	if v.Ops.Monitor != nil {
		p.monitorForm(v.Ops)
	} else if !v.Ops.ProbeEditing {
		// Keep exact input available even if native suggestions cannot be loaded.
		ctx, cancel := p.operationContext(r)
		defer cancel()
		if nodes, err := p.backup.store.ListNodes(ctx, controller.BrowseQuery{Limit: 25}); err == nil {
			v.Ops.Nodes = nodes.Items
		}
	}
	p.render(w, r, v, 200)
}

func parseProbeDefinitionForm(o *panelOperations, r *http.Request) (protocol.Command, error) {
	return parseNativeProbeDefinitionForm(o, r.PostForm)
}
func parseNativeProbeDefinitionForm(o *panelOperations, values url.Values) (protocol.Command, error) {
	for _, k := range probeDefinitionFields {
		o.Form[k] = values.Get(k)
	}
	if o.Form["probe_interval"] == "custom" {
		o.Form["probe_interval"] = values.Get("probe_interval_custom")
	}
	o.ProbeEditing = values.Get("editing") == "yes"
	o.DraftID = values.Get("draft_id")
	if o.DraftID == "" {
		o.DraftID = diagnostic.NewRequestID()
	}
	f := o.Form
	num := func(k string, bits int) (uint64, error) {
		if f[k] == "" {
			return 0, nil
		}
		n, err := strconv.ParseUint(f[k], 10, bits)
		if err != nil {
			return 0, fmt.Errorf("invalid %s", k)
		}
		return n, nil
	}
	c := protocol.Command{ID: o.DraftID, Node: f["node"], Action: "ensure", PreviousProbeRevision: f["previous_revision"]}
	deps, depErr := parseAdditionalDependencies(o, values)
	if depErr != nil {
		return c, depErr
	}
	port, err := num("probe_port", 16)
	if err != nil {
		return c, err
	}
	status, err := num("probe_expected_status", 16)
	if err != nil {
		return c, err
	}
	source, err := num("source_asn", 32)
	if err != nil {
		return c, err
	}
	target, err := num("target_asn", 32)
	if err != nil {
		return c, err
	}
	spec := protocol.NativeProbeSpec{ID: f["instance"], Kind: f["probe_kind"], Layer: f["probe_layer"], Address: f["probe_address"], Port: uint16(port), TargetID: f["probe_target_id"], BindAddress: f["probe_bind_address"], Interface: f["probe_interface"], Host: f["probe_host"], Path: f["probe_http_path"], ExpectedStatus: int(status), DNSQuery: f["probe_dns_query"],
		SourceLocation: protocol.ProbeLocation{Group: f["source_group"], Country: f["source_country"], Network: f["source_network"], ASN: uint32(source)},
		TargetLocation: protocol.ProbeLocation{Group: f["target_group"], Country: f["target_country"], Network: f["target_network"], ASN: uint32(target)}}
	if f["service_id"] != "" || f["service_revision"] != "" {
		spec.Service = &protocol.ProbeObjectRef{ID: f["service_id"], Revision: f["service_revision"]}
	}
	if f["path_id"] != "" || f["path_revision"] != "" {
		spec.PathRef = &protocol.ProbeObjectRef{ID: f["path_id"], Revision: f["path_revision"]}
	}
	if f["dependency_node"] != "" || f["dependency_epoch"] != "" || f["dependency_resource"] != "" || f["dependency_digest"] != "" || f["dependency_fence"] != "" {
		fence, e := strconv.ParseInt(f["dependency_fence"], 10, 64)
		if e != nil {
			return c, errors.New("invalid dependency fence")
		}
		spec.Dependency = &protocol.ProbeDependency{Node: f["dependency_node"], Epoch: f["dependency_epoch"], Resource: f["dependency_resource"], Fence: fence, SpecSHA256: f["dependency_digest"]}
	}
	spec.Dependencies = deps
	d := protocol.ProbeDefinition{Spec: spec, Interval: f["probe_interval"], Paused: f["probe_paused"] == "yes"}
	c.Resource = protocol.Resource{Engine: "probe", Instance: spec.ID, Probe: &d}
	return c, d.Validate()
}

func (p *panel) operationalProbeDefinitionPreview(w http.ResponseWriter, r *http.Request, s panelSession) {
	if !panelForm(w, r, s) {
		return
	}
	v, ok := p.livePage(w, r, s, "probe_definition_form")
	if !ok {
		return
	}
	if r.PostForm.Has("connection") {
		p.monitorPreview(w, r, s, v)
		return
	}
	c, err := parseProbeDefinitionForm(v.Ops, r)
	if err != nil {
		p.fail(w, r, v, "probe.definition.validate", diagnostic.Known("probe.definition.validate", "validation", err))
		return
	}
	ctx, cancel := p.operationContext(r)
	defer cancel()
	p.previewProbe(ctx, w, r, s, v, c)
}
func (p *panel) previewProbe(ctx context.Context, w http.ResponseWriter, r *http.Request, s panelSession, v panelPage, c protocol.Command) {
	c, err := p.backup.store.PreviewOperation(ctx, c, "panel-owner:"+p.cfg.Owner)
	if err == nil && v.Ops.ProbeEditing && strconv.FormatInt(c.Fence, 10) != v.Ops.Form["probe_fence"] {
		err = controller.ErrConflict
	}
	if err != nil {
		p.fail(w, r, v, "probe.definition.preview", err)
		return
	}
	if v.Ops.Monitor == nil {
		v.Page = "operation_new"
	}
	raw, _ := json.Marshal(c)
	sig := operationSignature(s.ViewKey, string(raw))
	if m := v.Ops.Monitor; m != nil {
		sig = monitorSignature(s.ViewKey, m.Kind, m.Snapshot, string(raw))
	}
	setPrepared(v.Ops, c, string(raw), sig)
	p.render(w, r, v, 200)
}
func (p *panel) operationalProbeDefinitionAction(w http.ResponseWriter, r *http.Request, s panelSession) {
	if !panelForm(w, r, s) {
		return
	}
	v, ok := p.livePage(w, r, s, "operation_new")
	if !ok {
		return
	}
	raw, sig := r.PostForm.Get("prepared"), r.PostForm.Get("signature")
	var c protocol.Command
	if !hmac.Equal([]byte(operationSignature(s.ViewKey, raw)), []byte(sig)) || json.Unmarshal([]byte(raw), &c) != nil || c.Resource.Engine != "probe" || c.Node != r.PathValue("node") || c.Resource.Instance != r.PathValue("id") || c.Validate() != nil {
		p.fail(w, r, v, "probe.definition.action", diagnostic.Known("probe.action", "validation", errors.New("reload the selected definition and action")))
		return
	}
	setPrepared(v.Ops, c, raw, sig)
	if c.Action != "measure" {
		p.render(w, r, v, 200)
		return
	}
	ctx, cancel := p.operationContext(r)
	defer cancel()
	if err := p.backup.store.SubmitPrepared(ctx, c, "panel-owner:"+p.cfg.Owner); err != nil {
		v.Ops.SubmissionOutcome = submissionOutcome(err)
		p.fail(w, r, v, "probe.measure", err)
		return
	}
	p.flash(r, "job", "operation_queued", c.ID)
	p.redirect(w, r, "/operations/"+url.PathEscape(c.ID))
}
func (p *panel) operationalCancelMeasurement(w http.ResponseWriter, r *http.Request, s panelSession) {
	if !panelForm(w, r, s) {
		return
	}
	v, ok := p.livePage(w, r, s, "job")
	if !ok {
		return
	}
	v.Ops.DraftID = r.PathValue("id")
	ctx, cancel := p.operationContext(r)
	defer cancel()
	j, err := p.backup.store.CancelMeasurement(ctx, v.Ops.DraftID)
	if err != nil {
		p.fail(w, r, v, "probe.measure.cancel", err)
		return
	}
	p.redirect(w, r, "/operations/"+url.PathEscape(j.Command.ID))
}
