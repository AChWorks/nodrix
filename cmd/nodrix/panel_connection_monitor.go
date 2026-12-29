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
	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
)

func connectionEngines(members []controller.CreationEvidenceMember) []string {
	var labels []string
	for _, member := range members {
		label := nativeEngineLabel(panelEngine(member.Selection.Resource))
		if label != "" && !slices.Contains(labels, label) {
			labels = append(labels, label)
		}
	}
	return labels
}

var monitorMethods = []string{"icmp", "tcp", "tls", "http", "https", "dns", "udp_echo"}

func monitorLayer(method string) string {
	switch method {
	case "icmp":
		return "overlay"
	case "tcp", "tls":
		return "endpoint"
	}
	return "application"
}
func monitorHint(v url.Values) string {
	if v == nil {
		return "auto"
	}
	if v.Get("transfer") == "backhaul:udp" || v.Get("transfer") == "frp" && v.Get("proxy_protocol") == "udp" {
		return "udp_echo"
	}
	if connectionHasTransfer(v) {
		return "tcp"
	}
	if v.Get("connectivity") == "new" {
		return "icmp"
	}
	return "auto"
}

func monitorNext(kind, id, method string) string {
	if method != "auto" && !slices.Contains(monitorMethods, method) {
		return connectionURL(kind, id)
	}
	return probeDefinitionsPath + "/new?" + url.Values{"connection": {id}, "association": {kind}, "method": {method}}.Encode()
}

type panelMonitorSetup struct {
	controller.ConnectionProbePlan
	Method   string
	Target   int
	Snapshot string
	Back     string
	ErrorKey string
}

// Use the existing conditional form display when the operator changes origin.
func (m *panelMonitorSetup) IndependentNodes() string {
	var nodes []string
	for _, node := range m.Nodes {
		if m.Independent(node) {
			nodes = append(nodes, node)
		}
	}
	return strings.Join(nodes, ",")
}

func (m *panelMonitorSetup) current(snapshot string) bool {
	return !m.Pending && !m.Blocked && len(m.Targets) > 0 && m.Snapshot == snapshot
}

func (p *panel) loadMonitor(ctx context.Context, o *panelOperations, q url.Values) error {
	plan, err := p.backup.store.ReadConnectionProbePlan(ctx, q.Get("association"), q.Get("connection"))
	if err != nil {
		return err
	}
	raw, err := json.Marshal(plan)
	if err != nil {
		return err
	}
	setup := &panelMonitorSetup{ConnectionProbePlan: plan, Snapshot: protocol.Digest(raw), Back: connectionURL(plan.Kind, plan.ID)}
	setup.Method = q.Get("method")
	if !slices.Contains(monitorMethods, setup.Method) {
		setup.Method = "auto"
	}
	o.Monitor = setup
	if plan.Pending || len(plan.Targets) == 0 {
		return nil
	}
	i, _ := strconv.Atoi(q.Get("target"))
	if i < 0 || i >= len(plan.Targets) {
		i = 0
	}
	setup.Target = i
	return nil
}

func (p *panel) monitorForm(o *panelOperations, q url.Values) {
	m := o.Monitor
	if m.Pending || len(m.Targets) == 0 || o.ProbeEditing {
		return
	}
	target := m.Targets[m.Target]
	method := q.Get("method")
	if !slices.Contains(monitorMethods, method) {
		method = target.Method
	}
	f := o.Form
	f["instance"] = "check-" + o.DraftID[:12]
	f["node"] = target.Node
	f["probe_kind"] = method
	f["probe_address"] = target.Address
	if target.Port != 0 && method != "icmp" {
		f["probe_port"] = strconv.Itoa(int(target.Port))
	}
	if method == "dns" {
		f["probe_dns_query"] = "A"
	}
}

func (p *panel) monitorCommand(ctx context.Context, o *panelOperations, form url.Values) (protocol.Command, error) {
	var empty protocol.Command
	if err := p.loadMonitor(ctx, o, form); err != nil {
		return empty, err
	}
	m := o.Monitor
	if !m.current(form.Get("snapshot")) {
		return empty, controller.ErrConflict
	}
	f := form
	if f.Get("editing") == "yes" {
		row, err := p.backup.store.ReadProbeDefinition(ctx, f.Get("node"), f.Get("instance"))
		if err != nil {
			return empty, err
		}
		d := row.EditableDefinition()
		if d == nil || d.Spec.PathRef == nil || d.Spec.PathRef.ID != m.ID || d.Spec.PathRef.Revision != m.Revision || row.PreviousRevision() != f.Get("previous_revision") {
			return empty, controller.ErrConflict
		}
		// Preserve labels, independent service reference and source bindings
		// which are not editable in the compact connection form.
		fillProbeDefinitionForm(o, row, *d)
		for _, k := range probeDefinitionFields {
			if !f.Has(k) && k != "probe_paused" {
				f.Set(k, o.Form[k])
			}
		}
	}
	if !slices.Contains(m.Nodes, f.Get("node")) {
		return empty, controller.ErrConflict
	}
	method := f.Get("probe_kind")
	f.Set("probe_layer", monitorLayer(method))
	if method == "icmp" {
		f.Del("probe_port")
	}
	if method != "http" && method != "https" {
		f.Del("probe_http_path")
		f.Del("probe_expected_status")
	}
	if method != "dns" {
		f.Del("probe_dns_query")
	}
	if !slices.Contains([]string{"http", "https", "tls", "dns"}, method) {
		f.Del("probe_host")
	}
	for _, k := range additionalDependencyFields {
		f.Del(k)
		f.Del("extra_" + k)
	}
	f.Set("path_id", m.ID)
	f.Set("path_revision", m.Revision)
	for _, dep := range m.Dependencies {
		for k, value := range probeDependencyFormRow(dep) {
			f.Add("extra_"+k, value)
		}
	}
	c, err := parseNativeProbeDefinitionForm(o, f)
	if err != nil {
		return c, err
	}
	if !slices.Contains(monitorMethods, method) {
		return c, errors.New("select a supported check")
	}
	return c, nil
}

func (p *panel) monitorConflict(w http.ResponseWriter, r *http.Request, v panelPage, q url.Values) {
	if v.Ops.Monitor == nil {
		// Retirement can invalidate the selection before a plan is available.
		id := q.Get("connection")
		v.Ops.Monitor = &panelMonitorSetup{Back: connectionURL(q.Get("association"), id)}
		v.Ops.Monitor.Name = id
	}
	v.Ops.Monitor.Pending = true
	v.Error = panelText(v.Lang, "monitor_changed")
	p.render(w, r, v, http.StatusConflict)
}

func (p *panel) monitorPreview(w http.ResponseWriter, r *http.Request, s panelSession, v panelPage) {
	ctx, cancel := p.operationContext(r)
	defer cancel()
	o := v.Ops
	o.ProbeEditing = r.PostForm.Get("editing") == "yes"
	c, err := p.monitorCommand(ctx, o, r.PostForm)
	if err != nil {
		if errors.Is(err, controller.ErrConflict) {
			p.monitorConflict(w, r, v, r.PostForm)
			return
		}
		if o.Monitor != nil {
			o.Monitor.ErrorKey = "monitor_invalid"
			switch {
			case o.Form["probe_address"] == "":
				o.Monitor.ErrorKey = "monitor_address"
			case o.Form["probe_kind"] != "icmp" && o.Form["probe_port"] == "":
				o.Monitor.ErrorKey = "monitor_port"
			case err.Error() == "invalid probe_port":
				o.Monitor.ErrorKey = "monitor_port"
			case err.Error() == "interval: positive duration required":
				o.Monitor.ErrorKey = "monitor_interval"
			default:
				if _, e := protocol.ParseProbeAddress(o.Form["probe_address"]); e != nil {
					o.Monitor.ErrorKey = "monitor_address"
				} else if o.Form["probe_kind"] == "dns" && o.Form["probe_host"] == "" {
					o.Monitor.ErrorKey = "monitor_dns"
				}
			}
			v.Error = panelText(v.Lang, o.Monitor.ErrorKey)
			p.render(w, r, v, 422)
		} else {
			p.fail(w, r, v, "monitor.validate", err)
		}
		return
	}
	p.previewProbe(ctx, w, r, s, v, c)
}

// The connection context is part of the reviewed operation, including
// retries. It cannot be stripped to submit through the generic job form.
func monitorSignature(key, kind, snapshot, raw string) string {
	return operationSignature(key, "connection-monitor\x00"+kind+"\x00"+snapshot+"\x00"+raw)
}

func (p *panel) monitorConfirm(w http.ResponseWriter, r *http.Request, s panelSession) {
	if !panelForm(w, r, s) {
		return
	}
	v, ok := p.livePage(w, r, s, "probe_definition_form")
	if !ok {
		return
	}
	f := r.PostForm
	raw, sig, kind, snapshot := f.Get("prepared"), f.Get("signature"), f.Get("monitor_association"), f.Get("snapshot")
	var c protocol.Command
	if !hmac.Equal([]byte(sig), []byte(monitorSignature(s.ViewKey, kind, snapshot, raw))) || json.Unmarshal([]byte(raw), &c) != nil || c.Action != "ensure" || c.Resource.Probe == nil || c.Resource.Probe.Spec.PathRef == nil {
		p.fail(w, r, v, "monitor.signature", diagnostic.Known("preview.signature", "validation", errors.New("review this check again")))
		return
	}
	ctx, cancel := p.operationContext(r)
	defer cancel()
	q := url.Values{"association": {kind}, "connection": {c.Resource.Probe.Spec.PathRef.ID}}
	if err := p.loadMonitor(ctx, v.Ops, q); err != nil {
		if errors.Is(err, controller.ErrConflict) {
			p.monitorConflict(w, r, v, q)
			return
		}
		p.fail(w, r, v, "monitor.load", err)
		return
	}
	m := v.Ops.Monitor
	if !m.current(snapshot) {
		p.monitorConflict(w, r, v, q)
		return
	}
	if f.Get("monitor_action") == "edit" {
		o := v.Ops
		o.DraftID = c.ID
		o.ProbeEditing = c.PreviousProbeRevision != ""
		row := controller.ProbeDefinitionRow{Node: c.Node, ID: c.Resource.Instance, Fence: c.Fence}
		fillProbeDefinitionForm(o, row, *c.Resource.Probe)
		o.Form["previous_revision"] = c.PreviousProbeRevision
		m.Method = c.Resource.Probe.Spec.Kind
		for i, t := range m.Targets {
			if t.Node == c.Node && t.Address == c.Resource.Probe.Spec.Address && t.Port == c.Resource.Probe.Spec.Port {
				m.Target = i
				break
			}
		}
		p.render(w, r, v, 200)
		return
	}
	setPrepared(v.Ops, c, raw, sig)
	if f.Get("monitor_action") != "save" || f.Get("confirm") != "yes" {
		m.ErrorKey = "confirm_operation"
		v.Error = panelText(v.Lang, m.ErrorKey)
		p.render(w, r, v, 422)
		return
	}
	if err := p.backup.store.SubmitPrepared(ctx, c, "panel-owner:"+p.cfg.Owner); err != nil {
		p.fail(w, r, v, "monitor.submit", err)
		return
	}
	p.flash(r, "connection_detail", "operation_queued", c.ID)
	p.redirect(w, r, m.Back)
}
