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

func monitorNext(kind, id string, form url.Values) string {
	method := form.Get("monitor_method")
	if method != "auto" && !slices.Contains(monitorMethods, method) {
		return connectionURL(kind, id)
	}
	m := panelMonitorSetup{
		ConnectionProbePlan: controller.ConnectionProbePlan{Kind: kind, ID: id},
		Method:              method, Origin: form.Get("monitor_origin"),
		Status: form.Get("monitor_status"), Listener: form.Get("monitor_listener"),
	}
	return m.SetupURL(-1)
}

// Carry only setup hints through the wait for verified endpoints. Never copy
// the connection POST, host, path or any prepared command into a URL.
func (m *panelMonitorSetup) SetupURL(target int) string {
	q := url.Values{"connection": {m.ID}, "association": {m.Kind}, "method": {m.Method}}
	if protocol.ValidID(m.Origin) {
		q.Set("monitor_origin", m.Origin)
	}
	if m.Method == "http" || m.Method == "https" {
		if n, err := strconv.Atoi(m.Status); err == nil && n >= 100 && n <= 599 {
			q.Set("monitor_status", strconv.Itoa(n))
		}
	}
	if target < 0 && protocol.ValidDigest(m.Listener) {
		q.Set("monitor_listener", m.Listener)
	}
	if target >= 0 {
		q.Set("target", strconv.Itoa(target))
	}
	return probeDefinitionsPath + "/new?" + q.Encode()
}

type panelMonitorSetup struct {
	controller.ConnectionProbePlan
	Method                   string
	Origin, Status, Listener string
	Target                   int
	Snapshot                 string
	Back                     string
	ErrorKey                 string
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

// Explicit choices win. Otherwise a web check needs a TCP listener and
// DNS starts with UDP. Never suggest a link peer as a service listener.
func (m *panelMonitorSetup) selectTarget(q url.Values) {
	if node := q.Get("monitor_origin"); slices.Contains(m.Nodes, node) {
		m.Origin = node
	}
	if m.Method == "http" || m.Method == "https" {
		m.Status = q.Get("monitor_status")
	}
	want := m.Method
	switch want {
	case "http", "https", "tls":
		want = "tcp"
	case "dns":
		want = "udp_echo"
	}
	compatible := func(t controller.ConnectionProbeTarget) bool {
		// A link target is the remote peer seen from t.Node. Using it
		// from the opposite end could probe that node's own IP.
		return t.Method != "icmp" || ((want == "auto" || want == "icmp") && (m.Origin == "" || m.Origin == t.Node))
	}
	m.Target = -1
	if i, err := strconv.Atoi(q.Get("target")); err == nil && i >= 0 && i < len(m.Targets) {
		if compatible(m.Targets[i]) {
			m.Target = i
		}
		return
	}
	if key := q.Get("monitor_listener"); protocol.ValidDigest(key) {
		m.Listener = key
		m.Target = slices.IndexFunc(m.Targets, func(t controller.ConnectionProbeTarget) bool { return t.Key() == key && compatible(t) })
		return
	}
	m.Target = slices.IndexFunc(m.Targets, func(t controller.ConnectionProbeTarget) bool {
		return (want == "auto" || t.Method == want) && compatible(t)
	})
}

func (m *panelMonitorSetup) current(snapshot string) bool {
	return !m.Pending && !m.Blocked && len(m.Targets) > 0 && m.Snapshot == snapshot
}

func (p *panel) loadMonitor(ctx context.Context, o *panelOperations, q url.Values, edit controller.ConnectionProbeEdit) error {
	plan, err := p.backup.store.ReadConnectionProbePlan(ctx, q.Get("association"), q.Get("connection"), edit)
	if err != nil {
		return err
	}
	setup := &panelMonitorSetup{ConnectionProbePlan: plan, Snapshot: plan.Snapshot(), Back: connectionURL(plan.Kind, plan.ID)}
	setup.Method = q.Get("method")
	if !slices.Contains(monitorMethods, setup.Method) {
		setup.Method = "auto"
	}
	o.Monitor = setup
	setup.selectTarget(q)
	return nil
}

func (p *panel) monitorForm(o *panelOperations) {
	m := o.Monitor
	if m.Pending || len(m.Targets) == 0 || o.ProbeEditing {
		return
	}
	target := controller.ConnectionProbeTarget{Node: m.Targets[0].Node, Method: m.Targets[0].Method}
	if m.Target >= 0 {
		target = m.Targets[m.Target]
	}
	method := m.Method
	if method == "auto" {
		method = target.Method
	}
	f := o.Form
	f["instance"] = "check-" + o.DraftID[:12]
	f["node"] = target.Node
	if m.Origin != "" {
		f["node"] = m.Origin
	}
	f["probe_expected_status"] = m.Status
	f["probe_kind"] = method
	// A loopback listener on a different member would check the observer
	// itself. Leave the address editable instead of guessing a public IP.
	if addr, err := protocol.ParseProbeAddress(target.Address); err == nil && addr.IsLoopback() && f["node"] != target.Node {
		target.Address = ""
	}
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
	var edit controller.ConnectionProbeEdit
	if form.Get("editing") == "yes" {
		edit = controller.ConnectionProbeEdit{Node: form.Get("node"), ID: form.Get("instance"), Revision: form.Get("previous_revision")}
	}
	if err := p.loadMonitor(ctx, o, form, edit); err != nil {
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
	if slices.Contains(monitorMethods, method) {
		m.Method, m.Origin, m.Status = method, f.Get("node"), f.Get("probe_expected_status")
	}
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
	if err := p.loadMonitor(ctx, v.Ops, q, controller.ConnectionProbeEdit{Node: c.Node, ID: c.Resource.Instance, Revision: c.PreviousProbeRevision}); err != nil {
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
		m.Method, m.Origin, m.Status = c.Resource.Probe.Spec.Kind, c.Node, o.Form["probe_expected_status"]
		m.Target = -1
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
	if err := p.backup.store.SubmitConnectionProbe(ctx, c, m.ConnectionProbePlan, "panel-owner:"+p.cfg.Owner); err != nil {
		if errors.Is(err, controller.ErrConflict) {
			p.monitorConflict(w, r, v, q)
			return
		}
		p.fail(w, r, v, "monitor.submit", err)
		return
	}
	p.flash(r, "connection_detail", "operation_queued", c.ID)
	p.redirect(w, r, m.Back)
}
