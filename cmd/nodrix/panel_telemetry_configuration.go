package main

import (
	"context"
	"crypto/hmac"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
)

type panelTelemetryConfiguration struct {
	Node, Expected, Raw, Signature, AttemptID string
	Runtime                                   *protocol.AgentRuntimeObservation
	Operation                                 *controller.AgentUpdateStatus
	Review                                    *protocol.AgentUpdateSelection
	Fields                                    map[string]string
	CanEdit, CanCancel, Uncertain             bool
}

var telemetrySourceFields = []struct{ Key, Label string }{
	{"node_resources", "telemetry_source_node_short"},
	{"stl_links", "telemetry_source_stl"},
	{"backhaul_runtime", "telemetry_source_backhaul"},
	{"frp_runtime", "telemetry_source_frp"},
	{"route_selection", "telemetry_source_route"},
	{"capability_mode", "telemetry_source_capabilities"},
}

func telemetryConfigurationURL(node, id string) string {
	path := "/monitoring/nodes/" + url.PathEscape(node) + "/collection"
	if id != "" {
		path += "?operation=" + url.QueryEscape(id)
	}
	return path
}
func telemetryConfigurationSignature(s panelSession, raw string) string {
	return operationSignature(s.ViewKey, "telemetry-configuration:"+raw)
}
func telemetryConfigurationFields(selection protocol.TelemetryConfiguration, r *protocol.TelemetryRuntimeReport) map[string]string {
	f := map[string]string{"mode": "inherit"}
	for _, s := range telemetrySourceFields {
		f[s.Key] = "inherit"
	}
	if r != nil && r.Settings != nil {
		f["sample_delay"], f["sample_timeout"], f["buffer_bytes"] = r.Settings.SampleDelay, r.Settings.SampleTimeout, strconv.FormatInt(r.Settings.BufferBytes, 10)
		f["capability_interval"] = r.Settings.CapabilityInterval
	}
	if o := selection.Override; o != nil {
		f["mode"] = "disabled"
		if o.Enabled {
			f["mode"] = "enabled"
		}
		if o.SampleDelay != "" {
			f["sample_delay"], f["sample_timeout"], f["buffer_bytes"] = o.SampleDelay, o.SampleTimeout, strconv.FormatInt(o.BufferBytes, 10)
		}
		for k, v := range map[string]*bool{"node_resources": o.NodeResources, "stl_links": o.STLLinks, "backhaul_runtime": o.BackhaulRuntime, "frp_runtime": o.FRPRuntime, "route_selection": o.RouteSelection} {
			if v != nil {
				f[k] = "disabled"
				if *v {
					f[k] = "enabled"
				}
			}
		}
		if o.CapabilityInterval != nil {
			f["capability_interval"] = *o.CapabilityInterval
			f["capability_mode"] = "disabled"
			if *o.CapabilityInterval != "" {
				f["capability_mode"] = "enabled"
			}
		}
	}
	return f
}

func readTelemetryConfigurationForm(f map[string]string, previous protocol.TelemetryConfiguration) (protocol.TelemetryConfiguration, error) {
	desired := previous.Clone()
	switch f["mode"] {
	case "inherit":
		desired.Override = nil
	case "disabled":
		if desired.Override == nil {
			desired.Override = &protocol.TelemetryOverride{}
		}
		desired.Override.Enabled = false
	case "enabled":
		batch, err := strconv.ParseInt(f["buffer_bytes"], 10, 64)
		if err != nil {
			return desired, errors.New("enter a positive buffer byte budget")
		}
		o := &protocol.TelemetryOverride{Enabled: true, SampleDelay: f["sample_delay"], SampleTimeout: f["sample_timeout"], BufferBytes: batch}
		for k, target := range map[string]**bool{"node_resources": &o.NodeResources, "stl_links": &o.STLLinks, "backhaul_runtime": &o.BackhaulRuntime, "frp_runtime": &o.FRPRuntime, "route_selection": &o.RouteSelection} {
			switch f[k] {
			case "inherit":
			case "enabled", "disabled":
				v := f[k] == "enabled"
				*target = &v
			default:
				return desired, errors.New("select inherit, enabled or disabled for each source")
			}
		}
		switch f["capability_mode"] {
		case "inherit":
		case "disabled":
			v := ""
			o.CapabilityInterval = &v
		case "enabled":
			v := f["capability_interval"]
			if v == "" {
				return desired, errors.New("select capability interval")
			}
			o.CapabilityInterval = &v
		default:
			return desired, errors.New("select capability acquisition mode")
		}
		desired.Override = o
	default:
		return desired, errors.New("select collection mode")
	}
	return desired, desired.Validate()
}
func telemetryConfigurationView(snapshot controller.MonitoringNodeSnapshot, op *controller.AgentUpdateStatus) *panelTelemetryConfiguration {
	n := snapshot.Node
	v := &panelTelemetryConfiguration{Node: n.Node, Runtime: panelTelemetryRuntime(n, snapshot.AsOf), Operation: op}
	if r := v.Runtime; r != nil && r.Telemetry.Selection != nil {
		s := r.Telemetry.Selection
		v.Expected = s.Fingerprint()
		v.Fields = telemetryConfigurationFields(*s, r.Telemetry)
		v.CanEdit = r.TelemetryChanges && s.Validate() == nil && s.Node == n.Node && s.Epoch == snapshot.Epoch
	}
	if op != nil && op.Request.TelemetryChange != nil {
		v.CanCancel = op.State == "queued" && n.Enrolled && !n.Revoked && op.Request.WriterGeneration == n.ControllerWriterGeneration
	}
	return v
}

// Recovery belongs to the exact review or retained operation being
// inspected; an older operation's selection is not this review's input.
func (v *panelTelemetryConfiguration) RecoverySelection() string {
	var recover *protocol.TelemetryConfiguration
	switch {
	case v.Review != nil && v.Review.TelemetryChange != nil:
		recover = &v.Review.TelemetryChange.Previous
	case v.Operation != nil && v.Operation.Request.TelemetryChange != nil:
		recover = &v.Operation.Request.TelemetryChange.Previous
	case v.Runtime != nil && v.Runtime.Telemetry != nil:
		recover = v.Runtime.Telemetry.Selection
	}
	if recover == nil {
		return ""
	}
	raw, err := json.MarshalIndent(recover, "", "  ")
	if err != nil {
		return ""
	}
	return string(raw)
}

func (v *panelTelemetryConfiguration) RequestJSON() string {
	return maintenanceRecoveryRequest(v.Review, v.Operation)
}
func (p *panel) loadTelemetryConfiguration(ctx context.Context, node, id string) (*panelTelemetryConfiguration, error) {
	snapshot, err := p.backup.store.ReadMonitoringNode(ctx, node)
	if err != nil {
		return nil, err
	}
	var op *controller.AgentUpdateStatus
	if id != "" {
		x, e := p.backup.store.AgentUpdate(ctx, id)
		if e != nil {
			return telemetryConfigurationView(snapshot, nil), e
		}
		if x.Request.Node != node || x.Request.TelemetryChange == nil {
			return telemetryConfigurationView(snapshot, nil), controller.ErrConflict
		}
		op = &x
	} else {
		op, err = p.backup.store.LatestTelemetryChange(ctx, node)
		if err != nil {
			return telemetryConfigurationView(snapshot, nil), err
		}
	}
	return telemetryConfigurationView(snapshot, op), nil
}
func (p *panel) telemetryConfigurationPage(w http.ResponseWriter, r *http.Request, s panelSession) {
	v, ok := p.livePage(w, r, s, "monitoring_collection")
	if !ok {
		return
	}
	ctx, cancel := p.operationContext(r)
	defer cancel()
	var err error
	v.Ops.TelemetryConfiguration, err = p.loadTelemetryConfiguration(ctx, r.PathValue("node"), r.URL.Query().Get("operation"))
	if err != nil {
		p.fail(w, r, v, "telemetry.configuration", err)
		return
	}
	p.render(w, r, v, http.StatusOK)
}
func (p *panel) telemetryConfigurationAction(w http.ResponseWriter, r *http.Request, s panelSession) {
	if !panelForm(w, r, s) {
		return
	}
	v, ok := p.livePage(w, r, s, "monitoring_collection")
	if !ok {
		return
	}
	ctx, cancel := p.operationContext(r)
	defer cancel()
	node := r.PathValue("node")
	var err error
	v.Ops.TelemetryConfiguration, err = p.loadTelemetryConfiguration(ctx, node, "")
	fail := func(e error) { p.fail(w, r, v, "telemetry.configuration", e) }
	if err != nil {
		fail(err)
		return
	}
	d := v.Ops.TelemetryConfiguration
	switch r.PostForm.Get("action") {
	case "review":
		d.Fields = map[string]string{}
		for _, k := range []string{"mode", "sample_delay", "sample_timeout", "buffer_bytes", "capability_interval"} {
			d.Fields[k] = r.PostForm.Get(k)
		}
		for _, s := range telemetrySourceFields {
			d.Fields[s.Key] = r.PostForm.Get(s.Key)
		}
		if !d.CanEdit || r.PostForm.Get("expected") != d.Expected {
			// Preserve the reviewed identity on stale submission; refresh explicitly.
			d.Expected = r.PostForm.Get("expected")
			fail(diagnostic.Known("telemetry.configuration.review", "conflict", controller.ErrConflict))
			return
		}
		previous := *d.Runtime.Telemetry.Selection
		desired, e := readTelemetryConfigurationForm(d.Fields, previous)
		if e != nil {
			fail(diagnostic.Known("telemetry.configuration.settings", "validation", e))
			return
		}
		sel := protocol.AgentUpdateSelection{ID: "telemetry-" + diagnostic.NewRequestID(), Node: node, OS: d.Runtime.Identity.OS, Arch: d.Runtime.Identity.Arch, Artifact: d.Runtime.Identity.Artifact, TelemetryChange: &protocol.TelemetryConfigurationChange{Previous: previous, Desired: desired}}
		if e = sel.Validate(); e != nil {
			fail(e)
			return
		}
		raw, e := json.Marshal(sel)
		if e != nil {
			fail(e)
			return
		}
		d.Review, d.Raw, d.Signature = &sel, string(raw), telemetryConfigurationSignature(s, string(raw))
		p.render(w, r, v, http.StatusOK)
	case "apply":
		raw, sig := r.PostForm.Get("selection"), r.PostForm.Get("signature")
		var sel protocol.AgentUpdateSelection
		if s.ViewKey == "" || !hmac.Equal([]byte(telemetryConfigurationSignature(s, raw)), []byte(sig)) || json.Unmarshal([]byte(raw), &sel) != nil || sel.Node != node || sel.TelemetryChange == nil || sel.Validate() != nil {
			fail(diagnostic.Known("telemetry.configuration.review", "validation", errors.New("review the exact collection change before applying")))
			return
		}
		d.Review, d.Raw, d.Signature, d.AttemptID = &sel, raw, sig, sel.ID
		out, e := p.backup.store.EnqueueTelemetryChange(ctx, sel, "panel-owner:"+p.cfg.Owner)
		if e != nil {
			d.Uncertain = !errors.Is(e, controller.ErrConflict) && !errors.Is(e, controller.ErrDenied)
			fail(e)
			return
		}
		p.redirect(w, r, telemetryConfigurationURL(node, out.Request.ID))
	case "cancel":
		id := r.PostForm.Get("operation")
		if !protocol.ValidID(id) {
			fail(controller.ErrConflict)
			return
		}
		d.AttemptID = id
		out, e := p.backup.store.CancelTelemetryChange(ctx, node, id)
		if e != nil {
			fail(e)
			return
		}
		p.redirect(w, r, telemetryConfigurationURL(node, out.Request.ID))
	default:
		fail(diagnostic.Known("telemetry.configuration.action", "validation", errors.New("select review, apply or cancel")))
	}
}
