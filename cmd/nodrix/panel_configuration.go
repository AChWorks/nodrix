package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/protocol"
)

type nativeEditDraft struct {
	Resource protocol.Resource
	Values   url.Values
	Mappings []map[string]string
}

func configurationAvailable(j controller.Job) bool {
	c, r := j.Command, j.Receipt
	return j.State == "verified" && c.Action == "inspect" && c.InstanceLifecycle != nil && r != nil && !r.LocalAuthority &&
		(c.Resource.Backhaul != nil || c.Resource.FRP != nil) && (r.DesiredLifecycle == protocol.InstanceActive || r.DesiredLifecycle == protocol.InstanceStopped) &&
		r.LifecycleRevision != "" && r.NativeInstanceIdentity != "" && r.NativeInstanceRevision != ""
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
		v.Set("udp", "yes")
	}
	if b.Native != nil {
		for _, f := range b.Native.Options.Entries(*b) {
			if f.Present {
				v.Set("bh_"+b.Role+"_"+f.Name, fmt.Sprint(f.Value))
			}
		}
		for _, m := range b.Native.Mappings {
			end := ""
			if m.EndPort != 0 {
				end = fmt.Sprint(m.EndPort)
			}
			o.NativeEdit.Mappings = append(o.NativeEdit.Mappings, map[string]string{"entry": m.Bind, "end_port": end, "backend": m.Backend})
		}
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
		b.UDP = v.Get("udp") == "yes"
		if b.Native != nil {
			opts, err := parseConnectionBackhaulOptions(v, b.Transport, b.Role)
			if err != nil {
				return to, err
			}
			n := *b.Native
			n.Options = opts
			rows, complete := frpFormRows(v, []string{"entry", "end_port", "backend"})
			if !complete {
				return to, connectionFormError("Incomplete Backhaul mapping row.")
			}
			n.Mappings = nil
			for _, row := range rows {
				if row["entry"] == "" && row["end_port"] == "" && row["backend"] == "" {
					continue
				}
				end, err := pairFormPort(row["end_port"])
				if err != nil {
					return to, err
				}
				n.Mappings = append(n.Mappings, protocol.BackhaulMapping{Bind: row["entry"], EndPort: end, Backend: row["backend"]})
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
		f := make(url.Values)
		for k, vs := range v {
			f[k] = append([]string(nil), vs...)
		}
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

func (p *panel) operationalConfigurationPreview(w http.ResponseWriter, r *http.Request, s panelSession) {
	if !panelForm(w, r, s) {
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
	var c protocol.Command
	if err == nil {
		c, err = p.backup.store.PreviewNativeConfiguration(ctx, controller.NativeConfigurationPreview{InspectionID: j.Command.ID, OperationID: r.PostForm.Get("id"), Target: target}, "panel-owner:"+p.cfg.Owner)
	}
	if err != nil {
		p.fail(w, r, v, "configuration.preview", err)
		return
	}
	raw, _ := json.Marshal(c)
	setPrepared(v.Ops, c, string(raw), operationSignature(s.ViewKey, string(raw)))
	p.render(w, r, v, http.StatusOK)
}
func (p *panel) humanConfigurationPreview(w http.ResponseWriter, r *http.Request, s panelSession) {
	if !panelForm(w, r, s) {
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
		p.humanReviewCommand(w, r, s, v, protocol.Command{}, localCatalogFailure(err))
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
	p.humanReviewCommand(w, r, s, v, protocol.Command{}, failure)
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
		for _, k := range []string{"entry", "end_port", "backend"} {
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
