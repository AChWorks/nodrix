package main

import (
	"crypto/hmac"
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// The existing correction flow edits selected ordinary endpoint settings,
// not a second resource form or a new native operation. Every other
// setting stays exactly as retained, including protected material refs,
// omitted values, role, native options and resource identity.
type correctionField struct {
	Name, Label, Value string
	Index              int
}

type correctionMember struct {
	Command  protocol.Command
	Fields   []correctionField `json:"-"`
	Rejected bool
}

const correctionFieldPrefix = "correction."

func correctionMembers(s *controller.CreationOwnerStatus) []correctionMember {
	if s == nil {
		return nil
	}
	stages := s.CorrectionRemainingStages()
	if len(stages) == 0 {
		return nil
	}
	settled := map[string]string{}
	for _, stage := range s.History.Stages {
		for _, child := range stage.Children {
			if child.Job == nil {
				settled[child.Reference.ID] = "unknown"
			} else {
				settled[child.Reference.ID] = child.Job.State
			}
		}
	}
	rejected := map[string]bool{}
	for _, child := range connectionRejected(s) {
		rejected[child.Reference.ID] = true
	}
	seen := map[string]bool{}
	var out []correctionMember
	for _, stage := range stages {
		for _, c := range stage.Commands {
			if seen[c.ID] || c.Action != "ensure" || c.QuickPairing != nil {
				continue
			}
			seen[c.ID] = true
			state, admitted := settled[c.ID]
			if admitted && (state != "rejected" || !rejected[c.ID]) {
				continue
			}
			fields := correctionResourceFields(c)
			if len(fields) != 0 {
				out = append(out, correctionMember{c, fields, admitted})
			}
		}
	}
	return out
}

// Field projection and application share one visitor. Existing native
// validation checks the complete result. The browser never supplies the
// retained base, engine, instance, credential or a replacement command.
func visitCorrectionFields(r *protocol.Resource, field func(key, label string, index int, value *string), port func(key, label string, index int, value *uint16)) error {
	if l := r.Link; l != nil && l.WireGuard == nil && l.IPsec == nil && l.Carrier == nil {
		field("underlay_local", "underlay_local", 0, &l.UnderlayLocal)
		field("underlay_peer", "underlay_peer", 0, &l.UnderlayPeer)
		field("local", "local", 0, &l.Local)
		field("peer", "peer", 0, &l.Peer)
		_, encap := l.STLNativeMode()
		if encap == "fou" || encap == "gue" {
			port("udp_port", "udp_port", 0, &l.UDPPort)
		}
	}
	if b := r.Backhaul; b != nil {
		field("tunnel", "tunnel", 0, &b.Tunnel)
		if b.Role == protocol.BackhaulServer {
			if b.Native == nil {
				field("entry", "entry", 0, &b.Entry)
				field("backend_endpoint", "backend_endpoint", 0, &b.Backend)
			} else {
				for i := range b.Native.Mappings {
					m := &b.Native.Mappings[i]
					field("entry", "entry", i+1, &m.Bind)
					port("end_port", "end_port", i+1, &m.EndPort)
					field("backend_endpoint", "backend_endpoint", i+1, &m.Backend)
				}
			}
		}
	}
	if f := r.FRP; f != nil {
		if s := f.Server; s != nil {
			field("frp_control", "frp_control", 0, &s.Control)
			field("frp_proxy_bind", "frp_proxy_bind", 0, &s.ProxyBind)
			for _, option := range frpServerOptions(&s.Options) {
				if listener, ok := option.target.(*uint16); ok && *listener != 0 {
					port(option.Key, option.Key, 0, listener)
				}
			}
			if s.Options.SubDomainHost != "" {
				field("frp_server_subdomain_host", "frp_server_subdomain_host", 0, &s.Options.SubDomainHost)
			}
			if s.Registration != nil {
				field("frp_registration_bind", "frp_registration_bind", 0, &s.Registration.Bind)
			}
			for i := range s.AllowPorts {
				p := &s.AllowPorts[i]
				port("frp_port_start", "frp_port_start", i+1, &p.Start)
				port("frp_port_end", "frp_port_end", i+1, &p.End)
			}
		} else if c := f.Client; c != nil {
			field("frp_server", "frp_server", 0, &c.Server)
			field("frp_source", "frp_source", 0, &c.Source)
			for i := range c.Proxies {
				p := &c.Proxies[i]
				field("frp_proxy_backend", "frp_proxy_backend", i+1, &p.Backend)
				if !protocol.FRPRoutedProxy(p.Protocol) {
					port("frp_proxy_port", "frp_proxy_port", i+1, &p.RemotePort)
					continue
				}
				row := map[string]string{}
				fillFRPRoute(row, p.Route)
				changed := false
				for _, key := range frpRouteKeys(p.Protocol) {
					v := row[key]
					field(key, key, i+1, &v)
					if v != row[key] {
						row[key], changed = v, true
					}
				}
				if changed {
					route, err := parseFRPRoute(row)
					if err != nil {
						return err
					}
					p.Route = route
				}
			}
		}
	}
	return nil
}

func correctionFieldName(id, key string, index int) string {
	return correctionFieldPrefix + id + "." + key + "." + strconv.Itoa(index)
}

func correctionResourceFields(c protocol.Command) []correctionField {
	var fields []correctionField
	add := func(key, label string, index int, value string) {
		fields = append(fields, correctionField{Name: correctionFieldName(c.ID, key, index), Label: label, Value: value, Index: index})
	}
	visitCorrectionFields(&c.Resource, func(key, label string, index int, value *string) {
		add(key, label, index, *value)
	}, func(key, label string, index int, value *uint16) {
		v := ""
		if *value != 0 || key == "frp_proxy_port" {
			v = strconv.Itoa(int(*value))
		}
		add(key, label, index, v)
	})
	return fields
}

func hasCorrectionFields(v url.Values) bool {
	for key := range v {
		if strings.HasPrefix(key, correctionFieldPrefix) {
			return true
		}
	}
	return false
}

func applyCorrectionFields(s *controller.CreationOwnerStatus, draft *controller.CreationCorrectionDraft, form url.Values) error {
	if !hasCorrectionFields(form) {
		return nil
	}
	if s == nil || s.Plan.WorkflowID != draft.WorkflowID || s.Plan.Revision != draft.ExpectedPlanRevision || s.History.Revision != draft.ExpectedStageRevision {
		return connectionFormError("Reload the exact current workflow revision.")
	}
	return applyProjectedCorrectionFields(correctionMembers(s), draft, form)
}

// The signed browser projection uses the existing session-bound review
// signature. Current typed correction admission still validates the
// exact revisions, retained effects and the current mutation grant.
// Do not add a separate read-grant prerequisite at submission time.
type correctionView struct {
	WorkflowID                  string
	PlanRevision, StageRevision int64
	Members                     []correctionMember
}

func setCorrectionView(s panelSession, o *panelOperations) {
	if o == nil || o.ConnectionStatus == nil || s.ViewKey == "" {
		return
	}
	v := o.ConnectionStatus
	members := correctionMembers(v)
	if len(members) == 0 {
		return
	}
	raw, err := json.Marshal(correctionView{v.Plan.WorkflowID, v.Plan.Revision, v.History.Revision, members})
	if err != nil {
		return
	}
	o.CorrectionView, o.CorrectionSignature = string(raw), operationSignature(s.ViewKey, "connection-correction\x00"+string(raw))
}

func applySignedCorrectionFields(s panelSession, draft *controller.CreationCorrectionDraft, form url.Values) error {
	if !hasCorrectionFields(form) {
		return nil
	}
	raw, sig := form.Get("correction_view"), form.Get("correction_signature")
	var v correctionView
	if s.ViewKey == "" || raw == "" || !hmac.Equal([]byte(sig), []byte(operationSignature(s.ViewKey, "connection-correction\x00"+raw))) ||
		json.Unmarshal([]byte(raw), &v) != nil || v.WorkflowID != draft.WorkflowID || v.PlanRevision != draft.ExpectedPlanRevision || v.StageRevision != draft.ExpectedStageRevision {
		return connectionFormError("Reload the exact current workflow revision.")
	}
	return applyProjectedCorrectionFields(v.Members, draft, form)
}

func applyProjectedCorrectionFields(members []correctionMember, draft *controller.CreationCorrectionDraft, form url.Values) error {
	used := map[string]bool{}
	// Keep the input unchanged when another field fails validation.
	changes := append([]controller.CreationOperationChange{}, draft.Operations...)
	for _, member := range members {
		c := member.Command
		// Deep copy only the exact retained base. The submitted form
		// cannot modify anything not represented by these native fields.
		raw, err := json.Marshal(c.Resource)
		if err != nil {
			return err
		}
		var target protocol.Resource
		if err = json.Unmarshal(raw, &target); err != nil {
			return err
		}
		changed := false
		var fieldErr error
		get := func(key string, index int) (string, bool) {
			name := correctionFieldName(c.ID, key, index)
			values, ok := form[name]
			if !ok {
				return "", false
			}
			used[name] = true
			if len(values) != 1 {
				fieldErr = connectionFormError("Select one value for each affected native field.")
				return "", false
			}
			return values[0], true
		}
		err = visitCorrectionFields(&target, func(key, _ string, index int, value *string) {
			if v, ok := get(key, index); ok && v != *value {
				*value, changed = v, true
			}
		}, func(key, _ string, index int, value *uint16) {
			if v, ok := get(key, index); ok {
				n, e := nativeFormPort(v)
				if e != nil {
					fieldErr = connectionFormError(fmt.Sprintf("Invalid %s on selected %s.", key, c.Resource.Key()))
				} else if n != *value {
					*value, changed = n, true
				}
			}
		})
		if err != nil {
			return err
		}
		if fieldErr != nil {
			return fieldErr
		}
		if !changed {
			continue
		}
		if err = target.Validate(); err != nil {
			return connectionFormError(fmt.Sprintf("Selected %s: %s", c.Resource.Key(), err.Error()))
		}
		found := false
		for i := range changes {
			if changes[i].OperationID == c.ID {
				changes[i].Resource = &target
				found = true
				break
			}
		}
		if !found {
			if member.Rejected {
				return connectionFormError("Select the affected rejected member for correction.")
			}
			changes = append(changes, controller.CreationOperationChange{OperationID: c.ID, Resource: &target})
		}
	}
	for k := range form {
		if strings.HasPrefix(k, correctionFieldPrefix) && !used[k] {
			return connectionFormError("Reload the selected affected native fields.")
		}
	}
	draft.Operations = changes
	return nil
}

// Keep submitted values on a validation error, but only for the exact
// currently displayed retained selection. Never rebind to a new revision.
func correctionFieldValue(values url.Values, field correctionField) string {
	if vs, ok := values[field.Name]; ok && len(vs) == 1 {
		return vs[0]
	}
	return field.Value
}

func correctionRetrySelected(values url.Values, id string) bool {
	if values == nil {
		return true
	}
	for _, v := range values["retry"] {
		if v == id {
			return true
		}
	}
	return false
}

func correctionDependencySelected(values url.Values, stage, before, after string) bool {
	for i, id := range values["dependency_stage"] {
		if id == stage && i < len(values["dependency_before"]) && i < len(values["dependency_after"]) &&
			values["dependency_before"][i] == before && values["dependency_after"][i] == after {
			return true
		}
	}
	return false
}
