package main

import (
	"context"
	"crypto/hmac"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// This view contains only owner-visible route inventory and exact
// non-secret maintenance selections. The existing session signature and
// CSRF boundary bind the single reviewed admission.
type panelManagementPaths struct {
	Relay                                                    *panelRelay
	Choices                                                  []relayChoice
	RelayKey                                                 string
	Node, Name                                               string
	Runtime                                                  *protocol.AgentRuntimeObservation
	Operation                                                *controller.AgentUpdateStatus
	Primary, Alternates, Expected, Raw, Signature, AttemptID string
	Review                                                   *protocol.AgentUpdateSelection
	CanEdit, CanCancel, Uncertain, Reported                  bool
	Address, Replacement, AddressNext                        string
	AddressReview                                            *controller.AddressReviewPage
	AddressNodeNames                                         map[string]string
}

// Management inventory uses the same owner-only, paginated node evidence as
// the fleet view. Route changes remain exclusively node-scoped and reviewed.
func (p *panel) managementInventory(w http.ResponseWriter, r *http.Request, s panelSession) {
	v, ok := p.livePage(w, r, s, "settings_management")
	if !ok {
		return
	}
	q, err := opQuery(r, "nodes")
	if err != nil {
		p.fail(w, r, v, "management", err)
		return
	}
	ctx, cancel := p.operationContext(r)
	defer cancel()
	x, err := p.backup.store.ListNodes(ctx, q)
	if err != nil {
		p.fail(w, r, v, "management", err)
		return
	}
	// A configured listener is not an Agent's reported HTTPS authority.
	if g, applying, uncertain := p.backup.generationState(); !applying && !uncertain {
		v.Listen = g.config.Listen
	}
	v.Ops.Query, v.Ops.Nodes, v.Ops.AsOf = q, x.Items, x.AsOf
	v.Ops.ReadComplete = true
	v.Ops.Next = nextBrowse(q, x.NextCursor)
	p.render(w, r, v, http.StatusOK)
}

func managementPathsURL(node, operation string) string {
	path := "/nodes/" + url.PathEscape(node) + "/management"
	if operation != "" {
		path += "?operation=" + url.QueryEscape(operation)
	}
	return path
}

func managementPathChangeSignature(s panelSession, raw string) string {
	return operationSignature(s.ViewKey, "management-path-change:"+raw)
}

func managementRecoveryCommand(paths protocol.ManagementPathSelection) string {
	// Every value is independently shell-quoted, including an explicit
	// empty primary. The normal local command never needs a secret.
	quote := func(s string) string { return "'" + strings.ReplaceAll(s, "'", "'\"'\"'") + "'" }
	cmd := "nodrix recovery node management-paths set -primary " + quote(paths.Primary)
	for _, a := range paths.Alternates {
		cmd += " -alternate " + quote(a)
	}
	return cmd + "\nnodrix recovery node management-paths activate"
}

func managementPathsView(n protocol.NodeInventory, op *controller.AgentUpdateStatus) *panelManagementPaths {
	v := &panelManagementPaths{Node: n.Node, Name: panelNodeName(n), Runtime: n.LastRuntime, Operation: op, Reported: panelNodeReportedRoute(n) != nil}
	if r := n.LastRuntime; r != nil && r.ManagementPaths != nil {
		p := *r.ManagementPaths
		v.Primary, v.Alternates, v.Expected = p.Primary, strings.Join(p.Alternates, "\n"), p.Fingerprint()
		v.CanEdit = r.ManagementChanges && n.Enrolled && !n.Revoked && n.WriterGeneration == n.ControllerWriterGeneration
	}
	if op != nil && op.Request.ManagementChange != nil {
		v.CanCancel = op.State == "queued" && n.Enrolled && !n.Revoked && op.Request.WriterGeneration == n.ControllerWriterGeneration
	}
	return v
}

// Derive recovery from the selection being presented, not from a cached
// previous operation. The retained operation remains separately visible.
func (v *panelManagementPaths) RecoveryCommand() string {
	if v.Review != nil && v.Review.ManagementChange != nil {
		return managementRecoveryCommand(v.Review.ManagementChange.Previous)
	}
	if op := v.Operation; op != nil && op.Request.ManagementChange != nil {
		return managementRecoveryCommand(op.Request.ManagementChange.Previous)
	}
	if r := v.Runtime; r != nil && r.ManagementPaths != nil {
		return managementRecoveryCommand(*r.ManagementPaths)
	}
	return ""
}

// A review or an uncertain submission is not itself a retained request.
// Use the existing exact-operation lookup to recover its actual request.
func maintenanceRecoveryRequest(review *protocol.AgentUpdateSelection, op *controller.AgentUpdateStatus) string {
	if review != nil || op == nil {
		return ""
	}
	raw, err := json.MarshalIndent(op.Request, "", "  ")
	if err != nil {
		return ""
	}
	return string(raw)
}

func (v *panelManagementPaths) RequestJSON() string {
	return maintenanceRecoveryRequest(v.Review, v.Operation)
}

func (p *panel) loadManagementPaths(ctx context.Context, node, id string) (*protocol.NodeInventory, *panelManagementPaths, error) {
	n, err := p.backup.store.Inventory(ctx, node)
	if err != nil {
		return nil, nil, err
	}
	var op *controller.AgentUpdateStatus
	if id != "" {
		x, e := p.backup.store.AgentUpdate(ctx, id)
		if e != nil {
			return &n, managementPathsView(n, nil), e
		}
		if x.Request.Node != node || x.Request.ManagementChange == nil {
			return &n, managementPathsView(n, nil), diagnostic.Known("management_paths.operation", "conflict", controller.ErrConflict)
		}
		op = &x
	} else {
		op, err = p.backup.store.LatestManagementPathChange(ctx, node)
		if err != nil {
			return &n, managementPathsView(n, nil), err
		}
	}
	d := managementPathsView(n, op)
	err = p.fillRelay(ctx, n, d)
	return &n, d, err
}

func (p *panel) operationalManagementPaths(w http.ResponseWriter, r *http.Request, s panelSession) {
	v, ok := p.livePage(w, r, s, "node_management")
	if !ok {
		return
	}
	ctx, cancel := p.operationContext(r)
	defer cancel()
	var err error
	v.Ops.Node, v.Ops.ManagementPaths, err = p.loadManagementPaths(ctx, r.PathValue("node"), r.URL.Query().Get("operation"))
	if err != nil {
		p.fail(w, r, v, "management_paths", err)
		return
	}
	d := v.Ops.ManagementPaths
	values, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		p.fail(w, r, v, "address_review", controller.ErrBrowseQuery)
		return
	}
	if values.Has("address") || values.Has("replacement") || values.Has("address_cursor") {
		d.Address, d.Replacement = values.Get("address"), values.Get("replacement")
		query := url.Values{"limit": {"25"}}
		for _, key := range []string{"address", "replacement"} {
			if values.Has(key) {
				query[key] = values[key]
			}
		}
		if values.Has("address_cursor") {
			query["cursor"] = values["address_cursor"]
		}
		selection, e := controller.ParseAddressReviewQuery(d.Node, query.Encode())
		if e != nil {
			p.fail(w, r, v, "address_review", e)
			return
		}
		review, e := p.backup.store.ReviewAddressReferences(ctx, selection)
		if e != nil {
			p.fail(w, r, v, "address_review", e)
			return
		}
		d.AddressReview = &review
		var nodeIDs []string
		for _, item := range review.Items {
			if item.Node != "" {
				nodeIDs = append(nodeIDs, item.Node)
			}
		}
		// Owner-only, bounded to this already selected review page. Missing
		// names never suppress the exact reference or its stable identity.
		d.AddressNodeNames, _ = p.backup.store.PathNodeNames(ctx, nodeIDs)
		if review.NextCursor != "" {
			next := url.Values{"address": {review.Address}, "address_cursor": {review.NextCursor}}
			if review.Replacement != "" {
				next.Set("replacement", review.Replacement)
			}
			if op := values.Get("operation"); op != "" {
				next.Set("operation", op)
			}
			d.AddressNext = managementPathsURL(d.Node, "") + "?" + next.Encode() + "#address-review"
		}
	}
	p.render(w, r, v, http.StatusOK)
}

func (p *panel) operationalManagementPathsAction(w http.ResponseWriter, r *http.Request, s panelSession) {
	if !panelForm(w, r, s) {
		return
	}
	v, ok := p.livePage(w, r, s, "node_management")
	if !ok {
		return
	}
	ctx, cancel := p.operationContext(r)
	defer cancel()
	node := r.PathValue("node")
	if action := r.PostForm.Get("action"); action == "relay_apply" || action == "apply" {
		p.relayMu.Lock()
		defer p.relayMu.Unlock()
	}
	var err error
	v.Ops.Node, v.Ops.ManagementPaths, err = p.loadManagementPaths(ctx, node, "")
	if err != nil {
		p.fail(w, r, v, "management_paths", err)
		return
	}
	d := v.Ops.ManagementPaths
	fail := func(e error) { p.fail(w, r, v, "management_paths", e) }
	switch r.PostForm.Get("action") {
	case "relay_review", "relay_apply":
		if e := p.relayAction(ctx, d, r.PostForm, s); e != nil {
			fail(e)
			return
		}
		if r.PostForm.Get("action") == "relay_apply" {
			p.redirect(w, r, managementPathsURL(node, "")+"#managed-relay")
			return
		}
		p.render(w, r, v, http.StatusOK)
	case "review":
		d.Primary = strings.TrimSpace(r.PostForm.Get("primary"))
		d.Alternates = r.PostForm.Get("alternates")
		if !d.CanEdit || d.Runtime == nil || d.Runtime.ManagementPaths == nil || r.PostForm.Get("expected") != d.Expected {
			fail(diagnostic.Known("management_paths.review", "conflict", errors.New("Management routes changed or are unavailable. Review the current observation and use local recovery when disconnected.")))
			return
		}
		previous := *d.Runtime.ManagementPaths
		d.RelayKey = r.PostForm.Get("managed_relay")
		if d.RelayKey != "" {
			target, _ := protocol.RelayTarget(previous.ControllerURL)
			choice, e := selectRelay(d.Choices, d.RelayKey, node, target)
			if e != nil {
				fail(e)
				return
			}
			d.Primary = choice.Management
		}
		desired := previous
		desired.Primary, desired.Alternates = d.Primary, strings.Fields(d.Alternates)
		sel := protocol.AgentUpdateSelection{ID: "management-" + diagnostic.NewRequestID(), Node: node,
			OS: d.Runtime.Identity.OS, Arch: d.Runtime.Identity.Arch, Artifact: d.Runtime.Identity.Artifact,
			ManagementChange: &protocol.ManagementPathChange{Previous: previous, Desired: desired}}
		if err = sel.Validate(); err != nil {
			fail(diagnostic.Known("management_paths.review", "validation", err))
			return
		}
		raw, err := json.Marshal(sel)
		if err != nil {
			fail(err)
			return
		}
		d.Review, d.Raw, d.Signature = &sel, string(raw), managementPathChangeSignature(s, string(raw)+d.RelayKey)
		p.render(w, r, v, http.StatusOK)
	case "apply":
		raw, sig := r.PostForm.Get("selection"), r.PostForm.Get("signature")
		d.RelayKey = r.PostForm.Get("managed_relay")
		var sel protocol.AgentUpdateSelection
		if s.ViewKey == "" || !hmac.Equal([]byte(managementPathChangeSignature(s, raw+d.RelayKey)), []byte(sig)) ||
			json.Unmarshal([]byte(raw), &sel) != nil || sel.Node != node || sel.ManagementChange == nil || sel.Validate() != nil {
			fail(diagnostic.Known("management_paths.selection", "validation", errors.New("Review the exact route change before applying.")))
			return
		}
		d.Review, d.Raw, d.Signature, d.AttemptID = &sel, raw, sig, sel.ID
		d.Primary, d.Alternates = sel.ManagementChange.Desired.Primary, strings.Join(sel.ManagementChange.Desired.Alternates, "\n")
		if d.RelayKey != "" {
			target, _ := protocol.RelayTarget(sel.ManagementChange.Desired.ControllerURL)
			choice, e := selectRelay(d.Choices, d.RelayKey, node, target)
			if e != nil || choice.Management != d.Primary {
				fail(relayConflict())
				return
			}
		}
		out, err := p.backup.store.EnqueueManagementPathChange(ctx, sel, "panel-owner:"+p.cfg.Owner)
		if err != nil {
			// A lost submission response is not a failed effect. The exact
			// selection and ID remain available for lookup or replay.
			d.Uncertain = !errors.Is(err, controller.ErrConflict) && !errors.Is(err, controller.ErrDenied)
			fail(err)
			return
		}
		p.redirect(w, r, managementPathsURL(node, out.Request.ID))
	case "cancel":
		id := r.PostForm.Get("operation")
		if !protocol.ValidID(id) {
			fail(controller.ErrConflict)
			return
		}
		d.AttemptID = id
		out, err := p.backup.store.CancelManagementPathChange(ctx, node, id)
		if err != nil {
			fail(err)
			return
		}
		p.redirect(w, r, managementPathsURL(node, out.Request.ID))
	default:
		fail(diagnostic.Known("management_paths.action", "validation", errors.New("Select review, apply or cancel.")))
	}
}
