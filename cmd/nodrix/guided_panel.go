package main

import (
	"context"
	"encoding/json"
	"strings"

	"github.com/AChWorks/nodrix/internal/artifact"
	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/deployment"
	"github.com/AChWorks/nodrix/internal/diagnostic"
)

func init() { guidedUpdates = panelUpdateAction }

func catalogNode(c updateCatalog, version string, current artifact.Identity) (state, reason string) {
	if c.Failure != "" {
		return "unavailable", c.Failure
	}
	if c.Checked.IsZero() {
		return "unavailable", "check_required"
	}
	switch r := c.Release.State(version, current); r {
	case "current", "newer":
		return r, ""
	case "available":
		return "eligible", ""
	case "unsupported":
		if c.Release.Reason != "" {
			return "incompatible", c.Release.Reason
		}
		return "incompatible", "version_conflict"
	default:
		return "unavailable", "source_unavailable"
	}
}

func controllerResult(r updateReceipt) guidedUpdateRun {
	m := guidedUpdateRun{Controller: true, Operation: r.Operation, Source: r.Source, Release: r.Target.Version, State: "active", Reason: r.Reason, Phase: "verify", RecoveryOperation: r.RecoveryOperation}
	switch r.State {
	case "verify":
	case "backup":
		m.Phase = "backup"
	case "activating":
		m.Phase = "activate"
	case "reconnecting":
		m.Phase = "reconnect"
	case "checking", "rolling_back":
		m.Phase = "health"
	case "rolled_back", "verified", "rejected":
		m.State = r.State
		m.Phase = "health"
		m.CanRetry = r.State != "verified"
		if r.Reason == "verification_failed" {
			m.Phase = "verify"
		}
	default:
		m.Phase = "reconnect"
		m.State = "recovery"
		m.CanReconcile = true
	}
	m.Nodes = []guidedUpdateNode{{ID: "controller", Name: "Controller", Operation: r.Operation, Version: r.FromVersion, State: m.State, OS: r.Target.OS, Arch: r.Target.Arch, Bytes: r.Target.Identity.Bytes, SHA256: r.Target.Identity.SHA256, Reason: r.Reason}}
	return m
}
func projectUpdates(s updateSnapshot, op string) guidedUpdateView {
	c := s.Catalog
	v := guidedUpdateView{Source: c.Source, Channel: c.Channel, Checked: c.Checked, Auto: c.Auto, Release: c.Release.Release.Version, Notes: c.Release.Notes, Sources: s.Sources, Local: s.Local, Backup: guidedControllerBackupDir, CheckError: c.Failure}
	client := controllerBuild()
	n := guidedUpdateNode{ID: "controller", Name: "Controller", Version: deployment.UpdateVersion(), State: "unavailable", Reason: "no_runtime"}
	if n.Version == "" {
		n.Version = buildRevision()
	}
	if client != nil {
		n.OS, n.Arch = client.OS, client.Arch
		n.State, n.Reason = catalogNode(c, n.Version, client.Artifact)
		n.SHA256, n.Bytes = c.Release.Release.Identity.SHA256, c.Release.Release.Identity.Bytes
	}
	if s.Error != "" {
		v.CheckError = s.Error
		n.State, n.Reason = "unavailable", s.Error
	}
	v.Controller = n
	for i, r := range s.History {
		run := controllerResult(r)
		v.History = append(v.History, run)
		if i == 0 && r.pending() {
			v.Controller.State, v.Controller.Reason = "busy", "busy"
		}
		if op == r.Operation || (op == "" && i == 0) {
			v.Run = &run
			if r.Backup != "" {
				v.Backup = r.Backup
			}
		}
	}
	return v
}

// Resolve the Owner and the exact signed intent before making a call.
// Machine clients and scoped sessions cannot submit a panel-owner update.
func panelUpdateAction(ctx context.Context, p *panel, s panelSession, q guidedUpdateRequest) (guidedUpdateView, error) {
	var v guidedUpdateView
	if s.Human != nil || s.ViewKey == "" || p.cfg.Owner == "" || p.backup == nil {
		return v, controller.ErrDenied
	}
	call := updateCall{Action: "status"}
	isController := strings.HasPrefix(q.Operation, "controller-")
	switch q.Action {
	case "check", "preferences":
		call.Action = q.Action
		call.Preference = updatePreference{Source: q.Source, Channel: q.Channel, Auto: q.Auto}
	case "apply":
		if isController {
			call.Action = "apply"
			if json.Unmarshal([]byte(q.Review), &call.Choice) != nil || call.Choice.Operation != q.Operation {
				return v, controller.ErrDenied
			}
		}
	case "reconcile":
		if isController {
			call.Action = "reconcile"
			call.Operation = q.Operation
		}
	case "review-controller", "review-agents", "status", "pause", "resume", "retry", "stop":
	default:
		return v, controller.ErrDenied
	}
	snapshot, err := callUpdateService(ctx, call)
	if err != nil {
		if call.Action != "status" {
			return v, err
		}
		snapshot = updateSnapshot{Error: "missing_helper", Sources: []string{officialProfile}, Catalog: updateCatalog{updatePreference: updatePreference{Source: officialProfile, Channel: deployment.UpdateChannel()}, Failure: "missing_helper"}}
	}
	if snapshot.Error != "" && call.Action != "status" {
		return v, diagnostic.WithDetail("updates.selection", "conflict", "the selected source, running version or operation has changed; check Updates again", controller.ErrConflict)
	}
	v = projectUpdates(snapshot, q.Operation)
	if call.Action != "status" {
		return v, nil
	}
	if q.Action == "review-controller" || q.Action == "review-agents" {
		if v.CheckError != "" || q.Release != v.Release || q.Channel != v.Channel || q.Source != v.Source {
			return v, controller.ErrConflict
		}
		if q.Action == "review-controller" {
			if v.Controller.State != "eligible" || controllerBuild() == nil {
				return v, controller.ErrConflict
			}
			choice := snapshot.Catalog.choice(controllerBuild().Artifact)
			raw, e := json.Marshal(choice)
			if e != nil {
				return v, e
			}
			v.Backup = guidedControllerBackupDir
			v.Review = string(raw)
			v.Run = &guidedUpdateRun{Operation: choice.Operation, Controller: true, Release: v.Release, Source: v.Source, State: "queued", Nodes: []guidedUpdateNode{v.Controller}}
			return v, nil
		}
	}
	if isController && q.Action != "status" {
		return v, controller.ErrDenied
	}
	if err := panelAgentUpdates(ctx, p, q, snapshot, &v); err != nil {
		return v, err
	}
	return v, ctx.Err()
}
