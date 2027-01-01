package main

import (
	"context"
	"encoding/json"
	"net/netip"
	"slices"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
)

func guidedAgentNode(n protocol.NodeInventory, c updateCatalog, at time.Time, age time.Duration, prefixes []string) guidedUpdateNode {
	out := guidedUpdateNode{ID: n.Node, Name: panelNodeName(n), Location: panelNodeLocation(n), State: "unavailable"}
	if n.Metadata != nil {
		out.Groups = n.Metadata.Groups
		country := knownPanelCountry(n.Metadata.Labels)
		out.CountryCode = country.Code
		out.Keywords = country.English + " " + country.Persian
		if len(out.Groups) > 0 {
			out.Group = out.Groups[0]
		}
	}
	for _, raw := range prefixes {
		p, err := netip.ParsePrefix(raw)
		if err != nil || !p.Addr().IsGlobalUnicast() {
			continue
		}
		if out.Address == "" {
			out.Address = p.Addr().String()
		}
		out.Keywords += " " + p.String()
	}
	r := n.LastRuntime
	target := c.Release.Release
	if r != nil {
		out.Version = r.ReleaseVersion
		if out.Version == "" {
			out.Version = "SHA-256 " + r.Identity.Artifact.SHA256[:min(12, len(r.Identity.Artifact.SHA256))]
		}
		out.OS, out.Arch = r.Identity.OS, r.Identity.Arch
		out.Seen = r.ReceivedAt
		if target.OS == out.OS && target.Arch == out.Arch {
			out.SHA256 = target.Identity.SHA256
			out.Bytes = target.Identity.Bytes
		}
	}
	switch {
	case n.Revoked:
		out.State, out.Reason = "restricted", "revoked"
	case !n.Enrolled:
		out.Reason = "not_enrolled"
	case n.WriterGeneration != n.ControllerWriterGeneration:
		out.Reason = "writer_changed"
	case n.LastSeen == nil || at.Sub(*n.LastSeen) > age:
		out.State, out.Reason = "offline", "offline"
	case r == nil:
		out.Reason = "no_runtime"
	case c.Failure != "":
		out.Reason = c.Failure
	case c.Checked.IsZero():
		out.Reason = "check_required"
	case r.Identity.OS != target.OS || r.Identity.Arch != target.Arch:
		out.State, out.Reason = "incompatible", "platform"
	default:
		out.State, out.Reason = catalogNode(c, r.ReleaseVersion, r.Identity.Artifact)
		if out.State == "eligible" {
			switch {
			case r.ReleaseGeneration == "" || r.ReleaseGeneration != c.Release.Generation:
				out.State, out.Reason = "incompatible", "generation"
			case !slices.Contains(r.UpdateSources, c.Source):
				out.State, out.Reason = "unavailable", "source_profile"
			}
		}
	}
	return out
}

func rolloutView(a controller.AgentRollout) guidedUpdateRun {
	out := guidedUpdateRun{Operation: a.Review.ID, Revision: a.Revision, Batch: a.Batch, Source: a.Review.Source, Release: a.Review.Release, State: a.State, Reason: a.Reason, Phase: "verify"}
	queued, failed, waiting := false, false, false
	for i, t := range a.Review.Targets {
		p := a.Progress[i]
		n := guidedUpdateNode{ID: t.Node, Name: t.Node, Operation: p.Operation, State: p.State, Reason: p.Reason, OS: t.OS, Arch: t.Arch, Version: t.Version, Bytes: t.Target.Bytes, SHA256: t.Target.SHA256}
		out.Nodes = append(out.Nodes, n)
		switch p.State {
		case "queued":
			queued = true
		case "rejected", "rolled_back":
			failed = true
		case "active", "awaiting", "recovery":
			waiting = true
			out.Phase = p.Phase
			if p.State == "awaiting" {
				out.CanReconcile = true
				out.State = "awaiting"
			}
		}
	}
	if a.State == "verified" {
		out.Phase = "health"
	}
	out.CanPause = queued && a.State == "active"
	out.CanStop = queued
	out.CanResume = queued && !waiting && a.State == "paused"
	out.CanRetry = failed && !waiting && a.State == "paused"
	return out
}

func panelAgentUpdates(ctx context.Context, p *panel, q guidedUpdateRequest, snap updateSnapshot, v *guidedUpdateView) error {
	store := p.backup.store
	owner := p.cfg.Owner
	c := snap.Catalog
	switch q.Action {
	case "apply":
		var r controller.RolloutReview
		if json.Unmarshal([]byte(q.Review), &r) != nil || r.ID != q.Operation || q.Batch < 1 {
			return controller.ErrDenied
		}
		if c.Failure != "" || r.Generation != c.Release.Generation || r.Channel != c.Channel || r.Source != c.Source || r.Release != c.Release.Release.Version || !c.Release.Compatible {
			return controller.ErrConflict
		}
		for _, t := range r.Targets {
			if t.OS != c.Release.Release.OS || t.Arch != c.Release.Release.Arch || t.Target != c.Release.Release.Identity || c.Release.State(t.Version, t.Previous) != "available" {
				return controller.ErrConflict
			}
		}
		_, err := store.SubmitRollout(ctx, r, q.Batch, owner)
		return err
	case "reconcile", "pause", "resume", "stop", "retry":
		_, err := store.ControlRollout(ctx, q.Operation, owner, q.Action, q.Revision)
		return err
	case "review-agents", "status":
	default:
		return controller.ErrBrowseQuery
	}

	busy := map[string]string{}
	started := map[string]time.Time{}
	for _, entry := range snap.History {
		started[entry.Operation] = entry.Started
	}
	var latest time.Time
	if len(snap.History) > 0 {
		latest = snap.History[0].Started
	}
	if snap.Error != "missing_helper" || q.Operation != "" {
		runs, err := store.AgentRollouts(ctx, owner)
		if err != nil {
			return err
		}
		for _, a := range runs {
			if len(a.Review.Targets) != len(a.Progress) {
				return controller.ErrConflict
			}
			run := rolloutView(a)
			started[run.Operation] = a.Started
			// A later completed operation must not hide work in progress.
			currentActive := v.Run != nil && (v.Run.InProgress() || v.Run.State == "recovery")
			prefer := run.InProgress() && !currentActive || run.InProgress() == currentActive && a.Started.After(latest)
			if q.Operation == run.Operation || q.Operation == "" && prefer {
				latest = a.Started
				v.Run = &run
			}
			v.History = append(v.History, run)
			for _, n := range run.Nodes {
				if n.State == "active" || n.State == "awaiting" || n.State == "queued" {
					busy[n.ID] = run.Operation
				}
			}
		}
	}
	slices.SortStableFunc(v.History, func(a, b guidedUpdateRun) int { return started[b.Operation].Compare(started[a.Operation]) })
	if q.Operation != "" && q.Action == "status" && v.Run == nil {
		return controller.ErrConflict
	}
	// Search and selection must include every authorized row, even beyond
	// the current browse cursor. Keep only the display and review projections.
	wanted := map[string]bool{}
	for _, id := range q.Nodes {
		if wanted[id] {
			return controller.ErrBrowseQuery
		}
		wanted[id] = true
	}
	visible := map[string]bool{}
	for _, id := range q.Visible {
		visible[id] = true
	}
	review := controller.RolloutReview{Source: c.Source, Channel: c.Channel, Release: v.Release, Generation: c.Release.Generation, Writer: store.WriterGeneration()}
	run := guidedUpdateRun{State: "queued", Source: v.Source, Release: v.Release, Batch: q.Batch}
	query := controller.BrowseQuery{Limit: 100}
	for {
		page, addresses, err := store.ListUpdateNodes(ctx, query, owner)
		if err != nil {
			return err
		}
		for _, n := range page.Items {
			row := guidedAgentNode(n, c, page.AsOf, time.Duration(page.ContactAgeSeconds)*time.Second, addresses[n.Node])
			if id, ok := busy[row.ID]; ok {
				row.State, row.Reason, row.Operation = "busy", "busy", id
			}
			v.Nodes = append(v.Nodes, row)
			if q.Action != "review-agents" {
				continue
			}
			if !wanted[row.ID] {
				if visible[row.ID] && row.State != "eligible" {
					run.Excluded = append(run.Excluded, row)
				}
				continue
			}
			if row.State != "eligible" || n.LastRuntime == nil {
				return controller.ErrConflict
			}
			if !visible[row.ID] || !row.Matches(q) {
				run.Outside = append(run.Outside, row.ID)
			}
			run.Nodes = append(run.Nodes, row)
			review.Targets = append(review.Targets, controller.RolloutTarget{Node: n.Node, Version: n.LastRuntime.ReleaseVersion, OS: row.OS, Arch: row.Arch, Previous: n.LastRuntime.Identity.Artifact, Target: c.Release.Release.Identity})
		}
		if page.NextCursor == "" {
			break
		}
		query.Cursor = page.NextCursor
	}
	if q.Action == "review-agents" {
		if len(wanted) == 0 || len(wanted) != len(review.Targets) {
			return controller.ErrConflict
		}
		review.ID = "agents-" + diagnostic.NewRequestID()
		run.Operation = review.ID
		raw, err := json.Marshal(review)
		if err != nil {
			return err
		}
		v.Backup = ""
		v.Run = &run
		v.Review = string(raw)
	}
	return nil
}
