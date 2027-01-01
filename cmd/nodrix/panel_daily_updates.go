package main

import (
	"context"
	"crypto/hmac"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"

	"github.com/AChWorks/nodrix/internal/artifact"
	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// The server selects a fresh operation only on review. Replaying a signed
// review uses the same operation even after the running process changes.
func reviewReleaseUpdate(node string, f url.Values) (protocol.AgentUpdateSelection, error) {
	size, err := strconv.ParseInt(strings.TrimSpace(f.Get("bytes")), 10, 64)
	sel := protocol.AgentUpdateSelection{
		ID: "update-" + diagnostic.NewRequestID(), Node: node,
		OS: f.Get("os"), Arch: f.Get("arch"),
		Release: strings.TrimSpace(f.Get("release")), Source: strings.TrimSpace(f.Get("source")),
		Artifact: artifact.Identity{Bytes: size, SHA256: strings.ToLower(strings.TrimSpace(f.Get("sha256")))},
	}
	if err != nil || sel.Validate() != nil {
		return protocol.AgentUpdateSelection{}, diagnostic.Known("agent_update.review", "validation", errors.New("select a release, local source name, platform, positive byte count and exact SHA-256"))
	}
	return sel, nil
}

func releaseUpdateSignature(s panelSession, raw string) string {
	return operationSignature(s.ViewKey, "agent-release-update:"+raw)
}

func reviewedReleaseUpdate(s panelSession, node, raw, sig string) (protocol.AgentUpdateSelection, error) {
	var sel protocol.AgentUpdateSelection
	if s.ViewKey == "" || !hmac.Equal([]byte(releaseUpdateSignature(s, raw)), []byte(sig)) || json.Unmarshal([]byte(raw), &sel) != nil ||
		sel.Node != node || sel.ManagementChange != nil || sel.TelemetryChange != nil || sel.Validate() != nil {
		return protocol.AgentUpdateSelection{}, diagnostic.Known("agent_update.review", "validation", errors.New("review this exact Agent update before applying"))
	}
	return sel, nil
}

func (p *panel) releaseUpdateStatus(ctx context.Context, node, id string) (*controller.AgentUpdateStatus, error) {
	if id == "" {
		return p.backup.store.LatestReleaseUpdate(ctx, node)
	}
	op, err := p.backup.store.AgentUpdate(ctx, id)
	if err != nil {
		return nil, err
	}
	if op.Request.Node != node || op.Request.ManagementChange != nil || op.Request.TelemetryChange != nil {
		return nil, diagnostic.Known("agent_update.operation", "conflict", controller.ErrConflict)
	}
	return &op, nil
}

// Inspect the kernel's running executable once per process. An installed
// selector may already point to other bytes while activation is pending.
var controllerBuild = sync.OnceValue(func() *protocol.AgentRuntimeIdentity {
	build, err := observeAgentRuntime(context.Background())
	if err != nil {
		return nil
	}
	return &build
})

type panelUpdates struct {
	Guided             *guidedPanel
	CheckURL           string
	Controller         *protocol.AgentRuntimeIdentity
	Operation          *controller.AgentUpdateStatus
	Review             *protocol.AgentUpdateSelection
	Raw, Signature     string
	CanEdit, Uncertain bool
}

func (u *panelUpdates) RequestJSON() string {
	return maintenanceRecoveryRequest(u.Review, u.Operation)
}

func (p *panel) updatesPage(w http.ResponseWriter, r *http.Request, s panelSession) {
	post := r.Method == http.MethodPost
	if post && !panelForm(w, r, s) {
		return
	}
	v, ok := p.livePage(w, r, s, "settings_updates")
	if !ok {
		return
	}
	ctx, cancel := p.operationContext(r)
	defer cancel()
	d := &panelUpdates{}
	v.Ops.Updates = d
	fail := func(e error) { p.fail(w, r, v, "agent_update", e) }
	node, id := r.URL.Query().Get("node"), r.URL.Query().Get("operation")
	if (!post && node == "" && guidedUpdates != nil) || (post && (r.PostForm.Has("guided") || r.PostForm.Has("one"))) {
		p.guidedPage(ctx, w, r, s, v)
		return
	}
	if post {
		node, id = r.PostForm.Get("node"), ""
	} else if node == "" {
		d.Controller = controllerBuild()
		q, err := opQuery(r, "nodes")
		if err != nil {
			fail(err)
			return
		}
		page, err := p.backup.store.ListNodes(ctx, q)
		if err != nil {
			fail(err)
			return
		}
		v.Ops.Query, v.Ops.Nodes, v.Ops.AsOf = q, page.Items, page.AsOf
		v.Ops.ReadComplete = true
		v.Ops.Next = nextBrowse(q, page.NextCursor)
		p.render(w, r, v, http.StatusOK)
		return
	}
	if !protocol.ValidID(node) || (id != "" && !protocol.ValidID(id)) {
		fail(controller.ErrBrowseQuery)
		return
	}
	n, err := p.backup.store.Inventory(ctx, node)
	if err != nil {
		fail(err)
		return
	}
	v.Ops.Node = &n
	d.CanEdit = n.Enrolled && !n.Revoked && n.WriterGeneration == n.ControllerWriterGeneration
	fields := v.Ops.Form
	if n.LastRuntime != nil {
		// A signed language switch needs the observed executable, not this
		// node's route inventory, relay details or collection settings.
		n.LastRuntime.AgentRuntimeReport = protocol.AgentRuntimeReport{Identity: n.LastRuntime.Identity}
		fields["os"], fields["arch"] = n.LastRuntime.Identity.OS, n.LastRuntime.Identity.Arch
	}
	if !post {
		d.Operation, err = p.releaseUpdateStatus(ctx, node, id)
		if err != nil {
			fail(err)
			return
		}
		p.render(w, r, v, http.StatusOK)
		return
	}
	if !d.CanEdit {
		fail(controller.ErrDenied)
		return
	}
	switch r.PostForm.Get("action") {
	case "review":
		for _, k := range []string{"os", "arch", "release", "source", "bytes", "sha256"} {
			fields[k] = r.PostForm.Get(k)
		}
		sel, e := reviewReleaseUpdate(node, r.PostForm)
		if e != nil {
			fail(e)
			return
		}
		raw, e := json.Marshal(sel)
		if e != nil {
			fail(e)
			return
		}
		d.Review, d.Raw, d.Signature = &sel, string(raw), releaseUpdateSignature(s, string(raw))
		p.render(w, r, v, http.StatusOK)
	case "apply":
		raw, sig := r.PostForm.Get("selection"), r.PostForm.Get("signature")
		sel, e := reviewedReleaseUpdate(s, node, raw, sig)
		if e != nil {
			fail(e)
			return
		}
		d.Review, d.Raw, d.Signature = &sel, raw, sig
		out, e := p.backup.store.EnqueueAgentUpdate(ctx, sel, "panel-owner:"+p.cfg.Owner)
		if e != nil {
			d.Uncertain = !errors.Is(e, controller.ErrConflict) && !errors.Is(e, controller.ErrDenied)
			fail(e)
			return
		}
		p.redirect(w, r, "/settings/updates?node="+url.QueryEscape(node)+"&operation="+url.QueryEscape(out.Request.ID))
	default:
		fail(controller.ErrBrowseQuery)
	}
}
