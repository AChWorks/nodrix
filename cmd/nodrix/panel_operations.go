package main

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
)

type panelOperations struct {
	Overview                                    *controller.OperationalOverview
	Nodes                                       []protocol.NodeInventory
	Node                                        *protocol.NodeInventory
	Resources                                   []controller.ResourceInventory
	Jobs                                        []controller.OperationSummary
	Job                                         *controller.Job
	Streams                                     []controller.TelemetryStreamState
	Capacity                                    []controller.CapacityObservation
	History                                     []controller.TelemetryHistoryRow
	Query                                       controller.BrowseQuery
	AsOf                                        time.Time
	Next, CapacityNext, HistoryNext, StreamNext string
	InspectSelection                            *controller.InspectSelection
	Engine, Resource                            string
	Form                                        map[string]string
	Prepared                                    *protocol.Command
	PreparedJSON, Signature, ResourceJSON       string
}

func (p *panel) operationalRoutes() {
	for _, route := range []struct {
		pattern string
		handler ownerHandler
	}{
		{"GET /overview", p.operationalOverview},
		{"GET /nodes", p.operationalNodes},
		{"GET /nodes/register", p.operationalRegisterPage},
		{"POST /nodes/register", p.operationalRegister},
		{"GET /nodes/{node}", p.operationalNode},
		{"POST /nodes/{node}/revoke", p.operationalRevoke},
		{"GET /connectivity", p.operationalResources},
		{"POST /connectivity/inspect", p.operationalInspect},
		{"GET /monitoring", p.operationalMonitoring},
		{"GET /operations", p.operationalJobs},
		{"GET /operations/new", p.operationalDraft},
		{"POST /operations/preview", p.operationalPreview},
		{"POST /operations/submit", p.operationalSubmit},
		{"GET /operations/{id}", p.operationalJob},
	} {
		p.mux.HandleFunc(route.pattern, p.withOwner(route.handler))
	}
}

func (p *panel) livePage(w http.ResponseWriter, r *http.Request, s panelSession, page string) (panelPage, bool) {
	v := p.page(r, s, page)
	if p.backup == nil || p.backup.store == nil {
		p.fail(w, r, v, "operations.offline", panelError("operations.offline", "Active Controller required."))
		return v, false
	}
	v.Ops = &panelOperations{Form: map[string]string{}}
	return v, true
}
func opQuery(r *http.Request, kind string) (controller.BrowseQuery, error) {
	values := r.URL.Query()
	for k := range values {
		if k == "lang" || values.Get(k) == "" {
			values.Del(k)
		}
	}
	if !values.Has("limit") {
		values.Set("limit", "25")
	}
	return controller.ParseBrowseQuery(kind, values.Encode())
}
func nextBrowse(q controller.BrowseQuery, cursor string) string {
	if cursor == "" {
		return ""
	}
	q.Cursor = cursor
	return "?" + q.Values().Encode()
}
func (p *panel) operationContext(r *http.Request) (context.Context, context.CancelFunc) {
	// Request timeout is the Controller's existing configured budget.
	if p.backup != nil && p.backup.requestTimeout > 0 {
		return context.WithTimeout(r.Context(), p.backup.requestTimeout)
	}
	return context.WithCancel(r.Context())
}
func (p *panel) operationalOverview(w http.ResponseWriter, r *http.Request, s panelSession) {
	v, ok := p.livePage(w, r, s, "overview")
	if !ok {
		return
	}
	ctx, cancel := p.operationContext(r)
	defer cancel()
	x, err := p.backup.store.ReadOperationalOverview(ctx)
	if err != nil {
		p.fail(w, r, v, "overview", err)
		return
	}
	v.Ops.Overview = &x
	v.Ops.Jobs = x.RecentJobs
	v.Ops.AsOf = x.AsOf
	p.render(w, r, v, 200)
}
func (p *panel) operationalNodes(w http.ResponseWriter, r *http.Request, s panelSession) {
	v, ok := p.livePage(w, r, s, "nodes")
	if !ok {
		return
	}
	q, err := opQuery(r, "nodes")
	if err != nil {
		p.fail(w, r, v, "nodes", err)
		return
	}
	ctx, cancel := p.operationContext(r)
	defer cancel()
	x, err := p.backup.store.ListNodes(ctx, q)
	if err != nil {
		p.fail(w, r, v, "nodes", err)
		return
	}
	v.Ops.Query = q
	v.Ops.Nodes = x.Items
	v.Ops.AsOf = x.AsOf
	v.Ops.Next = nextBrowse(q, x.NextCursor)
	p.render(w, r, v, 200)
}
func (p *panel) operationalNode(w http.ResponseWriter, r *http.Request, s panelSession) {
	v, ok := p.livePage(w, r, s, "node")
	if !ok {
		return
	}
	ctx, cancel := p.operationContext(r)
	defer cancel()
	x, err := p.backup.store.Inventory(ctx, r.PathValue("node"))
	if err != nil {
		p.fail(w, r, v, "node", err)
		return
	}
	v.Ops.Node = &x
	p.render(w, r, v, 200)
}
func (p *panel) operationalResources(w http.ResponseWriter, r *http.Request, s panelSession) {
	v, ok := p.livePage(w, r, s, "connectivity")
	if !ok {
		return
	}
	q, err := opQuery(r, "resources")
	if err != nil {
		p.fail(w, r, v, "connectivity", err)
		return
	}
	ctx, cancel := p.operationContext(r)
	defer cancel()
	x, err := p.backup.store.ListResources(ctx, q)
	if err != nil {
		p.fail(w, r, v, "connectivity", err)
		return
	}
	v.Ops.Query = q
	v.Ops.Resources = x.Items
	v.Ops.AsOf = x.AsOf
	v.Ops.Next = nextBrowse(q, x.NextCursor)
	p.render(w, r, v, 200)
}
func (p *panel) operationalJobs(w http.ResponseWriter, r *http.Request, s panelSession) {
	v, ok := p.livePage(w, r, s, "operations")
	if !ok {
		return
	}
	q, err := opQuery(r, "jobs")
	if err != nil {
		p.fail(w, r, v, "operations", err)
		return
	}
	ctx, cancel := p.operationContext(r)
	defer cancel()
	x, err := p.backup.store.ListJobs(ctx, q)
	if err != nil {
		p.fail(w, r, v, "operations", err)
		return
	}
	v.Ops.Query = q
	v.Ops.Jobs = x.Items
	v.Ops.AsOf = x.AsOf
	v.Ops.Next = nextBrowse(q, x.NextCursor)
	p.render(w, r, v, 200)
}
func (p *panel) operationalJob(w http.ResponseWriter, r *http.Request, s panelSession) {
	v, ok := p.livePage(w, r, s, "job")
	if !ok {
		return
	}
	ctx, cancel := p.operationContext(r)
	defer cancel()
	j, err := p.backup.store.Job(ctx, r.PathValue("id"))
	if err != nil {
		p.fail(w, r, v, "job", err)
		return
	}
	v.Ops.Job = &j
	b, _ := json.MarshalIndent(j.Command.Resource, "", "  ")
	v.Ops.ResourceJSON = string(b)
	p.render(w, r, v, 200)
}
func (p *panel) operationalMonitoring(w http.ResponseWriter, r *http.Request, s panelSession) {
	v, ok := p.livePage(w, r, s, "monitoring")
	if !ok {
		return
	}
	node := r.URL.Query().Get("node")
	resource := r.URL.Query().Get("resource")
	v.Ops.Query.Node = node
	v.Ops.Resource = resource
	if node == "" {
		p.render(w, r, v, 200)
		return
	}
	ctx, cancel := p.operationContext(r)
	defer cancel()
	inv, err := p.backup.store.Inventory(ctx, node)
	if err != nil {
		p.fail(w, r, v, "monitoring.node", err)
		return
	}
	v.Ops.Node = &inv
	base := url.Values{"node": {node}}
	if resource != "" {
		base.Set("resource", resource)
	}
	next := func(k, c string) string {
		if c == "" {
			return ""
		}
		q := url.Values{}
		for a, b := range base {
			q[a] = b
		}
		q.Set(k, c)
		return "?" + q.Encode()
	}
	q := url.Values{"limit": {"25"}}
	if cursor := r.URL.Query().Get("streams_cursor"); cursor != "" {
		q.Set("cursor", cursor)
	}
	streams, err := p.backup.store.ListTelemetryStreams(ctx, node, q.Encode())
	if err != nil {
		p.fail(w, r, v, "monitoring.streams", err)
		return
	}
	v.Ops.Streams = streams.Streams
	v.Ops.StreamNext = next("streams_cursor", streams.NextCursor)
	q.Del("cursor")
	if cursor := r.URL.Query().Get("capacity_cursor"); cursor != "" {
		q.Set("cursor", cursor)
	}
	capacity, err := p.backup.store.ListCapacityObservations(ctx, node, q.Encode())
	if err != nil {
		p.fail(w, r, v, "monitoring.capacity", err)
		return
	}
	v.Ops.Capacity = capacity.Observations
	v.Ops.CapacityNext = next("capacity_cursor", capacity.NextCursor)
	q.Del("cursor")
	if resource != "" {
		q.Set("resource", resource)
	}
	if cursor := r.URL.Query().Get("history_cursor"); cursor != "" {
		q.Set("cursor", cursor)
	}
	history, err := p.backup.store.ListTelemetryHistory(ctx, node, q)
	if err != nil {
		p.fail(w, r, v, "monitoring.history", err)
		return
	}
	v.Ops.History = history.Observations
	v.Ops.HistoryNext = next("history_cursor", history.NextCursor)
	p.render(w, r, v, 200)
}

func (p *panel) operationalRegisterPage(w http.ResponseWriter, r *http.Request, s panelSession) {
	v, ok := p.livePage(w, r, s, "register")
	if !ok {
		return
	}
	p.render(w, r, v, 200)
}
func (p *panel) operationalRegister(w http.ResponseWriter, r *http.Request, s panelSession) {
	if !panelForm(w, r, s) {
		return
	}
	v, ok := p.livePage(w, r, s, "register")
	if !ok {
		return
	}
	for _, k := range []string{"node", "certificate_sha256", "join_sha256", "expires_at"} {
		v.Ops.Form[k] = r.PostForm.Get(k)
	}
	ctx, cancel := p.operationContext(r)
	defer cancel()
	x := protocol.NodeRegistration{Node: v.Ops.Form["node"], CertificateSHA256: v.Ops.Form["certificate_sha256"], JoinSHA256: v.Ops.Form["join_sha256"], ExpiresAt: v.Ops.Form["expires_at"]}
	if err := p.backup.store.Register(ctx, x); err != nil {
		p.fail(w, r, v, "register", err)
		return
	}
	p.flash(r, "node", "node_registered", x.Node)
	p.redirect(w, r, "/nodes/"+url.PathEscape(x.Node))
}
func (p *panel) operationalRevoke(w http.ResponseWriter, r *http.Request, s panelSession) {
	if !panelForm(w, r, s) {
		return
	}
	v, ok := p.livePage(w, r, s, "node")
	if !ok {
		return
	}
	ctx, cancel := p.operationContext(r)
	defer cancel()
	node := r.PathValue("node")
	n, err := p.backup.store.Inventory(ctx, node)
	if err != nil {
		p.fail(w, r, v, "revoke", err)
		return
	}
	v.Ops.Node = &n
	if r.PostForm.Get("confirm") != "yes" {
		p.fail(w, r, v, "revoke", panelError("confirm", "Confirm the selected node."))
		return
	}
	if err = p.backup.store.Revoke(ctx, node); err != nil {
		p.fail(w, r, v, "revoke", err)
		return
	}
	p.flash(r, "node", "node_revoked", node)
	p.redirect(w, r, "/nodes/"+url.PathEscape(node))
}
func (p *panel) operationalInspect(w http.ResponseWriter, r *http.Request, s panelSession) {
	if !panelForm(w, r, s) {
		return
	}
	v, ok := p.livePage(w, r, s, "connectivity")
	if !ok {
		return
	}
	fence, err := strconv.ParseInt(r.PostForm.Get("fence"), 10, 64)
	sel := controller.InspectSelection{ID: r.PostForm.Get("id"), Node: r.PostForm.Get("node"), Resource: r.PostForm.Get("resource"), Source: r.PostForm.Get("source"), OperationID: r.PostForm.Get("operation"), Fence: fence}
	v.Ops.InspectSelection = &sel
	v.Ops.Query = controller.BrowseQuery{Node: sel.Node, Search: sel.Resource, Limit: 25}
	ctx, cancel := p.operationContext(r)
	defer cancel()
	if err == nil {
		err = p.backup.store.QueueResourceInspection(ctx, sel, "panel-owner:"+p.cfg.Owner)
	}
	if err != nil {
		if x, readErr := p.backup.store.ListResources(ctx, v.Ops.Query); readErr == nil {
			v.Ops.Resources, v.Ops.AsOf = x.Items, x.AsOf
			v.Ops.Next = nextBrowse(v.Ops.Query, x.NextCursor)
		}
		p.fail(w, r, v, "inspect", err)
		return
	}
	p.flash(r, "job", "operation_queued", sel.ID)
	p.redirect(w, r, "/operations/"+url.PathEscape(sel.ID))
}

func (p *panel) operationalDraft(w http.ResponseWriter, r *http.Request, s panelSession) {
	v, ok := p.livePage(w, r, s, "operation_new")
	if !ok {
		return
	}
	v.Ops.Engine = r.URL.Query().Get("engine")
	v.Ops.Form["node"] = r.URL.Query().Get("node")
	v.Ops.Form["action"] = "ensure"
	v.Ops.Form["transport"] = "tcp"
	v.Ops.Form["backend"] = "gre"
	if job := r.URL.Query().Get("job"); job != "" {
		ctx, cancel := p.operationContext(r)
		defer cancel()
		j, err := p.backup.store.Job(ctx, job)
		if err != nil {
			p.fail(w, r, v, "operation.draft", err)
			return
		}
		fillOperationForm(v.Ops, j.Command)
		v.Ops.Form["action"] = "inspect"
	}
	p.render(w, r, v, 200)
}
func fillOperationForm(o *panelOperations, c protocol.Command) {
	r := c.Resource
	f := o.Form
	o.Engine = r.Engine
	f["node"] = c.Node
	f["instance"] = r.Instance
	f["action"] = c.Action
	if l := r.Link; l != nil {
		f["underlay_local"], f["underlay_peer"], f["local"], f["peer"], f["backend"] = l.UnderlayLocal, l.UnderlayPeer, l.Local, l.Peer, l.Backend
		if l.Key != nil {
			f["key"] = fmt.Sprint(*l.Key)
		}
	}
	if b := r.Backhaul; b != nil {
		f["role"], f["transport"], f["tunnel"], f["entry"], f["backend_endpoint"], f["credential"] = b.Role, b.Transport, b.Tunnel, b.Entry, b.Backend, b.Credential
		if b.UDP {
			f["udp"] = "yes"
		}
	}
	if a := r.Address; a != nil {
		f["ip"] = a.IP
	}
	if b := r.Route; b != nil {
		f["link_id"], f["source"], f["destination"] = b.LinkID, b.Source, b.Destination
		if b.Metric != nil {
			f["metric"] = fmt.Sprint(*b.Metric)
		}
	}
}
func parseOperationForm(o *panelOperations, r *http.Request) (protocol.Command, error) {
	for _, k := range []string{"node", "instance", "action", "underlay_local", "underlay_peer", "local", "peer", "backend", "key", "role", "transport", "tunnel", "entry", "backend_endpoint", "credential", "udp", "ip", "link_id", "source", "destination", "metric"} {
		o.Form[k] = r.PostForm.Get(k)
	}
	f := o.Form
	o.Engine = r.PostForm.Get("engine")
	c := protocol.Command{ID: diagnostic.NewRequestID(), Node: f["node"], Action: f["action"], Resource: protocol.Resource{Engine: o.Engine, Instance: f["instance"]}}
	if c.Resource.Instance == "" {
		if o.Engine == "stl" {
			c.Resource.Instance = "lnk_" + diagnostic.NewRequestID()
		} else {
			c.Resource.Instance = diagnostic.NewRequestID()
		}
		f["instance"] = c.Resource.Instance
	}
	number := func(k string) (*uint32, error) {
		if f[k] == "" {
			return nil, nil
		}
		n, e := strconv.ParseUint(f[k], 10, 32)
		v := uint32(n)
		return &v, e
	}
	switch o.Engine {
	case "stl":
		key, e := number("key")
		if e != nil {
			return c, e
		}
		c.Resource.Link = &protocol.Link{UnderlayLocal: f["underlay_local"], UnderlayPeer: f["underlay_peer"], Local: f["local"], Peer: f["peer"], Backend: f["backend"], Key: key}
	case "backhaul":
		c.Resource.Backhaul = &protocol.Backhaul{Role: f["role"], Transport: f["transport"], Tunnel: f["tunnel"], Entry: f["entry"], Backend: f["backend_endpoint"], Credential: f["credential"], UDP: f["udp"] == "yes"}
	case "address":
		c.Resource.Address = &protocol.LogicalAddress{IP: f["ip"]}
	case "route":
		m, e := number("metric")
		if e != nil {
			return c, e
		}
		c.Resource.Route = &protocol.RouteBinding{LinkID: f["link_id"], Source: f["source"], Destination: f["destination"], Metric: m}
	default:
		return c, panelError("engine", "Select an implemented native engine.")
	}
	return c, nil
}
func operationSignature(csrf, raw string) string {
	h := hmac.New(sha256.New, []byte(csrf))
	h.Write([]byte("nodrix/operation-preview/v1\x00" + raw))
	return hex.EncodeToString(h.Sum(nil))
}
func (p *panel) operationalPreview(w http.ResponseWriter, r *http.Request, s panelSession) {
	if !panelForm(w, r, s) {
		return
	}
	v, ok := p.livePage(w, r, s, "operation_new")
	if !ok {
		return
	}
	c, err := parseOperationForm(v.Ops, r)
	if err == nil {
		ctx, cancel := p.operationContext(r)
		defer cancel()
		c, err = p.backup.store.PreviewOperation(ctx, c, "panel-owner:"+p.cfg.Owner)
	}
	if err != nil {
		p.fail(w, r, v, "operation.preview", err)
		return
	}
	raw, _ := json.Marshal(c)
	spec, _ := json.MarshalIndent(c.Resource, "", "  ")
	v.Ops.Prepared = &c
	v.Ops.PreparedJSON = string(raw)
	v.Ops.Signature = operationSignature(s.CSRF, string(raw))
	v.Ops.ResourceJSON = string(spec)
	p.render(w, r, v, 200)
}
func (p *panel) operationalSubmit(w http.ResponseWriter, r *http.Request, s panelSession) {
	if !panelForm(w, r, s) {
		return
	}
	v, ok := p.livePage(w, r, s, "operation_new")
	if !ok {
		return
	}
	raw := r.PostForm.Get("prepared")
	var c protocol.Command
	if !hmac.Equal([]byte(operationSignature(s.CSRF, raw)), []byte(r.PostForm.Get("signature"))) || json.Unmarshal([]byte(raw), &c) != nil || r.PostForm.Get("confirm") != "yes" {
		p.fail(w, r, v, "operation.submit", panelError("preview", "Review the operation again before submitting."))
		return
	}
	fillOperationForm(v.Ops, c)
	ctx, cancel := p.operationContext(r)
	defer cancel()
	if err := p.backup.store.SubmitPrepared(ctx, c, "panel-owner:"+p.cfg.Owner); err != nil {
		p.fail(w, r, v, "operation.submit", err)
		return
	}
	p.flash(r, "job", "operation_queued", c.ID)
	p.redirect(w, r, "/operations/"+url.PathEscape(c.ID))
}

func panelNodeState(n protocol.NodeInventory) string {
	if n.Revoked {
		return "revoked"
	}
	if !n.Enrolled {
		return "not_enrolled"
	}
	if n.WriterGeneration != n.ControllerWriterGeneration {
		return "historical_writer"
	}
	return "enrolled"
}
func panelPercent(v *float64) string {
	if v == nil {
		return "—"
	}
	return fmt.Sprintf("%.1f%%", *v*100)
}
func capacityValue(v evidence.CapacityUsage) string {
	if v.UsedBytes == nil || v.TotalBytes == nil {
		return "—"
	}
	return panelBytes(*v.UsedBytes) + " / " + panelBytes(*v.TotalBytes)
}
func panelEngine(resource string) string { engine, _, _ := strings.Cut(resource, ":"); return engine }

func (p *panel) flash(r *http.Request, page, key, id string) {
	c, err := r.Cookie("nodrix-session")
	if err != nil {
		return
	}
	h := sha256.Sum256([]byte(c.Value))
	p.mu.Lock()
	defer p.mu.Unlock()
	s, ok := p.sessions[h]
	if !ok || !s.Expires.After(time.Now()) {
		return
	}
	s.NoticePage, s.NoticeKey, s.NoticeID = page, key, id
	p.sessions[h] = s
}
func (p *panel) takeFlash(r *http.Request, v *panelPage) {
	c, err := r.Cookie("nodrix-session")
	if err != nil {
		return
	}
	h := sha256.Sum256([]byte(c.Value))
	p.mu.Lock()
	defer p.mu.Unlock()
	s, ok := p.sessions[h]
	if !ok || s.NoticePage != v.Page || !s.Expires.After(time.Now()) {
		return
	}
	if (v.Page == "job" && (v.Ops == nil || v.Ops.Job == nil || v.Ops.Job.Command.ID != s.NoticeID)) ||
		(v.Page == "node" && (v.Ops == nil || v.Ops.Node == nil || v.Ops.Node.Node != s.NoticeID)) {
		return
	}
	v.Notice, v.NoticeID = panelText(v.Lang, s.NoticeKey), s.NoticeID
	s.NoticePage, s.NoticeKey, s.NoticeID = "", "", ""
	p.sessions[h] = s
}
