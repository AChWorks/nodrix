package main

import (
	"context"
	"crypto/hmac"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// The adapter owns admission, release resolution and durable outcomes. Only
// display fields and opaque, session-bound review data cross into the form.
// A GET can only inspect. In particular, refreshing a status after a lost
// response must never create another attempt.
var guidedUpdates = panelUpdateAction

type guidedUpdateRequest struct {
	Revision                                                                          int64
	Action, Operation, Source, Channel, Release, Search, Group, Filter, Review, Scope string
	Auto                                                                              bool
	Batch                                                                             int
	Nodes, Visible                                                                    []string
}

type guidedUpdateView struct {
	Controller                                                  guidedUpdateNode
	Source, Channel, Release, Notes, CheckError, Backup, Review string
	Checked, Successful                                         time.Time
	Sources                                                     []string
	Local                                                       []string
	Auto                                                        bool
	Nodes                                                       []guidedUpdateNode
	Run                                                         *guidedUpdateRun
	History                                                     []guidedUpdateRun
}

type guidedUpdateNode struct {
	ID, Name, Group, Location, Version, OS, Arch, State, Reason, SHA256, Operation string
	CountryCode, Address, Keywords                                                 string
	Groups                                                                         []string
	Bytes                                                                          int64
	Seen                                                                           time.Time
}

type guidedUpdateRun struct {
	Revision                                                         int64
	Operation, State, Phase, Source, Release, Reason                 string
	RecoveryOperation                                                string
	Controller, CanPause, CanResume, CanRetry, CanStop, CanReconcile bool
	Batch                                                            int
	Nodes, Excluded                                                  []guidedUpdateNode
	Outside                                                          []string
}

const guidedPath = "/settings/updates"

func guidedOperationURL(id string) string {
	if !protocol.ValidID(id) {
		return guidedPath
	}
	return guidedPath + "?update=" + url.QueryEscape(id)
}

func guidedSignature(s panelSession, id, review string) string {
	return operationSignature(s.ViewKey, "guided-release-update:"+id+":"+review)
}

func (n guidedUpdateNode) Category() string {
	switch n.State {
	case "eligible":
		return "eligible"
	case "current", "newer":
		return "current"
	default:
		return "attention"
	}
}

func (n guidedUpdateNode) Memberships() []string {
	if n.Group == "" || slices.Contains(n.Groups, n.Group) {
		return n.Groups
	}
	return append([]string{n.Group}, n.Groups...)
}

func (n guidedUpdateNode) SearchText() string {
	return strings.Join([]string{n.ID, n.Name, n.Location, n.Address, n.Version, n.CountryCode, n.Keywords, strings.Join(n.Memberships(), " ")}, " ")
}

func (n guidedUpdateNode) Flag() string {
	cc := strings.ToUpper(n.CountryCode)
	if len(cc) != 2 || cc[0] < 'A' || cc[1] < 'A' || cc[0] > 'Z' || cc[1] > 'Z' {
		return ""
	}
	return string([]rune{0x1f1e6 + rune(cc[0]-'A'), 0x1f1e6 + rune(cc[1]-'A')})
}

func (n guidedUpdateNode) Matches(q guidedUpdateRequest) bool {
	return (q.Filter == "" || q.Filter == n.Category()) && (q.Group == "" || slices.Contains(n.Memberships(), q.Group)) && strings.Contains(strings.ToLower(n.SearchText()), strings.ToLower(strings.TrimSpace(q.Search)))
}

func guidedControlsSignature(s panelSession, id string, revision int64) string {
	return operationSignature(s.ViewKey, "guided-release-controls:"+id+":"+strconv.FormatInt(revision, 10))
}

func (r guidedUpdateRun) URL() string { return guidedOperationURL(r.Operation) }
func (r guidedUpdateRun) InProgress() bool {
	return r.State == "active" || r.State == "queued" || r.State == "awaiting"
}
func (r guidedUpdateRun) BatchSizes() []int {
	sizes := []int{1, 3, 5, 10}
	if r.Batch > 0 && !slices.Contains(sizes, r.Batch) {
		sizes = append(sizes, r.Batch)
		slices.Sort(sizes)
	}
	return sizes
}
func (r guidedUpdateRun) RetryTargets() []string {
	var ids []string
	if r.CanRetry && !r.Controller {
		for _, n := range r.Nodes {
			if n.State == "rejected" || n.State == "rolled_back" {
				ids = append(ids, n.ID)
			}
		}
	}
	return ids
}
func (r guidedUpdateRun) Verified() int {
	count := 0
	for _, n := range r.Nodes {
		if n.State == "verified" {
			count++
		}
	}
	return count
}

func (q *guidedUpdateRequest) targets(view guidedUpdateView, one string) error {
	if one != "" {
		if !protocol.ValidID(one) {
			return controller.ErrBrowseQuery
		}
		q.Scope, q.Nodes = "one", []string{one}
	} else if len(q.Nodes) > 0 {
		q.Scope = "selected"
	} else if q.Search != "" || q.Filter != "" {
		q.Scope = "filtered"
	} else if q.Group != "" {
		q.Scope = "group"
	} else {
		q.Scope = "all"
	}
	for _, n := range view.Nodes {
		if !n.Matches(*q) {
			continue
		}
		q.Visible = append(q.Visible, n.ID)
		if q.Scope != "selected" && q.Scope != "one" && n.State == "eligible" {
			q.Nodes = append(q.Nodes, n.ID)
		}
	}
	if len(q.Nodes) == 0 {
		return controller.ErrBrowseQuery
	}
	return nil
}

type guidedPanel struct {
	guidedUpdateView
	Query     guidedUpdateRequest
	Selected  map[string]bool
	Signature string
	Detail    bool
}

func (v guidedPanel) Counts() map[string]int {
	counts := map[string]int{"eligible": 0, "current": 0, "attention": 0}
	for _, n := range v.Nodes {
		counts[n.Category()]++
	}
	return counts
}

func (v guidedPanel) Groups() []string {
	var groups []string
	for _, n := range v.Nodes {
		groups = append(groups, n.Memberships()...)
	}
	slices.Sort(groups)
	return slices.Compact(groups)
}

func (v guidedPanel) LocalSource(name string) bool { return slices.Contains(v.Local, name) }

type guidedSegment struct {
	State        string
	Span, Offset float64
}

func (v guidedPanel) Segments() []guidedSegment {
	var out []guidedSegment
	var offset float64
	counts := v.Counts()
	for _, state := range []string{"current", "eligible", "attention"} {
		if counts[state] == 0 {
			continue
		}
		share := float64(counts[state]) * 100 / float64(len(v.Nodes))
		gap := min(0.65, share/3)
		if share == 100 {
			gap = 0
		}
		out = append(out, guidedSegment{state, share - gap, -offset})
		offset += share
	}
	return out
}

func guidedLabel(lang, code string) string {
	if code == "" {
		return ""
	}
	if _, ok := panelUpdateMessages["gu_"+code]; ok {
		return panelText(lang, "gu_"+code)
	}
	return code
}

func (v guidedPanel) Running() bool { return v.Run != nil && v.Run.InProgress() && v.Review == "" }

func (v guidedPanel) CanReview() bool {
	return v.CheckError == "" && v.Release != "" && !v.Running()
}

func (v guidedPanel) Matches(n guidedUpdateNode) bool { return n.Matches(v.Query) }

func (r guidedUpdateRun) Phases() []string {
	return []string{"verify", "backup", "activate", "reconnect", "health"}
}

func (r guidedUpdateRun) StepStatus(step string) string {
	if r.State == "verified" {
		return "verified"
	}
	phases := r.Phases()
	cur := slices.Index(phases, r.Phase)
	if cur < 0 {
		return ""
	}
	// A rollback, unknown outcome or rejection never proves intervening
	// steps. In particular a failed snapshot cannot imply an activation.
	if r.State == "active" && slices.Index(phases, step) < cur {
		return "verified"
	}
	if step == r.Phase {
		return r.State
	}
	return ""
}

// Scope and filtered IDs support an accurate review, never access control.
// Derive the visible matches again from the authorized inventory. Only the
// backend's returned exact selection can be signed and applied.
func (p *panel) guidedRequest(ctx context.Context, r *http.Request, s panelSession) (guidedUpdateRequest, error) {
	q := guidedUpdateRequest{Action: "status", Operation: r.URL.Query().Get("update")}
	if r.Method == http.MethodGet {
		if q.Operation != "" && !protocol.ValidID(q.Operation) {
			return q, controller.ErrBrowseQuery
		}
		return q, nil
	}
	f := r.PostForm
	action := f.Get("guided")
	if f.Has("one") {
		if action != "" || f.Get("one") == "" {
			return q, controller.ErrBrowseQuery
		}
		action = "review-agents"
	}
	q = guidedUpdateRequest{Action: action}
	switch action {
	case "check":
	case "preferences":
		q.Source, q.Channel, q.Auto = f.Get("source"), f.Get("channel"), f.Get("auto") == "yes"
	case "filter", "mark", "clear", "review-agents", "review-controller":
		q.Source, q.Channel, q.Release = f.Get("source"), f.Get("channel"), f.Get("release")
		q.Batch = 5
		if action == "review-controller" {
			break
		}
		q.Search, q.Group, q.Filter = f.Get("search"), f.Get("group"), f.Get("filter")
		q.Nodes = f["picked"]
		if action != "review-agents" {
			break
		}
		v, err := guidedUpdates(ctx, p, s, guidedUpdateRequest{Action: "status"})
		if err != nil {
			return q, err
		}
		if err = q.targets(v, f.Get("one")); err != nil {
			return q, err
		}
	case "apply", "pause", "resume", "retry", "stop", "reconcile":
		q.Operation = f.Get("update")
		if !protocol.ValidID(q.Operation) {
			return q, controller.ErrBrowseQuery
		}
		if action != "apply" {
			rev, e := strconv.ParseInt(f.Get("revision"), 10, 64)
			if e != nil || rev < 0 || s.ViewKey == "" || !hmac.Equal([]byte(guidedControlsSignature(s, q.Operation, rev)), []byte(f.Get("proof"))) {
				return q, controller.ErrDenied
			}
			q.Revision = rev
		} else {
			q.Review = f.Get("intent")
			q.Batch = 1
			if f.Has("batch") {
				n, e := strconv.Atoi(f.Get("batch"))
				if e != nil || n <= 0 {
					return q, controller.ErrBrowseQuery
				}
				q.Batch = n
			}
			if q.Review == "" || s.ViewKey == "" || !hmac.Equal([]byte(guidedSignature(s, q.Operation, q.Review)), []byte(f.Get("proof"))) {
				return q, controller.ErrDenied
			}
		}
	default:
		return q, controller.ErrBrowseQuery
	}
	return q, nil
}

func (p *panel) guidedPage(ctx context.Context, w http.ResponseWriter, r *http.Request, s panelSession, v panelPage) {
	fail := func(err error) { p.fail(w, r, v, "guided_update", err) }
	if guidedUpdates == nil || s.Human != nil || s.ViewKey == "" {
		fail(controller.ErrDenied)
		return
	}
	q, err := p.guidedRequest(ctx, r, s)
	if err != nil {
		fail(err)
		return
	}
	request := q
	switch q.Action {
	case "filter", "mark", "clear":
		request = guidedUpdateRequest{Action: "status"}
	}
	view, err := guidedUpdates(ctx, p, s, request)
	if err != nil {
		// Never render an actionable review or a different operation on a
		// failed read. Retain the precise ID for manual reconciliation.
		if q.Operation != "" {
			v.Ops.Updates.CheckURL = guidedOperationURL(q.Operation)
		}
		fail(err)
		return
	}
	d := &guidedPanel{guidedUpdateView: view, Detail: q.Operation != "", Selected: map[string]bool{}}
	switch q.Action {
	case "filter", "mark", "clear":
		d.Query = guidedUpdateRequest{Search: q.Search, Group: q.Group, Filter: q.Filter}
		for _, id := range q.Nodes {
			d.Selected[id] = q.Action != "clear"
		}
		if q.Action == "mark" {
			for _, n := range d.Nodes {
				if n.Matches(q) && n.State == "eligible" {
					d.Selected[n.ID] = true
				}
			}
		}
	case "review-controller", "review-agents":
		if d.Run == nil || !protocol.ValidID(d.Run.Operation) || d.Review == "" || len(d.Run.Nodes) == 0 {
			d.Review = ""
			fail(controller.ErrConflict)
			return
		}
		// The signed language-switch form needs the exact review, not the
		// unrelated fleet inventory, release notes and operation history.
		d.guidedUpdateView = guidedUpdateView{Review: d.Review, Run: d.Run, Backup: d.Backup}
		d.Signature = guidedSignature(s, d.Run.Operation, d.Review)
		d.Detail = true
	case "status":
		if q.Operation != "" && (d.Run == nil || d.Run.Operation != q.Operation) {
			fail(controller.ErrConflict)
			return
		}
	default:
		id := q.Operation
		if d.Run != nil && d.Run.Operation != "" && id != "" {
			id = d.Run.Operation
		}
		p.redirect(w, r, guidedOperationURL(id))
		return
	}
	v.Ops.Updates.Guided = d
	if d.Run != nil && d.Review == "" {
		d.Signature = guidedControlsSignature(s, d.Run.Operation, d.Run.Revision)
	}
	v.Ops.Updates.Controller = controllerBuild()
	p.render(w, r, v, http.StatusOK)
}

func (guidedPanel) Categories() []string { return []string{"eligible", "current", "attention"} }
func (guidedPanel) Columns() []struct{ Key, Label string } {
	return []struct{ Key, Label string }{
		{"node", "node"}, {"group", "gu_group"}, {"version", "gu_installed"},
		{"contact", "gu_contact"}, {"status", "gu_status"},
	}
}
func (guidedPanel) Limits() []int      { return []int{10, 30, 50, 100} }
func (v guidedPanel) HasMatches() bool { return slices.ContainsFunc(v.Nodes, v.Matches) }
func (n guidedUpdateNode) Contact() string {
	if n.Seen.IsZero() {
		return "—"
	}
	return n.Seen.UTC().Format("2006-01-02 15:04 UTC")
}
