package main

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

type panelAccessDraft struct {
	ID               string
	ExpectedRevision string
	Action           string
	Expiry           string
	CustomExpiry     bool
	Grants           []controller.AccessGrant
	Scope            controller.AccessGrant
	Match            string
	Lookup           string
}
type panelAccessPrepared struct {
	Action string                       `json:"action"`
	Change *controller.AccessChange     `json:"change,omitempty"`
	Revoke *controller.AccessRevocation `json:"revoke,omitempty"`
}

func (p panelAccessPrepared) id() string {
	if p.Change != nil {
		return p.Change.ID
	}
	if p.Revoke != nil {
		return p.Revoke.ID
	}
	return ""
}

type panelAccessView struct {
	ListObserved   bool
	Clients        []controller.AccessClient
	NextCursor     string
	Search         string
	Limit          int64
	Selected       *controller.AccessClient
	Draft          *panelAccessDraft
	Prepared       *panelAccessPrepared
	Raw, Signature string
	// New bearer only in the initial explicit preview. Never serialized in
	// the language view, echoed into a submit form, logged or stored by Web.
	Credential string `json:"-"`
	Outcome    string
	Operations []string
	Catalogs   []controller.RecoveryCatalogSelection
	Machine    panelMachineStatus
	Choices    *grantSuggestions
}

type grantSuggestions struct {
	Nodes     []grantNode
	Resources []grantResource
	More      bool
}
type grantNode struct{ ID, Name string }
type grantResource struct{ Node, Resource string }

// Script-free forms reuse the same paged inventory as the live pickers.
// Project only identifiers and let users narrow the query or type any ID.
func (p *panel) grantChoices(ctx context.Context, search string) (*grantSuggestions, error) {
	q := controller.BrowseQuery{Search: search}
	nodes, err := p.backup.store.ListNodes(ctx, q)
	if err != nil {
		return nil, err
	}
	resources, err := p.backup.store.ListResources(ctx, q)
	if err != nil {
		return nil, err
	}
	v := &grantSuggestions{More: nodes.NextCursor != "" || resources.NextCursor != ""}
	for _, n := range nodes.Items {
		v.Nodes = append(v.Nodes, grantNode{n.Node, panelNodeName(n)})
	}
	for _, r := range resources.Items {
		v.Resources = append(v.Resources, grantResource{r.Node, r.Resource})
	}
	return v, nil
}

// These are suggestions for action-scoped checks, never authorization.
// Keep exact IDs editable for future operations. Creation dependencies
// can also be granted separately with an empty action.
type panelActionChoices struct {
	Values     string
	AllowEmpty bool
}

func (choices panelActionChoices) ValuesList() []string { return strings.Fields(choices.Values) }

func panelGrantActions(operation string) panelActionChoices {
	const lifecycle = "start stop restart detach adopt remove"
	switch operation {
	case "instance_lifecycle_preview":
		return panelActionChoices{Values: lifecycle}
	case "creation_pair_preview":
		return panelActionChoices{Values: "ensure", AllowEmpty: true}
	case "operation_preview", "operation_submit", "creation_preview", "creation_correction_preview", "creation_confirm", "*":
		// Local takeover/release and coordinated path actions are not
		// admitted as generic controller commands.
		values := append(nativeOperationActions(), "measure", "repair", "start", "stop", "restart", "detach",
			protocol.RoutePrepareAction, protocol.RouteSwitchAction, protocol.EngineMigrateAction,
			protocol.CertificateApplyAction, protocol.STLTuneAction, protocol.NativeConfigurationAction)
		return panelActionChoices{Values: strings.Join(values, " "), AllowEmpty: operation == "*" || strings.HasPrefix(operation, "creation_")}
	default:
		return panelActionChoices{AllowEmpty: true}
	}
}

// Labels are presentation only; retain the exact operation identifier beside
// each label, including operations not yet in this catalog.
func panelAccessOperationLabel(lang, operation string) string {
	key := "access_op_" + operation
	label := panelText(lang, key)
	if label == key {
		return operation
	}
	return label
}

func panelAccessSignature(key, raw string) string {
	h := hmac.New(sha256.New, []byte(key))
	h.Write([]byte("nodrix/access-preview/v1\x00" + raw))
	return hex.EncodeToString(h.Sum(nil))
}
func panelAccessExpiry(t *time.Time) string {
	if t == nil {
		return ""
	}
	return t.UTC().Format(time.RFC3339Nano)
}
func (p *panel) accessPage(w http.ResponseWriter, r *http.Request, s panelSession) (panelPage, bool) {
	v := p.page(r, s, "settings_access")
	if p.backup == nil || p.backup.store == nil {
		p.fail(w, r, v, "access.offline", panelError("access.offline", "Active Controller required."))
		return v, false
	}
	v.Access = &panelAccessView{}
	p.fillAccessContext(v.Access)
	return v, true
}
func (p *panel) fillAccessContext(v *panelAccessView) {
	v.Operations = p.accessNames
	v.Catalogs = p.catalogs()
	v.Machine = p.machineStatus()
}
func (p *panel) accessList(w http.ResponseWriter, r *http.Request, s panelSession) {
	v, ok := p.accessPage(w, r, s)
	if !ok {
		return
	}
	q := r.URL.Query()
	var limit int64
	var err error
	if q.Get("limit") != "" {
		limit, err = strconv.ParseInt(q.Get("limit"), 10, 64)
	}
	if err != nil {
		p.fail(w, r, v, "access.list", panelError("access.limit", "Select a positive page size."))
		return
	}
	ctx, cancel := p.operationContext(r)
	defer cancel()
	search := q.Get("q")
	page, err := p.backup.store.SearchAccessClients(ctx, limit, q.Get("cursor"), search)
	if err != nil {
		p.fail(w, r, v, "access.list", err)
		return
	}
	v.Access.ListObserved = true
	v.Access.Search = search
	v.Access.Clients, v.Access.NextCursor, v.Access.Limit = page.Clients, page.NextCursor, limit
	v.Access.Draft = &panelAccessDraft{Action: "issue", Grants: []controller.AccessGrant{{}}}
	p.render(w, r, v, 200)
}
func (p *panel) accessDetail(w http.ResponseWriter, r *http.Request, s panelSession) {
	v, ok := p.accessPage(w, r, s)
	if !ok {
		return
	}
	ctx, cancel := p.operationContext(r)
	defer cancel()
	client, err := p.backup.store.AccessClient(ctx, r.PathValue("id"))
	if err != nil {
		p.fail(w, r, v, "access.read", err)
		return
	}
	v.Access.Selected = &client
	v.Access.Draft = &panelAccessDraft{ID: client.ID, ExpectedRevision: client.Revision, Action: "edit", Expiry: panelAccessExpiry(client.ExpiresAt), Grants: client.Grants}
	p.render(w, r, v, 200)
}
func parsePanelAccessDraft(r *http.Request) (panelAccessDraft, error) {
	f := r.PostForm
	d := panelAccessDraft{ID: strings.TrimSpace(f.Get("id")), ExpectedRevision: f.Get("expected_revision"), Action: f.Get("action"), Grants: []controller.AccessGrant{}}
	if d.Action == "revoke" && !f.Has("grant_intent") {
		return d, nil
	}
	var expiryErr error
	d.Expiry, expiryErr = accessFormExpiry(f)
	d.CustomExpiry = expiryErr != nil || d.Expiry != ""
	var err error
	draft := f.Has("grant_intent")
	d.Grants, err = parseGrantRows(f, draft)
	if err != nil {
		return d, err
	}
	if draft {
		d.Scope = controller.AccessGrant{Operation: strings.TrimSpace(f.Get("test_operation")), Node: strings.TrimSpace(f.Get("test_node")), Resource: strings.TrimSpace(f.Get("test_resource")), Action: strings.TrimSpace(f.Get("test_action"))}
		d.Lookup = strings.TrimSpace(f.Get("grant_lookup"))
		// An unfinished expiry can be corrected before preview.
		return d, nil
	}
	return d, expiryErr
}

// Account and standalone client forms share grant rows, not client actions
// (e.g. revocation) or expiration controls. Never realign partial rows.
func parsePanelGrants(f url.Values) ([]controller.AccessGrant, error) {
	return parseGrantRows(f, false)
}
func parseGrantRows(f url.Values, keepBlank bool) ([]controller.AccessGrant, error) {
	grants := []controller.AccessGrant{}
	ops, nodes, resources, actions := f["grant_operation"], f["grant_node"], f["grant_resource"], f["grant_action"]
	if len(ops) != len(nodes) || len(ops) != len(resources) || len(ops) != len(actions) {
		return grants, panelError("access.grants", "Review the exact grant rows.")
	}
	for i, op := range ops {
		g := controller.AccessGrant{Operation: strings.TrimSpace(op), Node: strings.TrimSpace(nodes[i]), Resource: strings.TrimSpace(resources[i]), Action: strings.TrimSpace(actions[i])}
		if !keepBlank && g == (controller.AccessGrant{}) {
			continue
		}
		grants = append(grants, g)
	}
	return grants, nil
}
func (p *panel) preparePanelAccess(ctx context.Context, d panelAccessDraft) (panelAccessPrepared, string, error) {
	result := panelAccessPrepared{Action: d.Action}
	old, err := p.backup.store.AccessClient(ctx, d.ID)
	if err == nil {
		if d.ExpectedRevision == "" || old.Revision != d.ExpectedRevision {
			return result, "", controller.ErrConflict
		}
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return result, "", err
	} else if d.ExpectedRevision != "" {
		return result, "", controller.ErrConflict
	}
	if d.Action == "revoke" {
		v, err := prepareAccessRevocation(controller.AccessRevocation{ID: d.ID, ExpectedRevision: d.ExpectedRevision})
		if err != nil {
			return result, "", err
		}
		result.Revoke = &v
		return result, "", nil
	}
	var expiry *time.Time
	if d.Expiry != "" {
		t, err := time.Parse(time.RFC3339Nano, d.Expiry)
		if err != nil {
			return result, "", panelError("access.expiry", "Select an RFC3339 expiration time with timezone, or leave it empty.")
		}
		expiry = &t
	}
	v, token, err := prepareAccessChange(d.Action, controller.AccessChange{ID: d.ID, ExpectedRevision: d.ExpectedRevision, Grants: d.Grants, ExpiresAt: expiry})
	if err != nil {
		return result, "", err
	}
	result.Change = &v
	return result, token, nil
}
func (d *panelAccessDraft) testScope() string {
	if d.Action == "revoke" {
		return "access_test_revoke"
	}
	if d.Scope.InvalidField() != "" || d.Scope.Operation == "*" || d.Scope.Action == "*" {
		return "access_test_invalid"
	}
	for _, g := range d.Grants {
		if g != (controller.AccessGrant{}) && g.InvalidField() != "" {
			return "access_test_invalid"
		}
	}
	if controller.MatchAccessGrant(d.Grants, d.Scope) {
		return "access_test_match"
	}
	return "access_test_miss"
}

func (p *panel) accessPreview(w http.ResponseWriter, r *http.Request, s panelSession) {
	if !panelForm(w, r, s) {
		return
	}
	v, ok := p.accessPage(w, r, s)
	if !ok {
		return
	}
	d, err := parsePanelAccessDraft(r)
	v.Access.Draft = &d
	// Draft-only actions must never reach token generation or signing.
	if intents, ok := r.PostForm["grant_intent"]; ok && err == nil {
		if len(intents) != 1 {
			err = controller.ErrBrowseQuery
		} else {
			switch intents[0] {
			case "add":
				d.Grants = append(d.Grants, controller.AccessGrant{})
			case "search":
				ctx, cancel := p.operationContext(r)
				defer cancel()
				v.Access.Choices, err = p.grantChoices(ctx, d.Lookup)
			case "test":
				d.Match = d.testScope()
			default:
				err = controller.ErrBrowseQuery
			}
		}
		if err != nil {
			p.fail(w, r, v, "access.draft", err)
			return
		}
		p.render(w, r, v, http.StatusOK)
		return
	}
	if err == nil {
		ctx, cancel := p.operationContext(r)
		defer cancel()
		var prepared panelAccessPrepared
		prepared, v.Access.Credential, err = p.preparePanelAccess(ctx, d)
		if err == nil {
			raw, e := json.Marshal(prepared)
			err = e
			if err == nil {
				v.Access.Prepared = &prepared
				v.Access.Raw = string(raw)
				v.Access.Signature = panelAccessSignature(s.ViewKey, string(raw))
			}
		}
	}
	if err != nil {
		v.Access.Credential = ""
		p.fail(w, r, v, "access.preview", err)
		return
	}
	p.render(w, r, v, 200)
}
func (p *panel) accessSubmit(w http.ResponseWriter, r *http.Request, s panelSession) {
	if !panelForm(w, r, s) {
		return
	}
	v, ok := p.accessPage(w, r, s)
	if !ok {
		return
	}
	raw, sig := r.PostForm.Get("prepared"), r.PostForm.Get("signature")
	var selected panelAccessPrepared
	if s.ViewKey == "" || !hmac.Equal([]byte(panelAccessSignature(s.ViewKey, raw)), []byte(sig)) || json.Unmarshal([]byte(raw), &selected) != nil ||
		(selected.Action == "revoke" && (selected.Revoke == nil || selected.Change != nil)) ||
		(selected.Action != "revoke" && (selected.Change == nil || selected.Revoke != nil || (selected.Action != "issue" && selected.Action != "edit"))) ||
		!protocol.ValidID(selected.id()) {
		p.fail(w, r, v, "access.submit", panelError("access.signature", "Review the client change again."))
		return
	}
	v.Access.Prepared, v.Access.Raw, v.Access.Signature = &selected, raw, sig
	if r.PostForm.Get("confirm") != "yes" {
		v.Access.Outcome = "submission_rejected"
		p.fail(w, r, v, "access.submit", panelError("access.confirm", "Confirm the exact client change."))
		return
	}
	ctx, cancel := p.operationContext(r)
	defer cancel()
	actor := "panel-owner:" + p.cfg.Owner
	var result controller.AccessClient
	var err error
	if selected.Revoke != nil {
		result, err = p.backup.store.RevokeAccessClient(ctx, *selected.Revoke, actor)
	} else {
		result, err = p.backup.store.SaveAccessClient(ctx, *selected.Change, actor)
	}
	if err != nil {
		v.Access.Outcome = submissionOutcome(err)
		p.fail(w, r, v, "access.submit", err)
		return
	}
	slog.Info("panel client change applied", "request_id", w.Header().Get(diagnostic.RequestIDHeader), "actor", actor, "client", result.ID, "revision", result.Revision, "action", selected.Action)
	notice := "access_saved"
	if selected.Revoke != nil {
		notice = "access_revoked"
	} else if selected.Action == "issue" && selected.Change.ExpectedRevision != "" {
		notice = "access_rotated"
	}
	p.flash(r, "settings_access", notice, result.ID)
	p.redirect(w, r, "/settings/access/"+url.PathEscape(result.ID))
}
