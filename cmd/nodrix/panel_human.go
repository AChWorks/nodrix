package main

import (
	"crypto/sha256"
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
	"github.com/alexedwards/argon2id"
	"github.com/jackc/pgx/v5"
)

// Prepared authority changes live only in the authenticated server-side
// session. The browser receives an opaque selection, not a password hash,
// bearer digest or reusable authority document. A retry uses exact inputs.
type panelHumanPrepared struct {
	Account             *controller.HumanAccountChange
	Channels            *controller.HumanChannelChange
	Connection          *controller.LinkedConnectionChange
	AccountID           string
	Revision            string
	Attempted, Recorded bool
}
type panelHumanView struct {
	Base, Back           string
	Accounts             []controller.HumanAccount
	Selected             *controller.HumanAccount
	AccountDraft         *controller.HumanAccount
	Connections          []controller.LinkedConnection
	Next, ConnectionNext string
	Search               string
	Operations           []string
	Catalogs             []controller.RecoveryCatalogSelection
	Prepared             *panelHumanPrepared
	Credential           string
	// Navigation is a presentation hint. All effects/readbacks use
	// the native shared authorization adapter, never these hints.
	CanNodes, CanResources, CanJobs                            bool
	CanEngineDiscovery, ResourcesUnavailable                   bool
	CanMonitoring                                              bool
	CanMonitorConnections, CanMonitorServices, CanMonitorPaths bool
	CanQuality                                                 bool
	CanMonitorIncidents, CanIncidentTimeline                   bool
	CanServices, CanServiceSave, CanConnections                bool
	CanConnectionNew, CanConnectionSave, CanConnectionCorrect  bool
	CanReadWorkflow                                            bool
	Epoch, WriterGeneration                                    string
	Nodes                                                      []protocol.NodeInventory
	Resources                                                  []controller.ResourceInventory
	Jobs                                                       []controller.OperationSummary
	Node                                                       *protocol.NodeInventory
	Job                                                        *controller.Job
	Query                                                      controller.BrowseQuery
	Observed                                                   bool
	AsOf                                                       time.Time
	Metadata                                                   *nodeMetadataDraft
	MetadataNode                                               string
}

// CanEditService matches the existing service draft presentation rule.
// The native save adapter still authorizes every submitted effect.
func (v *panelHumanView) CanEditService(view *controller.ServiceView) bool {
	return view != nil && view.Record.Revision == view.CurrentRevision && v.CanEditServiceID(view.Record.ID)
}

func (v *panelHumanView) CanEditServiceID(id string) bool {
	return v != nil && v.Selected != nil && v.Selected.Allows("service_save", "*", "service:"+id, "")
}

// A service read does not imply authority to read its retained path run.
func (v *panelHumanView) CanReadServicePath(path controller.ServicePathEvidence) bool {
	if v == nil || v.Selected == nil || len(path.Dependencies) == 0 {
		return false
	}
	for _, pair := range path.Dependencies {
		if !v.Selected.Allows("path_run", pair.Node, pair.Resource, "") {
			return false
		}
	}
	return true
}

func (p *panel) humanRoutes() {
	p.mux.HandleFunc("GET /settings/users", p.withOwner(p.humanSettings))
	p.mux.HandleFunc("GET /settings/users/{account}", p.withOwner(p.humanSettings))
	p.mux.HandleFunc("POST /settings/users/preview", p.withOwner(p.humanPreview))
	p.mux.HandleFunc("POST /settings/users/submit", p.withOwner(p.humanSubmit))
	p.mux.HandleFunc("GET /human/settings", p.withHuman(p.humanSettings))
	p.mux.HandleFunc("POST /human/settings/preview", p.withHuman(p.humanPreview))
	p.mux.HandleFunc("POST /human/settings/submit", p.withHuman(p.humanSubmit))
	p.mux.HandleFunc("GET /human/nodes", p.withHuman(p.humanBrowse))
	p.mux.HandleFunc("GET /human/resources", p.withHuman(p.humanBrowse))
	p.mux.HandleFunc("GET /human/services/binding-options", p.withHuman(p.serviceBindingOptions))
	p.mux.HandleFunc("GET /human/jobs", p.withHuman(p.humanBrowse))
	p.mux.HandleFunc("GET /human/monitoring", p.withHuman(p.humanMonitoring))
	p.mux.HandleFunc("GET /human/diagnosis", p.withHuman(p.humanDoctor))
	p.mux.HandleFunc("GET /human/monitoring/reachability/{node}/{id}", p.withHuman(p.humanProbe))
	p.mux.HandleFunc("GET /human/nodes/{node}", p.withHuman(p.humanDetail))
	p.mux.HandleFunc("POST /human/nodes/{node}/metadata", p.withHuman(p.humanMetadata))
	p.mux.HandleFunc("GET /human/jobs/{id}", p.withHuman(p.humanDetail))
	p.mux.HandleFunc("POST /human/resources/inspect", p.withHuman(p.humanInspect))
	p.mux.HandleFunc("POST /human/jobs/{id}/lifecycle-preview", p.withHuman(p.humanLifecyclePreview))
	p.mux.HandleFunc("POST /human/jobs/submit", p.withHuman(p.humanNativeSubmit))
	p.mux.HandleFunc("POST /human/jobs/repair-preview", p.withHuman(p.humanRepairPreview))
	p.mux.HandleFunc("POST /human/jobs/{id}/tuning-preview", p.withHuman(p.humanTuningPreview))
	p.mux.HandleFunc("POST /human/jobs/{id}/configuration-preview", p.withHuman(p.humanConfigurationPreview))
	p.mux.HandleFunc("GET /human/connections", p.withHuman(p.humanConnections))
	p.mux.HandleFunc("GET /human/connections/new", p.withHuman(p.humanConnectionNew))
	p.mux.HandleFunc("GET /human/connections/node-options", p.withHuman(p.connectionNodeOptions))
	p.mux.HandleFunc("GET /human/connections/credential-options", p.withHuman(p.connectionCredentialOptions))
	p.mux.HandleFunc("POST /human/connections/preview", p.withHuman(p.humanConnectionPreview))
	p.mux.HandleFunc("POST /human/connections/suggest", p.withHuman(p.humanConnectionPreview))
	p.mux.HandleFunc("POST /human/connections/confirm", p.withHuman(p.humanConnectionConfirm))
	p.mux.HandleFunc("POST /human/connections/correction", p.withHuman(p.humanConnectionCorrection))
	p.mux.HandleFunc("POST /human/connections/group/save", p.withHuman(p.humanConnectionGroupSave))
	p.mux.HandleFunc("POST /human/connections/{kind}/{id}/external-check", p.withHuman(p.externalCheck))
	p.mux.HandleFunc("GET /human/connections/{kind}/{id}", p.withHuman(p.humanConnectionDetail))
	p.mux.HandleFunc("GET /human/services", p.withHuman(p.humanServices))
	p.mux.HandleFunc("GET /human/services/edit", p.withHuman(p.humanServiceEdit))
	p.mux.HandleFunc("POST /human/services/save", p.withHuman(p.humanServiceSave))
	p.mux.HandleFunc("POST /human/catalog-language", p.withHuman(p.humanCatalogLanguage))
}

func (p *panel) withHuman(h ownerHandler) http.HandlerFunc {
	h = p.withPanelForm(h)
	return p.withSession(func(w http.ResponseWriter, r *http.Request, s panelSession) {
		if s.Human == nil || p.backup == nil || p.backup.store == nil {
			http.Error(w, panelText(panelLang(r), "human_session_required"), 403)
			return
		}
		ctx, cancel := p.operationContext(r)
		_, err := p.backup.store.ReadOwnHumanAccount(ctx, *s.Human)
		cancel()
		if err != nil {
			if errors.Is(err, controller.ErrDenied) {
				if c, e := r.Cookie("nodrix-session"); e == nil {
					p.mu.Lock()
					_ = p.revokeLogin(sha256.Sum256([]byte(c.Value)))
					p.mu.Unlock()
				}
				if r.Method == http.MethodGet {
					p.redirect(w, r, "/login")
				} else {
					http.Error(w, panelText(panelLang(r), "human_session_required"), 401)
				}
			} else {
				http.Error(w, panelText(panelLang(r), "read_unavailable"), 503)
			}
			return
		}
		h(w, r, s)
	})
}

func (p *panel) humanPage(r *http.Request, s panelSession, name string) panelPage {
	v := p.page(r, s, name)
	v.HumanView = &panelHumanView{Base: "/settings/users", Back: "/settings/users"}
	if s.Human != nil {
		v.HumanView.Base = "/human/settings"
		v.HumanView.Back = "/human/settings"
	}
	return v
}
func (p *panel) humanFailure(w http.ResponseWriter, r *http.Request, v panelPage, err error) {
	// Never echo supplied password or credential material in diagnostics.
	d := diagnostic.Describe(err)
	v.Error = panelText(v.Lang, "human_change_failed")
	h := v.HumanView
	switch d.Stage {
	case "panel.account.id":
		v.Error = panelText(v.Lang, "account_invalid_id")
	case "panel.account.exists":
		v.Error = panelText(v.Lang, "account_exists")
	case "panel.account.password":
		v.Error = panelText(v.Lang, "account_password_required")
	case "panel.access.grants":
		v.Error = panelText(v.Lang, "account_incomplete_rows")
	case "access.selection":
		if h != nil && h.AccountDraft != nil {
			v.Error = panelText(v.Lang, "account_invalid_grants")
		}
	}
	// Never rebase an edit onto another revision, even if it was already
	// reviewed. Send the owner back to the current record for a fresh edit.
	if errors.Is(err, controller.ErrConflict) {
		v.Error = panelText(v.Lang, "selection_changed")
		if h != nil && (d.Stage == "panel.account.revision" || h.Prepared != nil && h.Prepared.Account != nil) {
			h.AccountDraft, h.Prepared = nil, nil
			v.Error = panelText(v.Lang, "account_reload")
		}
	}
	v.FailureStage, v.FailureClass = d.Stage, d.Class
	if h != nil && h.Prepared == nil {
		v.LanguageEN = h.Back + "?lang=en"
		v.LanguageFA = h.Back + "?lang=fa"
	}
	slog.Warn("panel human access", "stage", d.Stage, "class", d.Class, "request_id", w.Header().Get(diagnostic.RequestIDHeader))
	if errors.Is(err, controller.ErrDenied) {
		v.Error = panelText(v.Lang, "human_owner_required")
	}
	p.render(w, r, v, 422)
}
func humanNav(v *panelHumanView, a controller.HumanAccount) {
	v.CanIncidentTimeline = a.Allows("incident_transitions", "*", "*", "")
	if v.CanIncidentTimeline {
		v.CanMonitoring = true
	}
	if a.Allows("incidents", "*", "*", "") {
		v.CanMonitorIncidents, v.CanMonitoring = true, true
	}
	for _, g := range a.Grants {
		// These are navigation hints only, including action-scoped grants.
		if g.Operation == "creation_status" || g.Operation == "connection_detail" || g.Operation == "*" {
			v.CanReadWorkflow = true
		}
		if g.Operation == "creation_pair_preview" || g.Operation == "*" {
			v.CanConnectionNew = true
		}
		if g.Operation == "creation_correction_preview" || g.Operation == "*" {
			v.CanConnectionCorrect = true
		}
		if (g.Operation == "connection_save" || g.Operation == "*") && (g.Action == "" || g.Action == "*") {
			v.CanConnectionSave, v.CanConnectionNew = true, true
		}
		if g.Action != "" && g.Action != "*" {
			continue
		}
		if (g.Operation == "capabilities" || g.Operation == "*") && g.Resource == "*" {
			v.CanEngineDiscovery, v.CanMonitoring = true, true
		}
		if (g.Operation == "nodes" || g.Operation == "*") && g.Resource == "*" {
			v.CanNodes = true
		}
		if g.Operation == "resources" || g.Operation == "*" {
			v.CanResources, v.CanMonitoring = true, true
		}
		if g.Operation == "capacity" || g.Operation == "streams" || g.Operation == "history" || g.Operation == "*" {
			v.CanMonitoring = true
		}
		if g.Operation == "connections" || g.Operation == "connection_detail" || g.Operation == "*" {
			v.CanMonitorConnections, v.CanMonitoring = true, true
		}
		if g.Operation == "services" || g.Operation == "service" || g.Operation == "*" {
			v.CanMonitorServices, v.CanMonitoring = true, true
		}
		if g.Operation == "path_runs" || g.Operation == "path_run" || g.Operation == "*" {
			v.CanMonitorPaths, v.CanMonitoring = true, true
		}
		if g.Operation == "tunnel_quality" || g.Operation == "*" {
			v.CanQuality, v.CanMonitoring = true, true
		}
		if g.Operation == "jobs" || g.Operation == "*" {
			v.CanJobs = true
		}
		if g.Operation == "connections" || g.Operation == "*" {
			v.CanConnections = true
		}
		if g.Operation == "services" || g.Operation == "*" {
			v.CanServices = true
		}
		if (g.Operation == "service_save" || g.Operation == "*") && g.Node == "*" &&
			(g.Resource == "*" || strings.HasPrefix(g.Resource, "service:")) {
			v.CanServiceSave = true
		}
	}
}
func (p *panel) ownHumanView(r *http.Request, s panelSession, v *panelHumanView) error {
	ctx, cancel := p.operationContext(r)
	defer cancel()
	a, e := p.backup.store.ReadOwnHumanAccount(ctx, *s.Human)
	if e == nil {
		v.Selected = &a
		humanNav(v, a)
	}
	return e
}
func (p *panel) humanSettings(w http.ResponseWriter, r *http.Request, s panelSession) {
	v := p.humanPage(r, s, "human_settings")
	if p.backup == nil || p.backup.store == nil {
		p.humanFailure(w, r, v, errors.New("controller unavailable"))
		return
	}
	h := v.HumanView
	ctx, cancel := p.operationContext(r)
	defer cancel()
	account := r.PathValue("account")
	var e error
	if s.Human != nil {
		e = p.ownHumanView(r, s, h)
	} else {
		h.Operations = p.accessNames
		h.Catalogs = p.catalogs()
		if account != "" {
			a, err := p.backup.store.ReadHumanAccount(ctx, account)
			e = err
			if e == nil {
				h.Selected = &a
				h.Back = h.Base + "/" + url.PathEscape(a.ID)
			}
		} else {
			h.Search = r.URL.Query().Get("q")
			a, err := p.backup.store.SearchHumanAccounts(ctx, 0, r.URL.Query().Get("cursor"), h.Search)
			e = err
			h.Accounts, h.Next = a.Accounts, a.NextCursor
		}
	}
	if e == nil && h.Selected != nil {
		var c controller.LinkedConnectionPage
		if s.Human != nil {
			c, e = p.backup.store.ListOwnLinkedConnections(ctx, *s.Human, 0, r.URL.Query().Get("connection_cursor"))
		} else {
			c, e = p.backup.store.ListLinkedConnections(ctx, h.Selected.ID, 0, r.URL.Query().Get("connection_cursor"))
		}
		h.Connections, h.ConnectionNext = c.Connections, c.NextCursor
	}
	if e != nil {
		p.humanFailure(w, r, v, e)
		return
	}
	if rev := r.URL.Query().Get("prepared"); rev != "" {
		x, ok := p.humanPrepared(r, rev, nil)
		if !ok || (s.Human != nil && x.AccountID != s.HumanID) {
			p.humanFailure(w, r, v, errors.New("expired preparation"))
			return
		}
		h.Prepared = &x
		if s.Human == nil && x.Recorded {
			h.Back = h.Base + "/" + url.PathEscape(x.AccountID)
		}
	}
	h.Observed = true
	p.render(w, r, v, 200)
}

func (p *panel) humanPrepared(r *http.Request, rev string, value *panelHumanPrepared) (panelHumanPrepared, bool) {
	c, e := r.Cookie("nodrix-session")
	if e != nil {
		return panelHumanPrepared{}, false
	}
	k := sha256.Sum256([]byte(c.Value))
	p.mu.Lock()
	defer p.mu.Unlock()
	s, ok := p.sessions[k]
	if !ok || !s.Expires.After(time.Now()) {
		return panelHumanPrepared{}, false
	}
	if value != nil {
		if s.HumanPrepared == nil {
			s.HumanPrepared = make(map[string]panelHumanPrepared)
		}
		s.HumanPrepared[rev] = *value
		p.sessions[k] = s
	}
	x, ok := s.HumanPrepared[rev]
	return x, ok
}

// Presentation state is scoped to the exact existing session and review.
// It does not decide authorization or replace the Controller's readback.
func (p *panel) noteHumanPreparation(r *http.Request, revision string, recorded bool) (panelHumanPrepared, bool) {
	c, err := r.Cookie("nodrix-session")
	if err != nil {
		return panelHumanPrepared{}, false
	}
	k := sha256.Sum256([]byte(c.Value))
	p.mu.Lock()
	defer p.mu.Unlock()
	s, ok := p.sessions[k]
	if !ok || !s.Expires.After(time.Now()) {
		return panelHumanPrepared{}, false
	}
	v, ok := s.HumanPrepared[revision]
	if !ok {
		return panelHumanPrepared{}, false
	}
	v.Attempted = true
	v.Recorded = v.Recorded || recorded
	s.HumanPrepared[revision] = v
	return v, true
}

func (p *panel) humanPreview(w http.ResponseWriter, r *http.Request, s panelSession) {
	if !panelForm(w, r, s) {
		return
	}
	v := p.humanPage(r, s, "human_settings")
	h := v.HumanView
	if p.backup == nil || p.backup.store == nil {
		p.humanFailure(w, r, v, errors.New("controller unavailable"))
		return
	}
	f := r.PostForm
	id := strings.TrimSpace(f.Get("account"))
	if s.Human != nil {
		if id != "" && id != s.HumanID {
			http.Error(w, panelText(v.Lang, "human_owner_required"), 403)
			return
		}
		id = s.HumanID
		if e := p.ownHumanView(r, s, h); e != nil {
			p.humanFailure(w, r, v, e)
			return
		}
	}
	expected := f.Get("expected_revision")
	accountForm := f.Get("kind") == "account"
	if accountForm && s.Human != nil {
		http.Error(w, panelText(v.Lang, "human_owner_required"), 403)
		return
	}
	validID := protocol.ValidID(id)
	if s.Human == nil && validID && (expected != "" || !accountForm) {
		h.Back = h.Base + "/" + url.PathEscape(id)
	}
	if expected != "" && (!diagnostic.ValidRequestID(expected) || accountForm && !validID) {
		err := errors.New("invalid revision")
		if accountForm {
			err = diagnostic.Known("panel.account.revision", "conflict", controller.ErrConflict)
		}
		p.humanFailure(w, r, v, err)
		return
	}
	// Only bind non-secret fields. The submitted revision belongs to
	// this draft, never to a stored account or observed inventory.
	if accountForm {
		grants, err := parsePanelGrants(f)
		if err != nil {
			p.humanFailure(w, r, v, err)
			return
		}
		h.AccountDraft = &controller.HumanAccount{
			ID: id, Revision: expected, Grants: grants,
			Enabled: f.Get("enabled") == "yes", APIEnabled: f.Get("api_enabled") == "yes", MCPEnabled: f.Get("mcp_enabled") == "yes",
		}
		h.Operations, h.Catalogs = p.accessNames, p.catalogs()
	}
	if !validID {
		p.humanFailure(w, r, v, diagnostic.Known("panel.account.id", "validation", errors.New("invalid account")))
		return
	}
	ctx, cancel := p.operationContext(r)
	defer cancel()
	rev := diagnostic.NewRequestID()
	prepared := panelHumanPrepared{AccountID: id, Revision: rev}
	var err error
	switch f.Get("kind") {
	case "account":
		change := controller.HumanAccountChange{HumanAccount: *h.AccountDraft, ExpectedRevision: expected}
		change.Revision = rev
		old, e := p.backup.store.ReadHumanAccount(ctx, id)
		if e != nil && !errors.Is(e, pgx.ErrNoRows) {
			err = e
			break
		}
		if e == nil && expected == "" {
			err = diagnostic.Known("panel.account.exists", "conflict", errors.New("account ID in use"))
			break
		}
		if expected != "" && (e != nil || old.Revision != expected) {
			err = diagnostic.Known("panel.account.revision", "conflict", controller.ErrConflict)
			break
		}
		if password := f.Get("password"); password != "" {
			select {
			case p.loginSlots <- struct{}{}:
			case <-ctx.Done():
				p.humanFailure(w, r, v, ctx.Err())
				return
			}
			change.PasswordHash, err = argon2id.CreateHash(password, argon2id.DefaultParams)
			<-p.loginSlots
		} else if expected == "" {
			err = diagnostic.Known("panel.account.password", "validation", errors.New("password required"))
		}
		if err == nil {
			err = controller.ValidateHumanAccountChange(change)
		}
		prepared.Account = &change
	case "channels":
		if s.Human == nil || h.Selected == nil {
			http.Error(w, panelText(v.Lang, "human_session_required"), 403)
			return
		}
		if h.Selected.Revision != expected {
			err = controller.ErrConflict
			break
		}
		prepared.Channels = &controller.HumanChannelChange{ExpectedRevision: expected, Revision: rev, APIEnabled: f.Get("api_enabled") == "yes", MCPEnabled: f.Get("mcp_enabled") == "yes"}
	case "connection":
		if s.Human == nil {
			if _, err = p.backup.store.ReadHumanAccount(ctx, id); err != nil {
				break
			}
		}
		change := controller.LinkedConnectionChange{ID: strings.TrimSpace(f.Get("id")), Account: id, Channel: f.Get("channel"), ExpectedRevision: expected, Revision: rev}
		if !protocol.ValidID(change.ID) || (change.Channel != "api" && change.Channel != "mcp") {
			err = errors.New("invalid connection selection")
			break
		}
		if expected != "" {
			var old controller.LinkedConnection
			var e error
			if s.Human != nil {
				old, e = p.backup.store.ReadOwnLinkedConnection(ctx, *s.Human, change.ID, change.Channel)
			} else {
				old, e = p.backup.store.ReadLinkedConnection(ctx, change.ID, id, change.Channel)
			}
			if e != nil || old.Revision != expected {
				err = controller.ErrConflict
				break
			}
		}
		expiry, expiryErr := accessFormExpiry(f)
		if expiryErr != nil && f.Get("action") != "revoke" {
			err = expiryErr
			break
		}
		if expiry != "" {
			t, e := time.Parse(time.RFC3339Nano, expiry)
			if e != nil {
				err = e
				break
			}
			change.ExpiresAt = &t
		}
		switch f.Get("action") {
		case "issue":
			h.Credential, err = controller.NewAccessToken()
			if err == nil {
				change.CredentialSHA256 = protocol.Digest([]byte(h.Credential))
			}
		case "edit":
			if expected == "" {
				err = errors.New("select existing connection")
			}
		case "revoke":
			if expected == "" {
				err = errors.New("select existing connection")
			}
			change.Revoke = true
		default:
			err = errors.New("invalid connection action")
		}
		if err == nil {
			err = controller.ValidateLinkedConnectionChange(change)
		}
		prepared.Connection = &change
	default:
		err = errors.New("invalid change")
	}
	if err != nil {
		h.Credential = ""
		p.humanFailure(w, r, v, err)
		return
	}
	if _, ok := p.humanPrepared(r, rev, &prepared); !ok {
		h.Credential = ""
		p.humanFailure(w, r, v, errors.New("expired session"))
		return
	}
	h.Prepared = &prepared
	// Locale navigation reopens the prepared view, without showing the secret again.
	v.LanguageEN = h.Back + "?lang=en&prepared=" + url.QueryEscape(rev)
	v.LanguageFA = h.Back + "?lang=fa&prepared=" + url.QueryEscape(rev)
	p.render(w, r, v, 200)
}
func (p *panel) humanSubmit(w http.ResponseWriter, r *http.Request, s panelSession) {
	if !panelForm(w, r, s) {
		return
	}
	v := p.humanPage(r, s, "human_settings")
	h := v.HumanView
	if p.backup == nil || p.backup.store == nil {
		p.humanFailure(w, r, v, errors.New("controller unavailable"))
		return
	}
	x, ok := p.humanPrepared(r, r.PostForm.Get("prepared"), nil)
	if !ok || (s.Human != nil && x.AccountID != s.HumanID) {
		p.humanFailure(w, r, v, errors.New("expired preparation"))
		return
	}
	h.Prepared = &x
	if s.Human == nil && (x.Account == nil || x.Account.ExpectedRevision != "") {
		h.Back = h.Base + "/" + url.PathEscape(x.AccountID)
	}
	v.LanguageEN = h.Back + "?lang=en&prepared=" + url.QueryEscape(x.Revision)
	v.LanguageFA = h.Back + "?lang=fa&prepared=" + url.QueryEscape(x.Revision)
	if r.PostForm.Get("confirm") != "yes" {
		p.humanFailure(w, r, v, errors.New("confirm exact change"))
		return
	}
	if updated, ok := p.noteHumanPreparation(r, x.Revision, false); ok {
		x = updated
		h.Prepared = &x
	}
	ctx, cancel := p.operationContext(r)
	defer cancel()
	actor := "panel-owner:" + p.cfg.Owner
	var err error
	switch {
	case x.Account != nil && s.Human == nil:
		_, err = p.backup.store.SaveHumanAccount(ctx, *x.Account, actor)
	case x.Channels != nil && s.Human != nil:
		_, err = p.backup.store.SetOwnHumanChannels(ctx, *s.Human, *x.Channels)
	case x.Connection != nil && s.Human != nil:
		_, err = p.backup.store.SaveOwnLinkedConnection(ctx, *s.Human, *x.Connection)
	case x.Connection != nil && s.Human == nil:
		_, err = p.backup.store.SaveLinkedConnection(ctx, *x.Connection, actor)
	default:
		err = controller.ErrDenied
	}
	if err != nil {
		p.humanFailure(w, r, v, err)
		return
	}
	p.noteHumanPreparation(r, x.Revision, true)
	p.flash(r, "human_settings", "human_saved", x.AccountID)
	if s.Human == nil {
		h.Back = h.Base + "/" + url.PathEscape(x.AccountID)
	}
	p.redirect(w, r, h.Back)
}

func humanBrowseInput(q controller.BrowseQuery) map[string]any {
	input := map[string]any{}
	for k, values := range q.Values() {
		if len(values) == 0 || values[0] == "" {
			continue
		}
		if k == "limit" {
			n, _ := strconv.ParseInt(values[0], 10, 64)
			input[k] = n
		} else {
			input[k] = values[0]
		}
	}
	return input
}

func (p *panel) humanBrowse(w http.ResponseWriter, r *http.Request, s panelSession) {
	kind := strings.TrimPrefix(r.URL.Path, "/human/")
	v := p.humanPage(r, s, "human_"+kind)
	h := v.HumanView
	if e := p.ownHumanView(r, s, h); e != nil {
		p.humanFailure(w, r, v, e)
		return
	}
	q, e := opQuery(r, kind)
	h.Query = q
	if e != nil {
		p.humanFailure(w, r, v, e)
		return
	}
	raw, _ := json.Marshal(humanBrowseInput(q))
	ctx, cancel := p.operationContext(r)
	defer cancel()
	status, result := p.humanAccess.Invoke(ctx, *s.Human, kind, raw)
	if status != 200 {
		if kind == "resources" && status == http.StatusForbidden && h.CanEngineDiscovery {
			h.ResourcesUnavailable, h.Observed = true, true
			p.loadEngineDiscovery(ctx, r, &v, s, q)
			if v.EngineDiscovery != nil {
				h.AsOf = v.EngineDiscovery.AsOf
			}
			p.render(w, r, v, http.StatusOK)
			return
		}
		v.Error = panelText(v.Lang, "read_unavailable")
		v.RequestID = result.RequestID
		p.render(w, r, v, status)
		return
	}
	switch x := result.Result.(type) {
	case controller.BrowsePage[protocol.NodeInventory]:
		h.Nodes, h.Next, h.AsOf = x.Items, nextBrowse(q, x.NextCursor), x.AsOf
		h.Epoch, h.WriterGeneration = x.Epoch, x.WriterGeneration
		p.loadNodeSummary(ctx, w, &v, s)
		p.loadNodeFleet(ctx, w, r, &v, s, x.Items, false)
	case controller.BrowsePage[controller.ResourceInventory]:
		h.Resources, h.Next, h.AsOf = x.Items, nextBrowse(q, x.NextCursor), x.AsOf
		h.Epoch, h.WriterGeneration = x.Epoch, x.WriterGeneration
		p.loadEngineDiscovery(ctx, r, &v, s, q)
		p.loadInventoryInstances(ctx, &v, s, x)
	case controller.BrowsePage[controller.OperationSummary]:
		h.Jobs, h.Next, h.AsOf = x.Items, nextBrowse(q, x.NextCursor), x.AsOf
	default:
		p.humanFailure(w, r, v, errors.New("unexpected result"))
		return
	}
	h.Observed = true
	p.render(w, r, v, 200)
}
func (p *panel) humanDetail(w http.ResponseWriter, r *http.Request, s panelSession) {
	name, key, id := "node", "node", r.PathValue("node")
	if id == "" {
		name, key, id = "job", "id", r.PathValue("id")
	}
	v := p.humanPage(r, s, "human_"+name)
	h := v.HumanView
	if e := p.ownHumanView(r, s, h); e != nil {
		p.humanFailure(w, r, v, e)
		return
	}
	raw, _ := json.Marshal(map[string]string{key: id})
	ctx, cancel := p.operationContext(r)
	defer cancel()
	status, result := p.humanAccess.Invoke(ctx, *s.Human, name, raw)
	if status != 200 {
		v.Error = panelText(v.Lang, "read_unavailable")
		v.RequestID = result.RequestID
		p.render(w, r, v, status)
		return
	}
	switch x := result.Result.(type) {
	case protocol.NodeInventory:
		h.Node = &x
		p.loadNodeFleet(ctx, w, r, &v, s, []protocol.NodeInventory{x}, true)
		if h.Selected.Allows("node_metadata_save", x.Node, "*", "") {
			h.Metadata, h.MetadataNode = metadataDraft(x), x.Node
		}
	case controller.Job:
		h.Job = &x
		if h.Selected.Allows("operation_preview", x.Command.Node, x.Command.Resource.Key(), protocol.NativeConfigurationAction) {
			if v.Ops == nil {
				v.Ops = &panelOperations{}
			}
			fillConfigurationForm(v.Ops, x)
		}
	default:
		p.humanFailure(w, r, v, errors.New("unexpected result"))
		return
	}
	h.Observed = true
	p.render(w, r, v, 200)
}

func (p *panel) humanMetadata(w http.ResponseWriter, r *http.Request, s panelSession) {
	if !panelForm(w, r, s) {
		return
	}
	v := p.humanPage(r, s, "human_node")
	h := v.HumanView
	if err := p.ownHumanView(r, s, h); err != nil {
		p.humanFailure(w, r, v, err)
		return
	}
	node := r.PathValue("node")
	d, err := readNodeMetadataForm(r.PostForm)
	var change controller.NodeMetadataChange
	if err == nil {
		change, err = parseNodeMetadataDraft(d, node)
	}
	var failure *humanCatalogFailure
	var saved protocol.NodeMetadata
	ctx, cancel := p.operationContext(r)
	defer cancel()
	if err != nil {
		failure = localCatalogFailure(err)
	} else {
		saved, failure = humanCatalogCall[protocol.NodeMetadata](p, ctx, s, "node_metadata_save", change)
	}
	if failure != nil {
		p.renderHumanCatalogAttempt(w, r, s, v, humanCatalogAttempt{AccountRevision: h.Selected.Revision, Node: node, Metadata: d, Failure: *failure})
		return
	}
	// Save and exact detail are distinct operations; preserve save-only
	// authorization and report the already recorded outcome truthfully.
	_, readFailure := humanCatalogCall[protocol.NodeInventory](p, ctx, s, "node", map[string]string{"node": node})
	if readFailure == nil {
		p.flash(r, "human_node", "node_metadata_saved", node)
		p.redirect(w, r, "/human/nodes/"+url.PathEscape(node))
		return
	}
	v.Notice, v.NoticeID = panelText(v.Lang, "node_metadata_saved"), node+" / "+strconv.FormatInt(saved.Revision, 10)
	catalogLanguageLinks(&v, "/human/settings")
	p.render(w, r, v, http.StatusOK)
}
