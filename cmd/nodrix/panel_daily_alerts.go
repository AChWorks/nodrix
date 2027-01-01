package main

import (
	"context"
	"crypto/hmac"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/diagnostic"
)

const dailyAlertPath = "/settings/alerts"

type dailyAlertCheck struct {
	Label, Selection string
	Scheduled        bool
}
type dailyAlertView struct {
	Policies                   []probeHealthScheduleConfig
	Config                     controller.AlertConfigurationReport
	Checks                     []dailyAlertCheck
	Deliveries                 []controller.AlertDelivery
	Selected                   *controller.AlertDeliveryDetails
	NextChecks, NextDeliveries string
	Preview                    *dailyAlertRequest
	Prepared, Signature        string
}

type dailyAlertRequest struct {
	Paths    []controller.AlertPath `json:",omitempty"`
	PathName string                 `json:",omitempty"`
	Revision string
	Change   alertChange
	Test     controller.AlertTestRequest
}

func (v dailyAlertView) CanUnroute(r controller.AlertRoute) bool {
	if guidedAlertRoute(r) {
		for _, p := range v.Policies {
			if p.Policy.ID == r.Match.Policy && p.Policy.Revision == r.Match.Revision {
				return true
			}
		}
	}
	return false
}

func (v dailyAlertView) Guidance(d controller.AlertDelivery) string {
	switch d.State {
	case controller.DeliveryDelivered:
		return "al_accepted"
	case controller.DeliveryOutcomeUnknown, controller.AlertSending:
		return "al_uncertain"
	case controller.AlertSuppressed, controller.AlertHeld, controller.AlertDismissed:
		return "al_held"
	case controller.AlertRetryWait:
		return "al_retry"
	case controller.AlertQueued:
		return "al_queue"
	}
	if strings.Contains(d.Reason, "credential") || d.Reason == "smtp.auth" {
		return "al_check_credentials"
	}
	return "al_provider"
}

func (v *dailyAlertView) read(ctx context.Context, m *backupManager, query url.Values) error {
	if id := query.Get("delivery"); id != "" {
		var after int64
		if raw := query.Get("after"); raw != "" {
			n, err := strconv.ParseInt(raw, 10, 64)
			if err != nil || n < 0 {
				return controller.ErrBrowseQuery
			}
			after = n
		}
		detail, err := m.store.ReadAlertDelivery(ctx, id, after, 10)
		if err != nil {
			return err
		}
		v.Selected = &detail
	}
	checks, err := m.store.ListProbeDefinitions(ctx, controller.BrowseQuery{Limit: 25, Cursor: query.Get("checks")})
	if err != nil {
		return err
	}
	for _, row := range checks.Items {
		sel := reportedAlertProbe(row)
		if sel.ID == "" {
			continue
		}
		raw, _ := json.Marshal(sel)
		v.Checks = append(v.Checks, dailyAlertCheck{row.Node + " / " + row.ID + " · " + row.Actual.Effective.Interval, string(raw), row.Actual.ScheduledCollection})
	}
	if checks.NextCursor != "" {
		v.NextChecks = "?checks=" + url.QueryEscape(checks.NextCursor) + "#rules"
	}
	page, err := m.store.ListAlertDeliveries(ctx, controller.AlertBrowseQuery{Limit: 10, Cursor: query.Get("deliveries")})
	if err != nil {
		return err
	}
	v.Deliveries = page.Items
	if page.NextCursor != "" {
		v.NextDeliveries = "?deliveries=" + url.QueryEscape(page.NextCursor) + "#deliveries"
	}
	return nil
}

func alertPreview(f url.Values, g backupGeneration, path string) (dailyAlertRequest, error) {
	q := dailyAlertRequest{Revision: f.Get("revision")}
	c := &q.Change
	c.Action = f.Get("action")
	bad := panelError("alerts.input", "Review the selected action and check all fields before continuing.")
	allowed := "csrf revision action"
	switch c.Action {
	case "test", "pause_channel", "resume_channel":
		allowed += " channel"
	case "enable", "disable":
	case "route", "unroute":
		allowed += " channel policy"
	case "pause_policy", "resume_policy":
		allowed += " policy"
	case "add_policy":
		allowed += " policy check interval severity open_samples recovery_samples open_for recovery_for max_gap freshness unconfirmed"
		r := &c.Rule
		if decodeConfig(strings.NewReader(f.Get("check")), &r.Selection) != nil {
			return q, bad
		}
		r.IncludeUnconfirmed = f.Get("unconfirmed") == "yes"
		r.Severity = strings.TrimSpace(f.Get("severity"))
		for k, ptr := range map[string]*int64{"open_samples": &r.OpenSamples, "recovery_samples": &r.RecoverySamples} {
			n, err := strconv.ParseInt(f.Get(k), 10, 64)
			if err != nil || n <= 0 {
				return q, bad
			}
			*ptr = n
		}
		for k, ptr := range map[string]*time.Duration{"open_for": &r.OpenFor, "recovery_for": &r.RecoveryFor, "max_gap": &r.MaxGap, "freshness": &r.Freshness.SourceMaxAge} {
			dt, err := time.ParseDuration(f.Get(k))
			if err != nil {
				return q, bad
			}
			*ptr = dt
		}
		r.Freshness.ContactMaxAge = r.Freshness.SourceMaxAge
		r.Freshness.ReceiptMaxAge = r.Freshness.SourceMaxAge
	case "telegram", "smtp":
		allowed += " channel interval retry_initial retry_maximum"
		c.RetryInitial, c.RetryMaximum = f.Get("retry_initial"), f.Get("retry_maximum")
		if c.Action == "telegram" {
			allowed += " bot_id chat_id"
			id, err := strconv.ParseInt(f.Get("bot_id"), 10, 64)
			if err != nil {
				return q, bad
			}
			c.BotID, c.ChatID = id, strings.TrimSpace(f.Get("chat_id"))
		} else {
			allowed += " address tls_mode username from to"
			c.Address, c.TLSMode, c.Username = strings.TrimSpace(f.Get("address")), f.Get("tls_mode"), f.Get("username")
			c.From, c.To = f.Get("from"), f.Get("to")
		}
	default:
		return q, bad
	}
	keys := strings.Fields(allowed)
	for k, vs := range f {
		if len(vs) != 1 || !slices.Contains(keys, k) {
			return q, bad
		}
	}
	c.ID, c.PolicyID, c.Interval = f.Get("channel"), f.Get("policy"), f.Get("interval")
	if c.Action == "test" {
		if g.alerts != nil {
			for _, d := range g.alerts.routing.Destinations {
				if c.ID == d.ID {
					q.Test = controller.AlertTestRequest{ID: diagnostic.NewRequestID(), Channel: d.ID, Activation: g.alerts.routing.Activation, DestinationKey: d.Key}
					return q, nil
				}
			}
		}
		return q, bad
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(g.material.Config, &fields) != nil {
		return q, bad
	}
	return q, c.edit(path, fields)
}

func (p *panel) dailyAlerts(w http.ResponseWriter, r *http.Request, s panelSession) {
	if r.Method == http.MethodPost && !panelForm(w, r, s) {
		return
	}
	if p.backup == nil || p.backup.store == nil {
		http.NotFound(w, r)
		return
	}
	v := p.page(r, s, "settings_alerts")
	ctx, cancel := p.operationContext(r)
	defer cancel()
	m := p.backup
	g, applying, uncertain := m.generationState()
	v.Revision, v.Applying, v.Uncertain = g.revision, applying, uncertain
	v.SettingsErrors = g.failures
	if err := panelConfigWritable(m.path); err == nil {
		v.ConfigWritable = !applying && !uncertain && len(g.failures) == 0
	} else {
		v.ConfigError = err.Error()
	}
	a := &dailyAlertView{Policies: g.probeHealthPolicies}
	v.DailyAlerts = a
	a.Config = g.alertReport(applying, uncertain)
	if r.Method == http.MethodGet {
		if err := a.read(ctx, m, r.URL.Query()); err != nil {
			p.fail(w, r, v, "alerts.read", err)
			return
		}
		p.render(w, r, v, 200)
		return
	}
	fail := func(err error) { p.fail(w, r, v, "alerts.change", err) }
	invalid := panelError("alerts.review", panelText(v.Lang, "al_reload"))
	if applying || uncertain || s.ViewKey == "" {
		fail(invalid)
		return
	}
	f := r.PostForm
	sign := func(raw string) string { return operationSignature(s.ViewKey, "alerts\x00"+raw) }
	preview := func(q dailyAlertRequest) {
		raw, _ := json.Marshal(q)
		a.Preview, a.Prepared, a.Signature = &q, string(raw), sign(string(raw))
		p.render(w, r, v, 200)
	}
	if r.URL.Path == dailyAlertPath {
		if f.Get("revision") != g.revision {
			fail(invalid)
			return
		}
		q, err := alertPreview(f, g, m.path)
		if err != nil {
			fail(err)
			return
		}
		if q.Change.Action != "test" && !v.ConfigWritable {
			fail(invalid)
			return
		}
		if q.Change.Action == "add_policy" {
			q.Paths, err = m.store.AlertPaths(ctx, q.Change.Rule.Selection)
			if err != nil {
				fail(err)
				return
			}
		}
		preview(q)
		return
	}
	var q dailyAlertRequest
	raw := f.Get("prepared")
	fields := 3
	if f.Has("review_path") {
		fields++
	}
	if len(f) != fields || len(f["prepared"]) != 1 || len(f["signature"]) != 1 || len(f["csrf"]) != 1 || !hmac.Equal([]byte(f.Get("signature")), []byte(sign(raw))) || json.Unmarshal([]byte(raw), &q) != nil || q.Revision != g.revision {
		fail(invalid)
		return
	}
	if f.Has("review_path") {
		i, e := strconv.Atoi(f.Get("review_path"))
		if e != nil || len(f["review_path"]) != 1 || i < 0 || i >= len(q.Paths) || q.Change.Action != "add_policy" || q.Change.Rule.Connection != nil {
			fail(invalid)
			return
		}
		choice := q.Paths[i]
		q.Paths = nil
		q.PathName = choice.Name
		q.Change.Rule.Connection = &choice.Scope
		preview(q)
		return
	}
	target := dailyAlertPath
	if q.Change.Action == "test" {
		d, err := m.testAlertAt(ctx, q.Revision, q.Test)
		if err != nil {
			fail(err)
			return
		}
		target += "?delivery=" + url.QueryEscape(d.ID)
	} else {
		if !v.ConfigWritable {
			fail(invalid)
			return
		}
		if err := m.changeAlerts(ctx, q.Revision, q.Change); err != nil {
			fail(err)
			return
		}
	}
	slog.Info("panel alert operation", "actor", "panel-owner:"+p.cfg.Owner, "action", q.Change.Action, "channel", q.Change.ID, "policy", q.Change.PolicyID, "request_id", w.Header().Get(diagnostic.RequestIDHeader))
	if target == dailyAlertPath {
		p.flash(r, v.Page, "al_saved", "")
	}
	p.redirect(w, r, target)
}
