package main

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"
	"time"
)

const telemetryRetentionSection = "telemetry_retention"

type panelTelemetryRetentionView struct {
	State, MaxAge, SweepInterval, BatchRows, BatchTimeout string
}

func (p *panel) fillTelemetryRetention(v *panelPage) {
	view := &panelTelemetryRetentionView{State: "unknown"}
	v.TelemetryRetention = view
	v.ConfigWritable, v.ConfigError = false, ""
	if p.backup == nil || p.backup.store == nil {
		return
	}
	g, applying, uncertain := p.backup.generationState()
	v.Revision, v.Applying, v.Uncertain = g.revision, applying, uncertain
	if g.revision == "" {
		return
	}
	view.State = "disabled"
	if g.telemetryRetentionInvalid {
		view.State = "invalid"
	}
	if policy := g.telemetryRetention; policy != nil {
		view.State = "configured"
		view.MaxAge, view.SweepInterval = policy.MaxAge.String(), policy.SweepInterval.String()
		view.BatchRows = strconv.FormatInt(policy.BatchRows, 10)
		view.BatchTimeout = policy.BatchTimeout.String()
	}
	if uncertain {
		view.State = "unknown"
	}
	if err := panelConfigWritable(p.backup.path); err == nil {
		v.ConfigWritable = !uncertain && !applying
	} else {
		// Same existing protected configuration ownership rule.
		v.ConfigError = err.Error()
	}
}

func telemetryRetentionEdit(form url.Values, timeout time.Duration) (func(map[string]json.RawMessage) error, error) {
	switch form.Get("mode") {
	case "disable":
		return func(fields map[string]json.RawMessage) error {
			delete(fields, telemetryRetentionSection)
			return nil
		}, nil
	case "enable":
		if form.Get("confirm") != "yes" {
			return nil, panelError("telemetry.retention.confirm", "Confirm the recurring deletion policy before saving.")
		}
		row := map[string]json.RawMessage{}
		for _, field := range []string{"max_age", "sweep_interval"} {
			if err := setPolicyDuration(row, field, field, form.Get(field), false); err != nil {
				return nil, err
			}
		}
		batch, err := strconv.ParseInt(form.Get("batch_rows"), 10, 64)
		if err != nil || batch <= 0 {
			return nil, panelError("telemetry.retention.batch_rows", "Enter a positive number of observations per batch.")
		}
		setPolicy(row, "batch_rows", batch)
		raw, err := json.Marshal(row)
		if err != nil {
			return nil, err
		}
		if _, err := parseRetention(raw, timeout); err != nil {
			return nil, panelError("telemetry.retention.validate", "Select positive maximum age, sweep interval and batch size.")
		}
		return func(fields map[string]json.RawMessage) error {
			fields[telemetryRetentionSection] = raw
			return nil
		}, nil
	default:
		return nil, panelError("telemetry.retention.mode", "Select save and enable, or disable automatic retention.")
	}
}

func (p *panel) telemetryRetentionPage(w http.ResponseWriter, r *http.Request, s panelSession) {
	v := p.page(r, s, "monitoring_retention")
	p.fillTelemetryRetention(&v)
	p.render(w, r, v, http.StatusOK)
}

func (p *panel) telemetryRetentionAction(w http.ResponseWriter, r *http.Request, s panelSession) {
	if !panelForm(w, r, s) {
		return
	}
	v := p.page(r, s, "monitoring_retention")
	p.fillTelemetryRetention(&v)
	if p.backup == nil || p.backup.store == nil || v.Revision == "" {
		p.fail(w, r, v, "telemetry.retention", panelError("telemetry.retention.offline", "Active Controller required."))
		return
	}
	if err := panelConfigWritable(p.backup.path); err != nil {
		p.fail(w, r, v, "telemetry.retention", err)
		return
	}
	edit, err := telemetryRetentionEdit(r.PostForm, p.backup.requestTimeout)
	if err == nil {
		err = p.backup.apply(p.ctx, r.PostForm.Get("revision"), edit)
	}
	if err != nil {
		p.fillTelemetryRetention(&v)
		v.PolicyAttempt = policyAttempt(r, telemetryRetentionSection, v.Revision)
		p.fail(w, r, v, "telemetry.retention", err)
		return
	}
	slogPolicy(p.cfg.Owner, telemetryRetentionSection, r.PostForm.Get("mode"))
	p.flash(r, "monitoring_retention", "policy_saved", "")
	p.redirect(w, r, "/monitoring/retention")
}
