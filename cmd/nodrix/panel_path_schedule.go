package main

import (
	"context"
	"crypto/hmac"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
)

type panelPathScheduleView struct {
	ID, Interval, PlanID, MaxBytes, TotalBytes string
	Paused                                     bool
	Directions                                 []protocol.PathDirection
	Status                                     controller.PathScheduleStatus
	Error                                      string
}

func pathOptionalBytes(v *uint64) string {
	if v == nil {
		return ""
	}
	return strconv.FormatUint(*v, 10)
}

func (p *panel) pathScheduleSettings(v *panelPage) backupGeneration {
	g, applying, uncertain := p.backup.generationState()
	v.Revision, v.Applying, v.Uncertain = g.revision, applying, uncertain
	v.SettingsErrors = g.failures
	if err := panelConfigWritable(p.backup.path); err == nil {
		v.ConfigWritable = !uncertain
	} else {
		v.ConfigError = diagnostic.Describe(err).String()
	}
	if _, ok := v.Ops.Form["schedule_revision"]; !ok {
		v.Ops.Form["schedule_revision"] = g.revision
	}
	return g
}

func pathScheduleConfigUnavailable(failures []string) bool {
	for _, failure := range failures {
		if strings.HasPrefix(failure, "path_schedules:") {
			return true
		}
	}
	return false
}

func (p *panel) fillPathScheduleList(ctx context.Context, v *panelPage) {
	g := p.pathScheduleSettings(v)
	v.Ops.PathSchedules = nil
	v.Ops.PathScheduleUnavailable = pathScheduleConfigUnavailable(g.failures)
	if v.Ops.PathScheduleUnavailable {
		return
	}
	for _, c := range g.pathSchedules {
		q := v.Ops.Query
		if q.Node != "" {
			match := false
			for _, d := range c.Run.Directions {
				match = match || d.Sender.Node == q.Node || d.Receiver.Node == q.Node
			}
			if !match {
				continue
			}
		}
		if q.Search != "" {
			needle := strings.ToLower(q.Search)
			if !strings.Contains(strings.ToLower(c.ID), needle) && !strings.Contains(strings.ToLower(c.Run.PlanID), needle) {
				continue
			}
		}
		row := panelPathScheduleView{ID: c.ID, Interval: c.Interval.String(), PlanID: c.Run.PlanID, MaxBytes: pathOptionalBytes(c.MaxOfferedBytesPerRun), TotalBytes: pathOptionalBytes(c.TotalOfferedBytes), Paused: c.Paused, Directions: c.Run.Directions}
		state, err := p.backup.store.ReadPathScheduleStatus(ctx, c)
		if err != nil {
			row.Error = diagnostic.Describe(err).String()
			state.State = "unavailable"
		}
		row.Status = state
		v.Ops.PathSchedules = append(v.Ops.PathSchedules, row)
	}
}

func capturePathScheduleForm(r *http.Request, v *panelPage) {
	for _, key := range []string{"schedule_revision", "schedule_interval", "schedule_max_bytes", "schedule_total_bytes", "schedule_activate"} {
		v.Ops.Form[key] = strings.TrimSpace(r.PostForm.Get(key))
	}
}

func applyPathScheduleForm(c *pathScheduleConfig, f map[string]string) error {
	c.Interval = f["schedule_interval"]
	c.Paused = f["schedule_activate"] != "yes"
	number := func(key string) (*uint64, error) {
		if f[key] == "" {
			return nil, nil
		}
		n, err := strconv.ParseUint(f[key], 10, 64)
		if err != nil {
			return nil, panelError("path.schedule."+key, "Enter an unsigned byte budget or leave the field blank.")
		}
		return &n, nil
	}
	var err error
	if c.MaxOfferedBytesPerRun, err = number("schedule_max_bytes"); err != nil {
		return err
	}
	if c.TotalOfferedBytes, err = number("schedule_total_bytes"); err != nil {
		return err
	}
	_, err = c.policy()
	if err != nil {
		return diagnostic.Known("panel.path.schedule.validate", "validation", err)
	}
	return nil
}

func savePathScheduleDefinition(fields map[string]json.RawMessage, c pathScheduleConfig, create bool) error {
	defs, err := decodePathScheduleDefinitions(fields["path_schedules"])
	if err != nil {
		return err
	}
	found := false
	for i, d := range defs {
		if d.ID != c.ID {
			continue
		}
		found = true
		if create {
			return panelError("path.schedule.exists", "This prepared schedule already exists. Edit it in Path qualification.")
		}
		// Editing a schedule changes only cadence and the selected budget.
		// A changed workload requires a new reviewed template.
		c.Run = d.Run
		defs[i] = c
		break
	}
	if !found {
		if !create {
			return panelError("path.schedule.missing", "The selected schedule is no longer configured.")
		}
		defs = append(defs, c)
	}
	raw, err := json.Marshal(defs)
	if err == nil {
		fields["path_schedules"] = raw
	}
	return err
}

// The exact signed workload preview is reused. Creating a paused schedule
// sends no traffic; the separate active checkbox explicitly opts in.
func (p *panel) operationalPathScheduleCreate(w http.ResponseWriter, r *http.Request, s panelSession) {
	if !panelForm(w, r, s) {
		return
	}
	v, ok := p.livePage(w, r, s, "path_new")
	if !ok {
		return
	}
	capturePathScheduleForm(r, &v)
	p.pathScheduleSettings(&v)
	raw, sig := r.PostForm.Get("prepared"), r.PostForm.Get("signature")
	var c controller.PreparedPathRun
	if !hmac.Equal([]byte(operationSignature(s.ViewKey, "path-run:"+raw)), []byte(sig)) || json.Unmarshal([]byte(raw), &c) != nil {
		p.fail(w, r, v, "path.schedule.preview", panelError("preview.signature", "Review the path run again."))
		return
	}
	v.Ops.PathPrepared = &c
	v.Ops.PreparedJSON, v.Ops.Signature = raw, sig
	fail := func(err error) { p.fail(w, r, v, "path.schedule.preview", err) }
	ctx, cancel := p.operationContext(r)
	defer cancel()
	current, err := p.backup.store.PreviewPathRun(ctx, c.Intent, "panel-owner:"+p.cfg.Owner)
	if err != nil {
		fail(err)
		return
	}
	if c.Actor != current.Actor || c.Epoch != current.Epoch || c.WriterGeneration != current.WriterGeneration {
		fail(controller.ErrConflict)
		return
	}
	d := pathScheduleConfig{ID: "schedule-" + c.Intent.ID, Run: c.Intent}
	d.Run.ID = ""
	if err = applyPathScheduleForm(&d, v.Ops.Form); err != nil {
		fail(err)
		return
	}
	err = p.backup.apply(p.ctx, v.Ops.Form["schedule_revision"], func(fields map[string]json.RawMessage) error {
		return savePathScheduleDefinition(fields, d, true)
	})
	if err != nil {
		fail(err)
		return
	}
	slogPolicy(p.cfg.Owner, "path_schedules", d.ID)
	p.flash(r, "path_runs", "policy_saved", d.ID)
	p.redirect(w, r, pathPage+"?tab=schedules")
}

func (p *panel) operationalPathScheduleEdit(w http.ResponseWriter, r *http.Request, s panelSession) {
	if !panelForm(w, r, s) {
		return
	}
	v, ok := p.livePage(w, r, s, "path_runs")
	if !ok {
		return
	}
	id := r.PathValue("id")
	capturePathScheduleForm(r, &v)
	v.Ops.Form["schedule_edit_id"] = id
	v.Ops.Form["path_tab"] = "schedules"
	ctx, cancel := p.operationContext(r)
	defer cancel()
	fail := func(err error) {
		p.fillPathScheduleList(ctx, &v)
		p.fail(w, r, v, "path.schedule.edit", err)
	}
	err := p.backup.apply(p.ctx, v.Ops.Form["schedule_revision"], func(fields map[string]json.RawMessage) error {
		defs, err := decodePathScheduleDefinitions(fields["path_schedules"])
		if err != nil {
			return err
		}
		for _, d := range defs {
			if d.ID != id {
				continue
			}
			if err = applyPathScheduleForm(&d, v.Ops.Form); err != nil {
				return err
			}
			return savePathScheduleDefinition(fields, d, false)
		}
		return panelError("path.schedule.missing", "The selected schedule is no longer configured.")
	})
	if err != nil {
		fail(err)
		return
	}
	slogPolicy(p.cfg.Owner, "path_schedules", id)
	p.flash(r, "path_runs", "policy_saved", id)
	p.redirect(w, r, pathPage+"?tab=schedules")
}
