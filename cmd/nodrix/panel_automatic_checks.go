package main

import (
	"context"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/diagnostic"
)

type panelAutomaticChecks struct {
	controller.AutomaticOverview
	Last        time.Time
	Iran, Other automaticRegion
}

type automaticRegion struct {
	Observed, Issue, Mixed, Unconfirmed, Missing int
}

func (r *automaticRegion) count(signal string) {
	switch signal {
	case "observed":
		r.Observed++
	case "issue":
		r.Issue++
	case "unconfirmed":
		r.Unconfirmed++
	case "mixed":
		r.Mixed++
	default:
		r.Missing++
	}
}

// Count target associations, never infer tunnel health or merge observer
// signals from unrelated destinations. Stale results remain in the table.
func automaticSummary(o controller.AutomaticOverview) *panelAutomaticChecks {
	v := &panelAutomaticChecks{AutomaticOverview: o}
	for _, t := range o.Targets {
		var ir, other string
		if r := t.Report; r != nil {
			if r.CompletedAt.After(v.Last) {
				v.Last = r.CompletedAt
			}
			if r.Freshness == "recent" && !r.CompletedAt.IsZero() {
				ir, other = r.Iran, r.Other
			}
		}
		v.Iran.count(ir)
		v.Other.count(other)
	}
	return v
}

func (v *panelAutomaticChecks) Minutes() int64 {
	if v.Policy.IntervalSeconds%60 == 0 {
		return v.Policy.IntervalSeconds / 60
	}
	return 0
}

// Automatic observations are a separate, owner-only read. A failed read
// cannot discard the page's existing management or connection evidence.
func (p *panel) readAutomaticChecks(ctx context.Context, v *panelPage) {
	if v.Human || v.Offline {
		return
	}
	var o controller.AutomaticOverview
	var err error
	if d := v.Ops.Connection; d != nil {
		if d.Retired || d.Revision <= 0 || d.Revision != d.CurrentRevision {
			return
		}
		o, err = p.backup.store.ReadConnectionAutomaticChecks(ctx, *d)
	} else if v.Page == "overview" || v.Page == "nodes" && v.InventoryView() != "paths" {
		o, err = p.backup.store.ReadAutomaticChecks(ctx)
	} else {
		return
	}
	if err == nil {
		v.Ops.Automatic = automaticSummary(o)
	}
}

func automaticForm(f url.Values) (controller.AutomaticChange, bool) {
	var change controller.AutomaticChange
	for _, name := range []string{"action", "revision", "writer_generation", "interval_seconds"} {
		if len(f[name]) != 1 {
			return change, false
		}
	}
	revision, err := catalogRevision(f.Get("revision"))
	if err != nil {
		return change, false
	}
	seconds, err := strconv.ParseInt(f.Get("interval_seconds"), 10, 64)
	if err != nil || seconds <= 0 || seconds > int64((1<<63-1)/time.Second) {
		return change, false
	}
	change = controller.AutomaticChange{WriterGeneration: f.Get("writer_generation"), ExpectedRevision: revision, IntervalSeconds: seconds}
	switch f.Get("action") {
	case "enable":
		change.Enabled = true
		change.ConfirmPublic = len(f["confirm_public"]) == 1 && f.Get("confirm_public") == "yes"
		return change, change.ConfirmPublic
	case "pause":
		return change, !f.Has("confirm_public")
	default:
		return change, false
	}
}

func (p *panel) automaticPolicy(w http.ResponseWriter, r *http.Request, s panelSession) {
	if !panelForm(w, r, s) {
		return
	}
	v, ok := p.livePage(w, r, s, "overview")
	if !ok {
		return
	}
	change, valid := automaticForm(r.PostForm)
	key := "auto_invalid"
	if valid {
		ctx, cancel := p.operationContext(r)
		_, err := p.backup.store.SetAutomaticChecks(ctx, change, "panel-owner:"+p.cfg.Owner)
		cancel()
		if err == nil {
			p.flash(r, "overview", "auto_saved", "")
			p.redirect(w, r, "/overview#automatic-checks")
			return
		}
		switch diagnostic.Describe(err).Class {
		case "conflict":
			key = "auto_changed"
		case "validation":
		default:
			key = "auto_uncertain"
		}
	}
	v.Ops.Form["automatic_error"] = key
	v.Error = panelText(v.Lang, key)
	p.renderOverview(w, r, v, http.StatusUnprocessableEntity)
}
