package main

import (
	"net/url"
	"strings"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
)

// Presets carry an absolute timestamp from the Controller. Reposting the
// same form cannot silently extend a grant or change an operation's inputs.
type panelDateOption struct{ Key, Value, UTC string }

func panelDateOptions(kind string) []panelDateOption {
	return dateOptionsAt(kind, time.Now().UTC().Truncate(time.Second))
}
func dateOptionsAt(kind string, now time.Time) []panelDateOption {
	var out []panelDateOption
	add := func(key string, at time.Time) {
		out = append(out, panelDateOption{key, "at:" + at.Format(time.RFC3339), at.Format("2006-01-02 15:04 UTC")})
	}
	if kind == "registration" {
		add("span_hour", now.Add(time.Hour))
	}
	if kind != "certificate" {
		add("span_day", now.AddDate(0, 0, 1))
	}
	add("span_week", now.AddDate(0, 0, 7))
	add("span_month", now.AddDate(0, 0, 30))
	if kind != "registration" {
		add("span_quarter", now.AddDate(0, 0, 90))
		add("span_half", now.AddDate(0, 0, 180))
		add("span_year", now.AddDate(0, 0, 365))
	}
	return out
}

func certificateFormValue(f url.Values) string {
	switch mode := f.Get("certificate_expiry_mode"); mode {
	case "":
		return f.Get("certificate_expiry")
	case "default":
		return ""
	case "date":
		if v := f.Get("certificate_expiry"); v != "" {
			return v
		}
		return "date"
	case "issuer":
		return "issuer"
	default:
		if strings.HasPrefix(mode, "at:") && len(mode) > 3 {
			return mode[3:]
		}
		return "date"
	}
}

func accessFormExpiry(f url.Values) (string, error) {
	value := strings.TrimSpace(f.Get("expires_at"))
	switch mode := f.Get("access_expiry_mode"); mode {
	case "":
		return value, nil
	case "never":
		return "", nil
	case "date":
		if value != "" {
			return value, nil
		}
	default:
		if strings.HasPrefix(mode, "at:") {
			if _, err := time.Parse(time.RFC3339, mode[3:]); err == nil {
				return mode[3:], nil
			}
		}
	}
	return value, panelError("access.expiry", "Choose an expiration date or select Never expires.")
}

func applyHistoryWindow(q url.Values) error {
	if !q.Has("history_window") {
		return nil
	}
	mode := q.Get("history_window")
	if len(q["history_window"]) != 1 || len(q["from"]) > 1 || len(q["until"]) > 1 {
		return controller.ErrBrowseQuery
	}
	q.Del("history_window")
	switch mode {
	case "date":
		return nil
	case "all":
		q.Del("from")
		q.Del("until")
		return nil
	default:
		span, ok := map[string]time.Duration{"past_hour": time.Hour, "past_day": 24 * time.Hour, "past_week": 7 * 24 * time.Hour, "past_month": 30 * 24 * time.Hour}[mode]
		if !ok {
			return controller.ErrBrowseQuery
		}
		until := time.Now().UTC().Truncate(time.Second)
		q.Set("from", until.Add(-span).Format(time.RFC3339))
		q.Set("until", until.Format(time.RFC3339))
		return nil
	}
}

// Network Tests and Operations filter creation time. Keep the exact native since/until
// pair for paging and the scoped catalog, just as for Monitoring receipts.
func applyCreationWindow(v url.Values) error {
	if v.Has("from") || len(v["since"]) > 1 {
		return controller.ErrBrowseQuery
	}
	v["from"] = v["since"]
	delete(v, "since")
	if err := applyHistoryWindow(v); err != nil {
		return err
	}
	if v.Has("from") {
		v["since"] = v["from"]
		v.Del("from")
	}
	for _, key := range []string{"since", "until"} {
		if v.Get(key) == "" {
			v.Del(key)
			continue
		}
		at, err := monitoringTime(v.Get(key))
		if err != nil {
			return err
		}
		v.Set(key, at.Format(time.RFC3339Nano))
	}
	return nil
}

type historyDateInput struct {
	Value string
	Text  bool
}

func historyFilterDate(value string) historyDateInput {
	if value == "" {
		return historyDateInput{}
	}
	at, err := monitoringTime(value)
	// datetime-local silently clears sub-millisecond precision.
	if err != nil || at.Year() < 1 || at.Year() > 9999 || at.Nanosecond()%int(time.Millisecond) != 0 {
		return historyDateInput{value, true}
	}
	return historyDateInput{at.Format("2006-01-02T15:04:05.999"), false}
}
