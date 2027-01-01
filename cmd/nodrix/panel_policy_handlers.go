package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/diagnostic"
)

// Preserve the attempted non-secret fields independently of saved state.
// If the configuration revision changed, show the attempted values separately
// rather than applying a stale draft over the newly loaded saved record.
type panelPolicyAttempt struct {
	Section, ID, OriginalRevision string
	Fields                        map[string]string
	SameRevision                  bool
}

func policyAttempt(r *http.Request, section string, current string) *panelPolicyAttempt {
	fields := map[string][]string{
		"backup_schedules":        {"name", "frequency", "at_utc", "weekday", "catalog_path", "interval", "scope", "paused", "timeout"},
		"backup_deliveries":       {"name", "schedule", "chat", "caption_language", "thread", "topic", "check", "retry", "timeout", "part_bytes", "max_bytes", "official_api", "paused"},
		"backup_retention":        {"catalog_path", "interval", "timeout", "age", "count", "paused"},
		telemetryRetentionSection: {"mode", "max_age", "sweep_interval", "batch_rows"},
	}
	a := &panelPolicyAttempt{Section: section, ID: r.PostForm.Get("id"), OriginalRevision: r.PostForm.Get("revision"), Fields: map[string]string{}, SameRevision: current == r.PostForm.Get("revision")}
	for _, k := range fields[section] {
		a.Fields[k] = r.PostForm.Get(k)
	}
	return a
}

func panelPolicyOpen(page panelPage, section, id string) bool {
	a := page.PolicyAttempt
	return a != nil && a.Section == section && a.ID == id
}

func panelPolicyField(page panelPage, section, id, field string, original any) string {
	if a := page.PolicyAttempt; a != nil && a.SameRevision && a.Section == section && a.ID == id {
		if v, ok := a.Fields[field]; ok {
			return v
		}
	}
	switch v := original.(type) {
	case string:
		return v
	case bool:
		if v {
			return "yes"
		}
	case uint64:
		if v != 0 {
			return strconv.FormatUint(v, 10)
		}
	case *int:
		if v != nil {
			return strconv.Itoa(*v)
		}
	case *int64:
		if v != nil {
			return strconv.FormatInt(*v, 10)
		}
	}
	return ""
}

func (p *panel) editPolicy(w http.ResponseWriter, r *http.Request, s panelSession, section, page string, change func(map[string]json.RawMessage) error) {
	if !panelForm(w, r, s) {
		return
	}
	v := p.page(r, s, page)
	v.Catalogs = p.catalogs()
	p.fillPolicies(&v)
	if p.backup == nil {
		p.fail(w, r, v, "settings", panelError("settings", "Start the selected Controller for active policy management."))
		return
	}
	var savedID string
	err := p.backup.apply(p.ctx, r.PostForm.Get("revision"), func(fields map[string]json.RawMessage) error {
		return updatePolicyRow(fields, section, r.PostForm.Get("id"), func(row map[string]json.RawMessage) error {
			if (section == "backup_schedules" || section == "backup_deliveries") && r.PostForm.Has("name") {
				if name := strings.TrimSpace(r.PostForm.Get("name")); name != "" {
					setPolicy(row, "name", name)
				} else {
					delete(row, "name")
				}
			}
			if err := change(row); err != nil {
				return err
			}
			return json.Unmarshal(row["id"], &savedID)
		})
	})
	if err != nil {
		p.fillPolicies(&v)
		v.PolicyAttempt = policyAttempt(r, section, v.Revision)
		p.fail(w, r, v, "settings", err)
		return
	}
	slogPolicy(p.cfg.Owner, section, savedID)
	p.flash(r, page, "policy_saved", savedID)
	target := "/" + page
	if section == "backup_deliveries" {
		target += "#destinations"
	}
	p.redirect(w, r, target)
}
func slogPolicy(owner, section, id string) {
	// Only identifiers and the policy category are logged; no form/raw config.
	slog.Info("panel policy applied", "actor", "panel-owner:"+owner, "section", section, "policy_id", id)
}
func (p *panel) saveSchedule(w http.ResponseWriter, r *http.Request, s panelSession) {
	p.editPolicy(w, r, s, "backup_schedules", "schedules", func(row map[string]json.RawMessage) error {
		catalog := r.PostForm.Get("catalog_path")
		if !filepath.IsAbs(catalog) {
			return panelError("catalog", "Select an absolute catalog path.")
		}
		if err := panelCatalogDir(catalog, false); err != nil {
			return err
		}
		setPolicy(row, "catalog", catalog)
		if err := setBackupFrequency(row, r.PostForm); err != nil {
			return err
		}
		setPolicy(row, "history_scope", r.PostForm.Get("scope"))
		setPolicy(row, "paused", r.PostForm.Get("paused") == "yes")
		return setPolicyDuration(row, "timeout", "timeout", r.PostForm.Get("timeout"), true)
	})
}

// Use the native duration syntax, but identify the submitted field before the
// configuration decoder deliberately hides potentially sensitive parser details.
// Optional empty fields retain their existing removal semantics.
func setPolicyDuration(row map[string]json.RawMessage, key, label, val string, optional bool) error {
	if optional && val == "" {
		delete(row, key)
		return nil
	}
	if _, err := time.ParseDuration(val); err != nil {
		return diagnostic.WithDetail("panel.settings.duration."+label, "validation", "Enter a valid duration, such as 24h, 30m or 5s.", err)
	}
	setPolicy(row, key, val)
	return nil
}

func setOptionalText(row map[string]json.RawMessage, key, val string) {
	if val == "" {
		delete(row, key)
	} else {
		setPolicy(row, key, val)
	}
}
func setOptionalUint(row map[string]json.RawMessage, key, val string) error {
	if val == "" {
		delete(row, key)
		return nil
	}
	n, err := strconv.ParseUint(val, 10, 64)
	if err != nil {
		return panelError("settings.number", "Select a valid nonnegative integer.")
	}
	setPolicy(row, key, n)
	return nil
}
func setOptionalInt(row map[string]json.RawMessage, key, val string) error {
	if val == "" {
		delete(row, key)
		return nil
	}
	n, err := strconv.ParseInt(val, 10, 64)
	if err != nil {
		return panelError("settings.number", "Select a valid integer.")
	}
	setPolicy(row, key, n)
	return nil
}
func (p *panel) saveDestination(w http.ResponseWriter, r *http.Request, s panelSession) {
	p.editPolicy(w, r, s, "backup_deliveries", "schedules", func(row map[string]json.RawMessage) error {
		oldTelegram := row["telegram"]
		var oldSchedule string
		_ = json.Unmarshal(row["schedule_id"], &oldSchedule)
		t := map[string]json.RawMessage{}
		if len(oldTelegram) != 0 {
			if err := json.Unmarshal(oldTelegram, &t); err != nil {
				return diagnostic.Wrap("panel.settings.telegram", err)
			}
		}
		// An empty password field preserves the previous token. A blank
		// route also preserves the old route unless explicitly reset.
		if x := r.PostForm.Get("token"); x != "" {
			setPolicy(t, "bot_token", x)
		}
		if r.PostForm.Get("official_api") == "yes" {
			delete(t, "base_url")
		} else if x := r.PostForm.Get("base_url"); x != "" {
			setPolicy(t, "base_url", x)
		}
		setPolicy(t, "chat_id", r.PostForm.Get("chat"))
		if r.PostForm.Has("caption_language") {
			setOptionalText(t, "caption_language", r.PostForm.Get("caption_language"))
		}
		if err := setOptionalInt(t, "message_thread_id", r.PostForm.Get("thread")); err != nil {
			return err
		}
		if err := setOptionalInt(t, "direct_messages_topic_id", r.PostForm.Get("topic")); err != nil {
			return err
		}
		if err := setOptionalUint(t, "part_bytes", r.PostForm.Get("part_bytes")); err != nil {
			return err
		}
		if err := setOptionalUint(t, "max_document_bytes", r.PostForm.Get("max_bytes")); err != nil {
			return err
		}
		schedule := r.PostForm.Get("schedule")
		setPolicy(row, "schedule_id", schedule)
		if err := setPolicyDuration(row, "check_interval", "check_interval", r.PostForm.Get("check"), false); err != nil {
			return err
		}
		if err := setPolicyDuration(row, "retry_interval", "retry_interval", r.PostForm.Get("retry"), true); err != nil {
			return err
		}
		if err := setPolicyDuration(row, "timeout", "timeout", r.PostForm.Get("timeout"), true); err != nil {
			return err
		}
		setPolicy(row, "paused", r.PostForm.Get("paused") == "yes")
		var old map[string]json.RawMessage
		_ = json.Unmarshal(oldTelegram, &old)
		// Transport credentials and destination identity are selected
		// independently of historic receipts. Changes must not reuse an
		// old generation even if its redacted evidence is identical.
		changed := oldSchedule != schedule
		for _, key := range []string{"base_url", "bot_token", "chat_id", "message_thread_id", "direct_messages_topic_id"} {
			if string(old[key]) != string(t[key]) {
				changed = true
			}
		}
		if len(oldTelegram) != 0 && changed {
			setPolicy(row, "id", diagnostic.NewRequestID())
		}
		setPolicy(row, "telegram", t)
		// Saving an enabled scheduled delivery is a deliberate choice to
		// send future selected artifacts; inspection never sends a file.
		if r.PostForm.Get("paused") != "yes" && r.PostForm.Get("confirm") != "yes" {
			return panelError("delivery.confirm", "Confirm scheduled delivery to the selected private destination, or save it paused.")
		}
		return nil
	})
}

// The form accepts whole days as a convenience. Keep native durations
// (including explicit zero) intact and guard the conversion before multiplying.
func retentionAge(value string) (time.Duration, error) {
	value = strings.TrimSpace(value)
	if days, ok := strings.CutSuffix(value, "d"); ok {
		n, err := strconv.ParseUint(days, 10, 64)
		if err == nil && n <= uint64((1<<63-1)/(24*time.Hour)) {
			return time.Duration(n) * 24 * time.Hour, nil
		}
	} else if d, err := time.ParseDuration(value); err == nil && d >= 0 {
		return d, nil
	}
	return 0, panelError("retention.age", "Enter a nonnegative age such as 30d or 168h.")
}

func retentionAgeLabel(d time.Duration) string {
	if d > 0 && d%(24*time.Hour) == 0 {
		return strconv.FormatInt(int64(d/(24*time.Hour)), 10) + "d"
	}
	return d.String()
}

func (p *panel) saveRetention(w http.ResponseWriter, r *http.Request, s panelSession) {
	p.editPolicy(w, r, s, "backup_retention", "storage", func(row map[string]json.RawMessage) error {
		catalog := r.PostForm.Get("catalog_path")
		if !filepath.IsAbs(catalog) {
			return panelError("catalog", "Select an absolute catalog path.")
		}
		if err := panelCatalogDir(catalog, false); err != nil {
			return err
		}
		setPolicy(row, "catalog", catalog)
		if err := setPolicyDuration(row, "sweep_interval", "interval", r.PostForm.Get("interval"), false); err != nil {
			return err
		}
		if err := setPolicyDuration(row, "timeout", "timeout", r.PostForm.Get("timeout"), true); err != nil {
			return err
		}
		if value := strings.TrimSpace(r.PostForm.Get("age")); value != "" {
			d, err := retentionAge(value)
			if err != nil {
				return err
			}
			setPolicy(row, "max_age", d.String())
		} else {
			delete(row, "max_age")
		}
		if err := setOptionalInt(row, "max_artifacts", r.PostForm.Get("count")); err != nil {
			return err
		}
		setPolicy(row, "paused", r.PostForm.Get("paused") == "yes")
		if r.PostForm.Get("paused") != "yes" && r.PostForm.Get("confirm") != "yes" {
			return panelError("retention.confirm", "Confirm the selected recurring cleanup policy, or save it paused.")
		}
		return nil
	})
}
func (p *panel) retentionPreview(w http.ResponseWriter, r *http.Request, s panelSession) {
	if !panelForm(w, r, s) {
		return
	}
	v := p.storagePage(r, s)
	v.RetentionAge = strings.TrimSpace(r.PostForm.Get("age"))
	v.RetentionCount = strings.TrimSpace(r.PostForm.Get("count"))
	path, err := p.catalog(&v, r.PostForm.Get("catalog"))
	if err != nil {
		p.fail(w, r, v, "retention", err)
		return
	}
	sel := controller.BackupRetentionSelection{}
	if value := v.RetentionAge; value != "" {
		d, err := retentionAge(value)
		if err != nil {
			p.fail(w, r, v, "retention", err)
			return
		}
		sel.OlderThan = time.Now().UTC().Add(-d)
	}
	if value := v.RetentionCount; value != "" {
		count, err := strconv.Atoi(value)
		if err != nil || count < 0 {
			p.fail(w, r, v, "retention", panelError("retention.count", "Select a nonnegative maximum count."))
			return
		}
		sel.MaxArtifacts = &count
	}
	res, err := controller.PreviewBackupRetention(r.Context(), path, sel)
	if err != nil {
		p.fail(w, r, v, "retention", err)
		return
	}

	if !sel.OlderThan.IsZero() {
		v.RetentionCutoff = sel.OlderThan.Format(time.RFC3339Nano)
	}
	if sel.MaxArtifacts != nil {
		v.RetentionCount = strconv.Itoa(*sel.MaxArtifacts)
	}
	if err := p.observeStorage(r, &v); v.HistoryUnavailable {
		p.fail(w, r, v, "retention.history", err)
		return
	}
	v.RetentionPreview = &res
	v.RetentionDigest = retentionDigest(res)
	p.render(w, r, v, http.StatusOK)
}

// Bind the accepted candidate generations and exact cutoff/count rather than
// trusting a browser-supplied deletion list. The existing native executor
// revalidates this fresh preview once more before unlinking any archive.
func retentionDigest(p controller.BackupRetentionPreview) string {
	p.Usage = controller.BackupArchiveUsage{}
	raw, _ := json.Marshal(p)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func (p *panel) retentionApply(w http.ResponseWriter, r *http.Request, s panelSession) {
	if !panelForm(w, r, s) {
		return
	}
	v := p.storagePage(r, s)
	path, err := p.catalog(&v, r.PostForm.Get("catalog"))
	if err != nil {
		p.fail(w, r, v, "retention", err)
		return
	}
	if r.PostForm.Get("confirm") != "yes" {
		p.fail(w, r, v, "retention.confirm", panelError("retention.confirm", "Confirm the exact preview before deleting archives."))
		return
	}
	preview, err := checkedRetentionPreview(r, path, r.PostForm.Get("cutoff"), r.PostForm.Get("count"), r.PostForm.Get("digest"))
	if err != nil {
		p.fail(w, r, v, "retention", err)
		return
	}
	op, err := controller.ExecuteBackupRetention(p.ctx, path, preview)
	slog.Info("panel retention result", "actor", "panel-owner:"+p.cfg.Owner, "operation_id", op.ID, "state", op.State)
	if err != nil {
		if op.ID != "" {
			v.CleanupAttempt = &panelCleanupAttempt{ID: op.ID, State: op.State, ObservedItem: op.ObservedItem, ObservedCompletion: op.ObservedCompletion}
		}
		p.fail(w, r, v, "retention", err)
		return
	}
	p.flash(r, "storage", "ds_completed", op.ID)
	p.redirect(w, r, "/storage?catalog="+url.QueryEscape(v.Catalog))
}

func setBackupFrequency(row map[string]json.RawMessage, form url.Values) error {
	delete(row, "at_utc")
	delete(row, "weekday")
	switch form.Get("frequency") {
	case "", "interval":
		return setPolicyDuration(row, "interval", "interval", form.Get("interval"), false)
	case "daily", "weekly":
		at := form.Get("at_utc")
		if t, err := time.Parse("15:04", at); err != nil || t.Format("15:04") != at {
			return panelError("at_utc", "Select the UTC time as HH:MM.")
		}
		setPolicy(row, "at_utc", at)
		interval := "24h"
		if form.Get("frequency") == "weekly" {
			d, err := strconv.Atoi(form.Get("weekday"))
			if err != nil || d < 0 || d > 6 {
				return panelError("weekday", "Select a weekday.")
			}
			setPolicy(row, "weekday", d)
			interval = "168h"
		}
		setPolicy(row, "interval", interval)
		return nil
	default:
		return panelError("frequency", "Choose daily, weekly or a custom interval.")
	}
}

// Both a language change and Apply use the original instant. Recomputing a
// relative age against the new clock could include a different archive.
func checkedRetentionPreview(r *http.Request, path, cutoff, count, digest string) (controller.BackupRetentionPreview, error) {
	var zero controller.BackupRetentionPreview
	var sel controller.BackupRetentionSelection
	if cutoff != "" {
		t, err := time.Parse(time.RFC3339Nano, cutoff)
		if err != nil {
			return zero, err
		}
		sel.OlderThan = t
	}
	if count != "" {
		n, err := strconv.Atoi(count)
		if err != nil || n < 0 {
			return zero, panelError("retention.count", "Select a nonnegative maximum count.")
		}
		sel.MaxArtifacts = &n
	}
	preview, err := controller.PreviewBackupRetention(r.Context(), path, sel)
	if err != nil {
		return zero, err
	}
	if digest != retentionDigest(preview) {
		return zero, panelError("retention.conflict", "The preview changed. Review a fresh preview and confirm again.")
	}
	return preview, nil
}
