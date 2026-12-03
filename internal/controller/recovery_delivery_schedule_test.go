package controller

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/recovery"
)

func TestConfiguredBackupDeliverySweep(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	create := catalogFixture(t)
	var calls atomic.Int64
	var mode atomic.Int32
	var selected BackupEntry
	var current atomic.Pointer[BackupEntry]
	var caption atomic.Pointer[string]
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		b := current.Load()
		a := b.Completion.Artifact
		var text string
		if err := telegramFixtureRead(r, b.ID, a.Bytes, a.SHA256, "-100123", "", &text); err != nil {
			t.Error(err)
			w.WriteHeader(400)
			return
		}
		caption.Store(&text)
		switch mode.Load() {
		case 0:
			w.WriteHeader(429)
			io.WriteString(w, `{"ok":false,"error_code":429,"parameters":{"retry_after":1},"description":"fixture-secret-response"}`)
		case 1:
			telegramFixtureAck(w, 17, a.Bytes, -100123)
		case 2:
			w.WriteHeader(502)
			io.WriteString(w, `{"ok":false,"error_code":502}`)
		case 3:
			w.WriteHeader(413)
			io.WriteString(w, `{"ok":false,"error_code":413}`)
		}
	}))
	defer server.Close()
	p := BackupDeliveryPolicy{ID: "telegram-v1", ScheduleID: "nightly", Catalog: dir, CheckInterval: time.Millisecond, RetryInterval: time.Millisecond,
		Destination: TelegramBackupDestination{BaseURL: server.URL, BotToken: "123:fixture-secret-token", ChatID: "-100123", CaptionLanguage: "fa"}}
	selection, err := p.Selection()
	if err != nil {
		t.Fatal(err)
	}
	makeBackup := func(schedule string, selections ...BackupDeliverySelection) BackupEntry {
		t.Helper()
		b, err := createCatalogBackupForSchedule(ctx, dir, schedule, create, selections...)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	manual := makeBackup("")
	old := makeBackup(p.ScheduleID)
	other := makeBackup("other-schedule", selection)
	replaced := selection
	replaced.ID = "older-generation"
	previous := makeBackup(p.ScheduleID, replaced)
	selected = makeBackup(p.ScheduleID, selection)
	selectedCopy := selected
	current.Store(&selectedCopy)
	if selected.DeliveryPlan == nil || !sameBackupDeliverySelection(selected.DeliveryPlan.Selections[0], selection) {
		t.Fatal("selection not retained")
	}
	plan, err := os.ReadFile(filepath.Join(backupDirectory(dir, selected.ID), backupDeliveryPlanMember))
	if err != nil || strings.Contains(string(plan), "fixture-secret") {
		t.Fatal("unsafe delivery plan", err)
	}
	sweep := func(policy BackupDeliveryPolicy) {
		t.Helper()
		s, err := policy.Selection()
		if err != nil {
			t.Fatal(err)
		}
		if err := sweepScheduledBackupDelivery(ctx, policy, s, server.Client()); err != nil {
			t.Fatal(err)
		}
	}
	attempts := func(b BackupEntry) BackupDeliveries {
		t.Helper()
		h, err := ListBackupDeliveries(ctx, dir, b.ID)
		if err != nil {
			t.Fatal(err)
		}
		return h
	}
	sweep(p)
	h := attempts(selected)
	if calls.Load() != 1 || len(h.Attempts) != 1 || h.Attempts[0].State != DeliveryRejected || h.Attempts[0].Selection == nil ||
		h.Attempts[0].Completion.RetryAfter == nil || *h.Attempts[0].Completion.RetryAfter != 1 {
		t.Fatal("rate limited receipt not durable")
	}
	firstCaption := *caption.Load()
	artifact := selected.Completion.Artifact
	for _, part := range []string{"پشتیبان NODRIX", "کامل؛ همراه با تاریخچه خام پایش", selected.ID, fmt.Sprint(artifact.Bytes), artifact.SnapshotAt.UTC().Format("2006-01-02 15:04:05 UTC")} {
		if !strings.Contains(firstCaption, part) {
			t.Fatalf("missing Persian full metadata %q", part)
		}
	}
	if h.Attempts[0].Intent.CaptionLanguage != "fa" {
		t.Fatal("first intent locale")
	}
	p.Destination.CaptionLanguage = "en"
	mode.Store(1)
	sweep(p)
	if calls.Load() != 1 {
		t.Fatal("provider retry-after ignored on fresh sweep")
	}
	if d := time.Until(h.Attempts[0].Completion.At.Add(time.Second)); d > 0 {
		time.Sleep(d)
	}
	sweep(p)
	h = attempts(selected)
	if *caption.Load() != firstCaption || h.Attempts[0].Intent.CaptionLanguage != "fa" || h.Attempts[0].Intent.Artifact != *artifact {
		t.Fatal("ordinary automatic retry changed immutable caption/archive")
	}
	if calls.Load() != 2 || len(h.Attempts) != 2 || h.LastDeliveredID == "" {
		t.Fatal("definitive rejection not retried")
	}
	sweep(p)
	if calls.Load() != 2 {
		t.Fatal("acknowledged delivery replayed")
	}
	for _, b := range []BackupEntry{manual, old, other, previous} {
		if len(attempts(b).Attempts) != 0 {
			t.Fatal("unselected backup sent")
		}
	}
	readDownload(t, ctx, dir, selected.ID)
	// Optional attribution damage cannot erase an independent valid receipt.
	ack := h.Attempts[0]
	if err := os.WriteFile(filepath.Join(backupDirectory(dir, selected.ID), deliveryPrefix+ack.ID, deliverySelectionMember), []byte("bad"), 0600); err != nil {
		t.Fatal(err)
	}
	h = attempts(selected)
	if h.Attempts[0].SelectionFailure == nil || h.Attempts[0].State != DeliveryDelivered || h.LastDeliveredID != ack.ID {
		t.Fatal("valid acknowledgement erased")
	}
	overview, err := InspectBackupCatalog(ctx, dir)
	if err != nil || !overview.PartialDeliveryObservation {
		t.Fatal("partial delivery evidence lost", err)
	}
	if err := os.WriteFile(filepath.Join(backupDirectory(dir, selected.ID), backupDeliveryPlanMember), []byte("bad"), 0600); err != nil {
		t.Fatal(err)
	}
	b := assertCatalogEntry(t, readCatalog(t, dir), selected.ID)
	if b.State != BackupCompleted || b.Schedule == nil || b.DeliveryPlanFailure == nil {
		t.Fatal("valid backup or schedule erased")
	}
	// Unknown outcome and a definitive non-rate-limited provider rejection
	// are not automatically replayed. Explicit resend remains supported.
	mode.Store(2)
	// New compact backup adopts the changed language. No remote effects
	// are implied beyond this local provider fixture.
	selected, err = createCatalogBackupForSchedule(ctx, dir, p.ScheduleID, catalogFixture(t, true), selection)
	if err != nil {
		t.Fatal(err)
	}
	next := selected
	current.Store(&next)
	sweep(p)
	sweep(p)
	compactArtifact := selected.Completion.Artifact
	for _, part := range []string{"NODRIX backup", "Database without raw telemetry history", selected.ID, fmt.Sprint(compactArtifact.Bytes), compactArtifact.SnapshotAt.UTC().Format("2006-01-02 15:04:05 UTC")} {
		if !strings.Contains(*caption.Load(), part) {
			t.Fatalf("new compact locale metadata %q", part)
		}
	}
	if attempts(selected).Attempts[0].Intent.CaptionLanguage != "en" {
		t.Fatal("new backup did not use current language")
	}
	if calls.Load() != 3 || attempts(selected).Attempts[0].State != DeliveryOutcomeUnknown {
		t.Fatal("uncertain send replayed")
	}
	mode.Store(3)
	selected = makeBackup(p.ScheduleID, selection)
	last := selected
	current.Store(&last)
	sweep(p)
	sweep(p)
	if calls.Load() != 4 || attempts(selected).Attempts[0].Completion.ErrorCode != 413 {
		t.Fatal("permanent rejection replayed")
	}
	// New destination cannot silently claim a previous plan.
	changed := p
	changed.Destination.ChatID = "-100124"
	sweep(changed)
	if calls.Load() != 4 {
		t.Fatal("changed destination sent old backup")
	}
	// An older intent has no caption_language. Its effective locale is
	// English, not whatever language was selected after the rejection.
	p.Destination.CaptionLanguage = ""
	selected = makeBackup(p.ScheduleID, selection)
	legacy := selected
	current.Store(&legacy)
	mode.Store(0)
	sweep(p)
	h = attempts(selected)
	if len(h.Attempts) != 1 || h.Attempts[0].Intent.CaptionLanguage != "" {
		t.Fatal("legacy locale intent")
	}
	legacyCaption := *caption.Load()
	if !strings.Contains(legacyCaption, "NODRIX backup") {
		t.Fatal("legacy default not English")
	}
	p.Destination.CaptionLanguage = "fa"
	mode.Store(1)
	if d := time.Until(h.Attempts[0].Completion.At.Add(time.Second)); d > 0 {
		time.Sleep(d)
	}
	sweep(p)
	h = attempts(selected)
	if calls.Load() != 6 || len(h.Attempts) != 2 || h.LastDeliveredID == "" || *caption.Load() != legacyCaption || h.Attempts[0].Intent.CaptionLanguage != "" {
		t.Fatal("legacy ordinary retry changed locale")
	}
}

func TestScheduledDeliveryRetryEvidence(t *testing.T) {
	now := time.Now()
	p := BackupDeliverySelection{ID: "one", Destination: TelegramDestinationEvidence{Server: "https://fixture.invalid", ChatID: "-1"}}
	a := BackupArtifact{}
	retryAfter := int64(60)
	attempt := BackupDeliveryEntry{Selection: &p, State: DeliveryRejected, Completion: &BackupDeliveryCompletion{State: DeliveryRejected, ErrorCode: 429, At: now, RetryAfter: &retryAfter}}
	check := func(name string, entries []BackupDeliveryEntry, retry time.Duration, at time.Time, due, throttle bool) {
		t.Helper()
		d, b := scheduledDeliveryDue(entries, p, a, retry, at)
		if d != due || b != throttle {
			t.Fatal(name, d, b)
		}
	}
	check("initial", nil, 0, now, true, false)
	check("provider delay", []BackupDeliveryEntry{attempt}, time.Second, now.Add(59*time.Second), false, true)
	check("clock regression", []BackupDeliveryEntry{attempt}, time.Second, now.Add(-time.Second), false, true)
	check("retry disabled", []BackupDeliveryEntry{attempt}, 0, now.Add(time.Minute), false, false)
	check("retry due", []BackupDeliveryEntry{attempt}, time.Second, now.Add(time.Minute), true, false)
	unknown := BackupDeliveryEntry{Selection: &p, State: DeliveryOutcomeUnknown}
	check("unknown prevails", []BackupDeliveryEntry{attempt, unknown}, time.Second, now.Add(time.Hour), false, false)
	notStarted := BackupDeliveryEntry{Selection: &p, State: DeliveryNotStarted, Completion: &BackupDeliveryCompletion{State: DeliveryNotStarted, At: now}}
	check("not started", []BackupDeliveryEntry{notStarted}, time.Second, now.Add(time.Minute), true, false)
	manual := BackupDeliveryEntry{State: DeliveryDelivered, Intent: &BackupDeliveryIntent{Artifact: a, Destination: p.Destination}}
	check("manual acknowledged", []BackupDeliveryEntry{manual}, time.Second, now, false, false)
	other := p
	other.ID = "other"
	other.Destination.ChatID = "-2"
	check("other destination", []BackupDeliveryEntry{{Selection: &other, State: DeliveryOutcomeUnknown}}, time.Second, now, true, false)
	invalid := BackupDeliveryEntry{State: DeliveryRecordInvalid}
	check("invalid", []BackupDeliveryEntry{invalid}, time.Second, now, false, false)
	// An independently selected generation may have the same safe
	// destination summary (e.g. different trusted proxy paths). Its
	// completion and uncertainty do not belong to this generation.
	alias := p
	alias.ID = "separate-route"
	intent := &BackupDeliveryIntent{Artifact: a, Destination: p.Destination}
	for _, state := range []string{DeliveryDelivered, DeliveryOutcomeUnknown, DeliveryRejected, DeliveryRecordInvalid, DeliveryPreparing} {
		entry := BackupDeliveryEntry{Selection: &alias, Intent: intent, State: state}
		if state == DeliveryRejected {
			entry.Completion = &BackupDeliveryCompletion{State: state, ErrorCode: 413, At: now}
		}
		check("other generation "+state, []BackupDeliveryEntry{entry}, time.Second, now, true, false)
	}
	limitedAlias := attempt
	limitedAlias.Selection, limitedAlias.Intent = &alias, intent
	check("provider delay separate from other generation", []BackupDeliveryEntry{limitedAlias}, 0, now, false, true)
	check("expired provider delay is not a retry of other generation", []BackupDeliveryEntry{limitedAlias}, 0, now.Add(time.Minute), true, false)
	check("unattributed preparation", []BackupDeliveryEntry{{State: DeliveryPreparing}}, time.Second, now, false, false)
	badAttribution := BackupDeliveryEntry{State: DeliveryDelivered, Intent: intent, SelectionFailure: &BackupFailure{Class: "validation"}}
	check("invalid selection attribution", []BackupDeliveryEntry{badAttribution}, time.Second, now, false, false)

}

func TestConfiguredDeliveryAdmissionChangedPlan(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	var calls atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls.Add(1); w.WriteHeader(500) }))
	defer server.Close()
	d := TelegramBackupDestination{BaseURL: server.URL, BotToken: "1:fixture-secret", ChatID: "-1"}
	p := BackupDeliveryPolicy{ID: "one", ScheduleID: "nightly", Catalog: dir, CheckInterval: time.Second, Destination: d}
	s, err := p.Selection()
	if err != nil {
		t.Fatal(err)
	}
	b, err := createCatalogBackupForSchedule(ctx, dir, p.ScheduleID, catalogFixture(t), s)
	if err != nil {
		t.Fatal(err)
	}
	wrong := *b.Completion.Artifact
	wrong.SHA256 = strings.Repeat("a", 64)
	a, err := deliverCatalogBackup(ctx, dir, b.ID, d, server.Client(), &configuredDeliveryAdmission{Selection: s, ScheduleID: p.ScheduleID, Artifact: wrong})
	if err == nil || a.State != DeliveryNotStarted || a.Selection == nil || calls.Load() != 0 {
		t.Fatal("changed generation sent", err)
	}
	raw, err := json.Marshal(a)
	if err != nil || strings.Contains(string(raw), "fixture-secret") {
		t.Fatal("credential leaked", err)
	}
	f, _, _, err := OpenCatalogBackup(ctx, dir, b.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := recovery.VerifyArchiveFile(ctx, f); err != nil {
		t.Fatal(err)
	}
}

// Exercise two actual configured proxy routes with identical safe evidence.
// Each sweep reopens the catalog and immutable attempt records; a fresh
// policy/selection after the first outcome represents a restarted worker.
func TestConfiguredDeliveryIndependentGenerations(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
		state  string
	}{
		{"acknowledged", 200, DeliveryDelivered},
		{"uncertain", 502, DeliveryOutcomeUnknown},
		{"rejected", 413, DeliveryRejected},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			dir := t.TempDir()
			var current atomic.Pointer[BackupEntry]
			var callsA, callsB atomic.Int64
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				b := current.Load()
				a := b.Completion.Artifact
				if err := telegramFixtureRead(r, b.ID, a.Bytes, a.SHA256, "-100123", ""); err != nil {
					t.Error(err)
					w.WriteHeader(400)
					return
				}
				switch r.URL.Path {
				case "/route-a/bot123:fixture-token/sendDocument":
					callsA.Add(1)
					if tc.status != 200 {
						w.WriteHeader(tc.status)
						json.NewEncoder(w).Encode(map[string]any{"ok": false, "error_code": tc.status})
						return
					}
					telegramFixtureAck(w, 17, a.Bytes, -100123)
				case "/route-b/bot123:fixture-token/sendDocument":
					callsB.Add(1)
					telegramFixtureAck(w, 18, a.Bytes, -100123)
				default:
					t.Error("wrong independently selected proxy route")
					w.WriteHeader(400)
				}
			}))
			defer server.Close()

			p := BackupDeliveryPolicy{ID: "generation-a", ScheduleID: "nightly", Catalog: dir,
				CheckInterval: time.Second, RetryInterval: time.Nanosecond,
				Destination: TelegramBackupDestination{BaseURL: server.URL + "/route-a", BotToken: "123:fixture-token", ChatID: "-100123"}}
			q := p
			q.ID, q.Destination.BaseURL = "generation-b", server.URL+"/route-b"
			selA, err := p.Selection()
			if err != nil {
				t.Fatal(err)
			}
			selB, err := q.Selection()
			if err != nil {
				t.Fatal(err)
			}
			if !sameTelegramDestination(selA.Destination, selB.Destination) || sameBackupDeliverySelection(selA, selB) {
				t.Fatal("fixture must use equal safe summaries but different selection IDs")
			}
			b, err := createCatalogBackupForSchedule(ctx, dir, p.ScheduleID, catalogFixture(t), selA, selB)
			if err != nil {
				t.Fatal(err)
			}
			current.Store(&b)
			sweep := func(policy BackupDeliveryPolicy) {
				t.Helper()
				selection, err := policy.Selection()
				if err != nil {
					t.Fatal(err)
				}
				if err := sweepScheduledBackupDelivery(ctx, policy, selection, server.Client()); err != nil {
					t.Fatal(err)
				}
			}
			sweep(p)
			// A's outcome must not stand in for B's planned delivery.
			sweep(q)
			// No in-memory success latch: re-read persisted history on
			// each policy invocation, including after both have run.
			sweep(p)
			sweep(q)
			history, err := ListBackupDeliveries(ctx, dir, b.ID)
			if err != nil {
				t.Fatal(err)
			}
			if callsA.Load() != 1 || callsB.Load() != 1 || len(history.Attempts) != 2 {
				t.Fatalf("independent delivery suppressed or replayed: calls A=%d B=%d attempts=%d", callsA.Load(), callsB.Load(), len(history.Attempts))
			}
			want := map[string]string{selA.ID: tc.state, selB.ID: DeliveryDelivered}
			for _, entry := range history.Attempts {
				if entry.Selection == nil || entry.SelectionFailure != nil || entry.State != want[entry.Selection.ID] ||
					entry.Intent == nil || entry.Intent.Artifact != *b.Completion.Artifact {
					t.Fatal("independent persisted outcome not bound to selection")
				}
				delete(want, entry.Selection.ID)
			}
			if len(want) != 0 {
				t.Fatal("missing generation outcome")
			}
		})
	}
}
