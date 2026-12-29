package controller

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/recovery"
)

func TestBackupScheduleDurableHistory(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	create := catalogFixture(t)
	p := BackupSchedule{ID: "nightly", Catalog: dir, Interval: time.Hour}
	entry, err := createCatalogBackupForSchedule(ctx, dir, p.ID, create)
	if err != nil || entry.Schedule == nil || entry.State != BackupCompleted ||
		entry.Schedule.ID != entry.ID || entry.Schedule.ScheduleID != p.ID || !entry.Schedule.At.Equal(entry.Start.CreatedAt) {
		t.Fatal("schedule admission", entry, err)
	}
	if f, err := os.Stat(filepath.Join(backupDirectory(dir, entry.ID), backupScheduleMember)); err != nil || f.Mode().Perm() != 0600 {
		t.Fatal("schedule record is not private", err)
	}
	manual, err := createCatalogBackup(ctx, dir, create)
	if err != nil || manual.Schedule != nil {
		t.Fatal("manual operation misattributed", err)
	}
	failed, err := createCatalogBackupForSchedule(ctx, dir, p.ID, func(context.Context, string) (recovery.ArchiveReceipt, error) {
		return recovery.ArchiveReceipt{}, errors.New("fixture failure")
	})
	if err == nil || failed.State != BackupFailed || failed.Schedule == nil {
		t.Fatal("failed scheduled attempt lost", err)
	}
	c := readCatalog(t, dir)
	if c.LastCompletedID != manual.ID {
		t.Fatal("failure advanced success")
	}
	now := failed.Completion.At.Add(10 * time.Minute)
	if delay, regressed := backupScheduleDelay(c.Entries, p, now); delay != 50*time.Minute || regressed {
		t.Fatal("restart cadence", delay, regressed)
	}
	other := p
	other.ID = "independent"
	if delay, regressed := backupScheduleDelay(c.Entries, other, now); delay != 0 || regressed {
		t.Fatal("other schedule postponed")
	}
	if delay, regressed := backupScheduleDelay(c.Entries, p, failed.Completion.At.Add(-time.Hour)); delay != p.Interval || !regressed {
		t.Fatal("clock regression could prevent progress", delay, regressed)
	}
	if delay, regressed := backupScheduleDelay(c.Entries, p, failed.Completion.At.Add(2*time.Hour)); delay != 0 || regressed {
		t.Fatal("overdue schedule did not become due")
	}
	// Simulate a process loss after durable admission but before result.
	id := diagnostic.NewRequestID()
	j, err := createRecoveryOperationJournal(backupDirectory(dir, id), id)
	if err != nil {
		t.Fatal(err)
	}
	attempt := BackupScheduleAttempt{ID: id, ScheduleID: p.ID, At: j.start.CreatedAt}
	if err := j.publish(backupScheduleMember, attempt); err != nil {
		t.Fatal(err)
	}
	j.root.Close()
	c = readCatalog(t, dir)
	incomplete := assertCatalogEntry(t, c, id)
	if incomplete.State != BackupOutcomeUnknown || incomplete.Schedule == nil {
		t.Fatal("uncertain admission disappeared")
	}
	if delay, regressed := backupScheduleDelay(c.Entries, p, attempt.At.Add(time.Minute)); delay != 59*time.Minute || regressed {
		t.Fatal("interrupted attempt replayed immediately", delay, regressed)
	}
	// Corrupt schedule metadata must not turn a verified terminal backup
	// into failed or erase its original success/download evidence.
	if err := os.WriteFile(filepath.Join(backupDirectory(dir, entry.ID), backupScheduleMember), []byte("invalid"), 0600); err != nil {
		t.Fatal(err)
	}
	c = readCatalog(t, dir)
	got := assertCatalogEntry(t, c, entry.ID)
	if got.Schedule != nil || got.ScheduleFailure == nil || got.State != BackupCompleted || got.Completion == nil {
		t.Fatal("independent backup completion erased by schedule error", got)
	}
	readDownload(t, ctx, dir, entry.ID)
}

func TestBackupScheduleWorker(t *testing.T) {
	dir := t.TempDir()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	p := BackupSchedule{ID: "retry", Catalog: filepath.Join(dir, "unavailable"), Interval: 25 * time.Millisecond, Timeout: 40 * time.Millisecond}
	started := make(chan time.Time, 2)
	finished := make(chan time.Time, 2)
	done := make(chan struct{})
	go func() {
		defer close(done)
		runBackupScheduleUntil(ctx, ctx, p, func(attemptCtx context.Context) (BackupEntry, error) {
			select {
			case started <- time.Now():
			case <-ctx.Done():
				return BackupEntry{}, ctx.Err()
			}
			<-attemptCtx.Done()
			select {
			case finished <- time.Now():
			case <-ctx.Done():
			}
			return BackupEntry{State: BackupFailed}, attemptCtx.Err()
		})
	}()
	defer func() { cancel(); <-done }()
	select {
	case <-started:
		t.Fatal("worker started without available catalog")
	case <-time.After(2 * p.Interval):
	}
	if err := os.Mkdir(p.Catalog, 0700); err != nil {
		t.Fatal(err)
	}
	wait := func(ch <-chan time.Time) time.Time {
		t.Helper()
		select {
		case at := <-ch:
			return at
		case <-ctx.Done():
			t.Fatal("schedule worker did not progress")
			return time.Time{}
		}
	}
	first := wait(started)
	end := wait(finished)
	next := wait(started)
	if end.Sub(first) < p.Timeout-5*time.Millisecond || next.Sub(end) < p.Interval-5*time.Millisecond {
		t.Fatal("attempt timeout or fixed-delay cadence was bypassed", end.Sub(first), next.Sub(end))
	}
	cancel()
}

// Publish the actual earlier schedule and later result between two event
// observations. A reader that observes the schedule first can incorrectly
// return a terminal operation without its already published attribution.
// No timing assumptions or shared test hooks are needed.
func TestBackupScheduleConcurrentPublication(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	p := BackupSchedule{ID: "concurrent", Catalog: dir, Interval: time.Hour}
	id := diagnostic.NewRequestID()
	j, err := createRecoveryOperationJournal(backupDirectory(dir, id), id)
	if err != nil {
		t.Fatal(err)
	}
	defer j.root.Close()
	attempt := BackupScheduleAttempt{ID: id, ScheduleID: p.ID, At: j.start.CreatedAt}
	create := catalogFixture(t)
	var completion BackupCompletion
	published := false
	observed := readBackupEntryRecords(id, func(name string, v any) (bool, error) {
		ok, err := readRecoveryOperationEvent(j.root, name, v)
		if err != nil {
			return ok, err
		}
		if name != recoveryOperationStart && !published {
			if ok {
				t.Fatal("fixture expected the first later event to be absent")
			}
			if err := j.publish(backupScheduleMember, attempt); err != nil {
				t.Fatal(err)
			}
			r, err := create(ctx, filepath.Join(backupDirectory(dir, id), backupArchive))
			if err != nil {
				t.Fatal(err)
			}
			a := artifactSummary(r)
			completion = BackupCompletion{ID: id, At: time.Now().UTC(), State: BackupCompleted, Artifact: &a}
			if err := j.publish(recoveryOperationResult, completion); err != nil {
				t.Fatal(err)
			}
			published = true
		}
		return ok, err
	})
	if !published || observed.State != BackupOutcomeUnknown || observed.Completion != nil ||
		observed.Schedule == nil || *observed.Schedule != attempt || observed.ScheduleFailure != nil ||
		observed.RecordFailure != nil {
		t.Fatalf("inconsistent observation across publication: %+v", observed)
	}
	// A subsequent ordinary catalog read must see both immutable events.
	c := readCatalog(t, dir)
	terminal := assertCatalogEntry(t, c, id)
	if terminal.State != BackupCompleted || terminal.Completion == nil ||
		terminal.Schedule == nil || *terminal.Schedule != attempt ||
		terminal.ScheduleFailure != nil || terminal.RecordFailure != nil || c.LastCompletedID != id {
		t.Fatalf("terminal schedule attribution lost: %+v", terminal)
	}
	if delay, regressed := backupScheduleDelay(c.Entries, p, completion.At.Add(10*time.Minute)); delay != 50*time.Minute || regressed {
		t.Fatal("completed schedule restart cadence", delay, regressed)
	}
	readDownload(t, ctx, dir, id)
}

// Independently admitted schedule history must survive either an unreadable
// terminal event or a decoded event that fails completion validation.
func TestBackupScheduleCorruptCompletion(t *testing.T) {
	for _, tc := range []struct {
		name, result string
	}{
		{"unreadable", "invalid"},
		{"invalid", `{"id":"different","at":"2026-01-01T00:00:00Z","state":"completed"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			dir := t.TempDir()
			p := BackupSchedule{ID: "nightly", Catalog: dir, Interval: time.Hour}
			entry, err := createCatalogBackupForSchedule(ctx, dir, p.ID, catalogFixture(t))
			if err != nil || entry.Schedule == nil || entry.Completion == nil {
				t.Fatal("scheduled fixture publication", err)
			}
			if err := os.WriteFile(filepath.Join(backupDirectory(dir, entry.ID), recoveryOperationResult), []byte(tc.result), 0600); err != nil {
				t.Fatal(err)
			}
			c := readCatalog(t, dir)
			got := assertCatalogEntry(t, c, entry.ID)
			if got.State != BackupRecordInvalid || got.Completion != nil || got.RecordFailure == nil ||
				got.Schedule == nil || *got.Schedule != *entry.Schedule || got.ScheduleFailure != nil ||
				got.ArtifactState != BackupArtifactPresent || got.ObservedBytes == nil || c.LastCompletedID != "" {
				t.Fatalf("corrupt result erased independent evidence: %+v", got)
			}
			if delay, regressed := backupScheduleDelay(c.Entries, p, entry.Schedule.At.Add(time.Minute)); delay != 59*time.Minute || regressed {
				t.Fatal("admitted schedule restart cadence lost", delay, regressed)
			}
			readDownload(t, ctx, dir, entry.ID)
		})
	}
}

// Publish the real immutable events just after each selected observation.
// In particular, publishing after a missing schedule read used to let the
// later plan read manufacture a false invalid-plan diagnosis.
func TestBackupScheduleDeliveryPlanConcurrentPublication(t *testing.T) {
	for _, tc := range []struct {
		after                  string
		wantSchedule, wantPlan bool
	}{
		{recoveryOperationResult, true, true},
		{backupDeliveryPlanMember, true, false},
		{backupScheduleMember, false, false},
	} {
		t.Run(tc.after, func(t *testing.T) {
			ctx := context.Background()
			dir := t.TempDir()
			id := diagnostic.NewRequestID()
			j, err := createRecoveryOperationJournal(backupDirectory(dir, id), id)
			if err != nil {
				t.Fatal(err)
			}
			defer j.root.Close()
			schedule := BackupScheduleAttempt{ID: id, ScheduleID: "nightly", At: j.start.CreatedAt}
			plan := BackupScheduleDeliveryPlan{BackupID: id, ScheduleID: schedule.ScheduleID,
				Selections: []BackupDeliverySelection{{ID: "route", Destination: TelegramDestinationEvidence{Server: "https://fixture.invalid", ChatID: "-1"}}}}
			published := false
			observed := readBackupEntryRecords(id, func(name string, v any) (bool, error) {
				ok, err := readRecoveryOperationEvent(j.root, name, v)
				if err != nil || name != tc.after {
					return ok, err
				}
				if ok || published {
					t.Fatal("fixture expected a missing event before publication")
				}
				if err := j.publish(backupScheduleMember, schedule); err != nil {
					t.Fatal(err)
				}
				if err := j.publish(backupDeliveryPlanMember, plan); err != nil {
					t.Fatal(err)
				}
				r, err := catalogFixture(t)(ctx, filepath.Join(backupDirectory(dir, id), backupArchive))
				if err != nil {
					t.Fatal(err)
				}
				artifact := artifactSummary(r)
				if err := j.publish(recoveryOperationResult, BackupCompletion{ID: id, At: time.Now().UTC(), State: BackupCompleted, Artifact: &artifact}); err != nil {
					t.Fatal(err)
				}
				published = true
				return ok, err
			})
			if !published || observed.State != BackupOutcomeUnknown || observed.Completion != nil ||
				observed.ScheduleFailure != nil || observed.DeliveryPlanFailure != nil || observed.RecordFailure != nil ||
				(observed.Schedule != nil) != tc.wantSchedule || (observed.DeliveryPlan != nil) != tc.wantPlan {
				t.Fatalf("inconsistent observation across publication: %+v", observed)
			}
			if observed.Schedule != nil && *observed.Schedule != schedule || observed.DeliveryPlan != nil && !reflect.DeepEqual(*observed.DeliveryPlan, plan) {
				t.Fatal("observed immutable attribution differs")
			}
			terminal := assertCatalogEntry(t, readCatalog(t, dir), id)
			if terminal.State != BackupCompleted || terminal.Completion == nil || terminal.Schedule == nil || *terminal.Schedule != schedule ||
				terminal.DeliveryPlan == nil || !reflect.DeepEqual(*terminal.DeliveryPlan, plan) ||
				terminal.RecordFailure != nil || terminal.ScheduleFailure != nil || terminal.DeliveryPlanFailure != nil {
				t.Fatalf("terminal attribution not retained: %+v", terminal)
			}
		})
	}
}

func TestBackupScheduleDeliveryPlanInvalidEvidence(t *testing.T) {
	for _, tc := range []string{"corrupt plan", "wrong backup", "wrong schedule", "missing schedule", "corrupt schedule", "legacy absent plan"} {
		t.Run(tc, func(t *testing.T) {
			ctx := context.Background()
			dir := t.TempDir()
			s := BackupDeliverySelection{ID: "route", Destination: TelegramDestinationEvidence{Server: "https://fixture.invalid", ChatID: "-1"}}
			b, err := createCatalogBackupForSchedule(ctx, dir, "nightly", catalogFixture(t), s)
			if err != nil {
				t.Fatal(err)
			}
			base := backupDirectory(dir, b.ID)
			path := filepath.Join(base, backupDeliveryPlanMember)
			plan := *b.DeliveryPlan
			switch tc {
			case "corrupt plan":
				err = os.WriteFile(path, []byte("invalid"), 0600)
			case "wrong backup", "wrong schedule":
				if tc == "wrong backup" {
					plan.BackupID = diagnostic.NewRequestID()
				} else {
					plan.ScheduleID = "other"
				}
				raw, encodeErr := json.Marshal(plan)
				if encodeErr != nil {
					t.Fatal(encodeErr)
				}
				err = os.WriteFile(path, raw, 0600)
			case "missing schedule":
				err = os.Remove(filepath.Join(base, backupScheduleMember))
			case "corrupt schedule":
				err = os.WriteFile(filepath.Join(base, backupScheduleMember), []byte("invalid"), 0600)
			case "legacy absent plan":
				err = os.Remove(path)
			}
			if err != nil {
				t.Fatal(err)
			}
			got := assertCatalogEntry(t, readCatalog(t, dir), b.ID)
			scheduleValid := tc != "missing schedule" && tc != "corrupt schedule"
			if got.State != BackupCompleted || !reflect.DeepEqual(got.Completion, b.Completion) ||
				got.RecordFailure != nil || (got.Schedule != nil) != scheduleValid ||
				(got.ScheduleFailure != nil) != (tc == "corrupt schedule") ||
				got.DeliveryPlan != nil || (got.DeliveryPlanFailure != nil) != (tc != "legacy absent plan") {
				t.Fatalf("independent evidence incorrectly classified: %+v", got)
			}
		})
	}
}

func TestCalendarBackupSlots(t *testing.T) {
	monday := time.Monday
	now := time.Date(2026, 12, 28, 5, 30, 0, 0, time.FixedZone("local", 12600))
	p := BackupSchedule{ID: "test", Catalog: "local", Interval: 24 * time.Hour, AtUTC: "03:00"}
	if p.Validate() != nil || p.nextDelay(now) != time.Hour || p.nextDelay(now.Add(time.Hour)) != 24*time.Hour || p.nextDelay(now.Add(2*time.Hour)) != 23*time.Hour {
		t.Fatal("daily UTC boundary")
	}
	p.Weekday = &monday
	if p.Validate() == nil {
		t.Fatal("inconsistent weekly interval")
	}
	p.Interval = 7 * 24 * time.Hour
	if p.Validate() != nil || p.nextDelay(now) != time.Hour || p.nextDelay(now.Add(2*time.Hour)) != 167*time.Hour {
		t.Fatal("weekly rollover")
	}
	entries := []BackupEntry{{Schedule: &BackupScheduleAttempt{ScheduleID: p.ID, At: now.Add(time.Hour)}}}
	if d, regressed := backupScheduleDelay(entries, p, now); !regressed || d != 169*time.Hour {
		t.Fatal("duplicate slot after clock regression", d)
	}
	slot := now.Add(time.Hour)
	if d, _ := scheduleDelayForSlot(entries, p, slot.Add(time.Second), slot); d == 0 {
		t.Fatal("replayed admission during recovery")
	}
	if d, _ := scheduleDelayForSlot(nil, p, slot.Add(time.Second), slot); d != 0 {
		t.Fatal("skipped recovered slot", d)
	}
	if d, _ := scheduleDelayForSlot(nil, p, slot.Add(8*24*time.Hour), slot); d != 6*24*time.Hour {
		t.Fatal("replayed expired slot", d)
	}
	entries[0].Schedule.At = now.Add(-40 * 24 * time.Hour)
	if !p.NextScheduledTime(entries, now).Equal(now.Add(time.Hour)) {
		t.Fatal("unexpected catch-up")
	}
	for _, bad := range []string{"", "3:00", "24:00", "12:60", "12:30:01"} {
		p.AtUTC = bad
		if p.Validate() == nil {
			t.Fatal("bad schedule accepted", bad)
		}
	}
}
