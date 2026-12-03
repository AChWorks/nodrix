package controller

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/recovery"
)

const backupScheduleMember = "schedule.json"

// BackupScheduleAttempt binds a catalog operation to an independently
// configured schedule. It is published before the native backup starts.
// Older unscheduled catalog records do not contain this optional event.
type BackupScheduleAttempt struct {
	ID         string    `json:"id"`
	ScheduleID string    `json:"schedule_id"`
	At         time.Time `json:"at"`
}

// BackupSchedule is an explicit local fixed-delay schedule. Interval is
// measured after an attempt, not a wall-clock calendar or missed-run queue.
// A zero Timeout adds no deadline beyond Controller shutdown.
type BackupSchedule struct {
	ID, Catalog       string
	Interval, Timeout time.Duration
	Native            NativeDumpProfile
	HistoryScope      recovery.BackupHistoryScope
	References        []recovery.ExternalReference
	Paused            bool
	Deliveries        []BackupDeliverySelection
}

func (p BackupSchedule) Validate() error {
	if p.ID == "" || p.Catalog == "" || p.Interval <= 0 || p.Timeout < 0 {
		return errors.New("backup schedule needs an ID, catalog, positive interval and optional nonnegative timeout")
	}
	if !validDeliverySelections(p.Deliveries) {
		return errors.New("invalid backup delivery selections")
	}
	if !p.HistoryScope.Valid() {
		return errors.New("unsupported backup history scope")
	}
	return nil
}

// Initial delay is reconstructed from admitted attempts (not just successes).
// Manual backups do not postpone the schedule. A record without a terminal
// result may still represent a completed effect; don't replay it. A future
// timestamp after wall-clock regression cannot postpone a local schedule
// indefinitely. Subsequent waits use Go's monotonic duration timer.
func backupScheduleDelay(entries []BackupEntry, p BackupSchedule, now time.Time) (time.Duration, bool) {
	var last time.Time
	for _, e := range entries {
		if e.Schedule == nil || e.Schedule.ScheduleID != p.ID {
			continue
		}
		at := e.Schedule.At
		if e.Completion != nil && e.Completion.At.After(at) {
			at = e.Completion.At
		}
		if at.After(last) {
			last = at
		}
	}
	if last.IsZero() {
		return 0, false
	}
	if last.After(now) {
		return p.Interval, true
	}
	elapsed := now.Sub(last)
	if elapsed >= p.Interval {
		return 0, false
	}
	return p.Interval - elapsed, false
}

func backupScheduleWait(ctx context.Context, delay time.Duration) bool {
	if delay <= 0 {
		return ctx.Err() == nil
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return ctx.Err() == nil
	}
}

// RunBackupSchedule operates on the already loaded configuration/trust
// generation and Store. Delivery selections are recorded, but the independent
// configured delivery worker owns transfer. No deletion, automatic restoration or
// catch-up burst is implied. The Controller owns a single worker per
// configured schedule; schedules in independently managed processes are
// not a distributed singleton. A new invocation always has a new ID.
func (s *Store) RunBackupSchedule(ctx context.Context, p BackupSchedule, material recovery.Material) {
	s.RunBackupScheduleUntil(ctx, ctx, p, material)
}

// stop ends admission and waits without canceling an already admitted native
// attempt. ctx remains the service lifetime and cancels actual work on shutdown.
func (s *Store) RunBackupScheduleUntil(ctx, stop context.Context, p BackupSchedule, material recovery.Material) {
	material.References = p.References
	runBackupScheduleUntil(ctx, stop, p, func(ctx context.Context) (BackupEntry, error) {
		return s.createScheduledCatalogBackup(ctx, p.Catalog, p.ID, material, BackupOptions{Native: p.Native, HistoryScope: p.HistoryScope}, p.Deliveries...)
	})
}

func runBackupSchedule(ctx context.Context, p BackupSchedule, create func(context.Context) (BackupEntry, error)) {
	runBackupScheduleUntil(ctx, ctx, p, create)
}
func runBackupScheduleUntil(ctx, stop context.Context, p BackupSchedule, create func(context.Context) (BackupEntry, error)) {
	if p.Paused {
		return
	}
	if err := p.Validate(); err != nil {
		slog.Warn("backup schedule disabled", "error", err.Error())
		return
	}
	// Recover once, retrying unavailable catalog reads at the operator's
	// interval. Ordinary successive attempts need no catalog rescan.
	for ctx.Err() == nil && stop.Err() == nil {
		catalog, err := ListBackupCatalog(ctx, p.Catalog)
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			slog.WarnContext(ctx, "backup schedule catalog unavailable", append([]any{"schedule", p.ID}, diagnostic.Describe(err).Attrs()...)...)
			if !backupScheduleWait(stop, p.Interval) {
				return
			}
			continue
		}
		invalid := 0
		for _, entry := range catalog.Entries {
			if entry.ScheduleFailure != nil {
				invalid++
			}
		}
		if invalid != 0 {
			slog.WarnContext(ctx, "backup schedule history partially unavailable", "schedule", p.ID, "invalid_schedule_records", invalid)
		}
		delay, regressed := backupScheduleDelay(catalog.Entries, p, time.Now())
		if regressed {
			slog.WarnContext(ctx, "backup schedule clock regressed", "schedule", p.ID)
		}
		if !backupScheduleWait(stop, delay) {
			return
		}
		break
	}
	for ctx.Err() == nil && stop.Err() == nil {
		attemptCtx := ctx
		cancel := func() {}
		if p.Timeout > 0 {
			attemptCtx, cancel = context.WithTimeout(ctx, p.Timeout)
		}
		entry, err := create(attemptCtx)
		cancel()
		attrs := []any{"schedule", p.ID, "backup_id", entry.ID, "state", entry.State}
		if err != nil {
			slog.WarnContext(ctx, "scheduled backup attempt failed or uncertain", append(attrs, diagnostic.Describe(err).Attrs()...)...)
		} else {
			slog.InfoContext(ctx, "scheduled backup attempt completed", attrs...)
		}
		if !backupScheduleWait(stop, p.Interval) {
			return
		}
	}
}
