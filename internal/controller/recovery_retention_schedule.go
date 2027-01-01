package controller

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"time"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// BackupRetentionPolicy is opt-in authorization for recurring cleanup
// of the selected catalog. Age and count are independent optional
// operator choices. Explicit zero may select every completed archive.
type BackupRetentionPolicy struct {
	ID, Catalog            string
	SweepInterval, Timeout time.Duration
	MaxAge                 *time.Duration
	MaxArtifacts           *int
	Paused                 bool
}

func (p BackupRetentionPolicy) Validate() error {
	if p.ID == "" || p.Catalog == "" || p.SweepInterval <= 0 || p.Timeout < 0 ||
		(p.MaxAge == nil && p.MaxArtifacts == nil) ||
		(p.MaxAge != nil && *p.MaxAge < 0) || (p.MaxArtifacts != nil && *p.MaxArtifacts < 0) {
		return errors.New("backup retention needs an ID, catalog, positive sweep interval, optional nonnegative timeout and explicit nonnegative age and/or count")
	}
	return nil
}

func sweepBackupRetention(ctx context.Context, p BackupRetentionPolicy) (BackupRetentionOperation, error) {
	if err := p.Validate(); err != nil {
		return BackupRetentionOperation{}, err
	}
	if err := ctx.Err(); err != nil {
		return BackupRetentionOperation{}, err
	}
	root, err := os.OpenRoot(p.Catalog)
	if err != nil {
		return BackupRetentionOperation{}, diagnostic.Wrap("recovery.retention.open_catalog", err)
	}
	defer root.Close()
	return sweepBackupRetentionAt(ctx, root, p)
}

func sweepBackupRetentionAt(ctx context.Context, root *os.Root, p BackupRetentionPolicy) (BackupRetentionOperation, error) {
	selection := BackupRetentionSelection{MaxArtifacts: p.MaxArtifacts}
	if p.MaxAge != nil {
		selection.OlderThan = time.Now().UTC().Add(-*p.MaxAge)
	}
	preview, err := previewBackupRetentionAt(ctx, root, selection)
	if err != nil {
		return BackupRetentionOperation{}, err
	}
	return executeBackupRetentionAt(ctx, root, preview, p.ID)
}

// An empty sweep has no operation journal. Keep one replaceable timer per
// policy in its selected catalog, separate from immutable deletion evidence.
// A crash between admission and completion must not trigger an early retry.
const (
	retentionClockPrefix = ".nodrix-retention-"
	retentionPending     = "pending"
	retentionFinished    = "finished"
)

type retentionClock struct {
	ID     string    `json:"id"`
	Policy string    `json:"policy"`
	At     time.Time `json:"at"`
	State  string    `json:"state"`
}

func (p BackupRetentionPolicy) clockName() string {
	return retentionClockPrefix + protocol.Digest([]byte(p.ID))
}

func (p BackupRetentionPolicy) clockPolicy() string {
	// Timeout and pause affect execution, not selection or cadence.
	raw, _ := json.Marshal(struct {
		Interval time.Duration  `json:"sweep_interval"`
		Count    *int           `json:"max_artifacts"`
		Age      *time.Duration `json:"max_age"`
	}{p.SweepInterval, p.MaxArtifacts, p.MaxAge})
	return protocol.Digest(raw)
}

func saveRetentionClock(root *os.Root, name string, clock retentionClock) error {
	tmp := recoveryEventStagingPrefix + diagnostic.NewRequestID() + recoveryEventStagingSuffix
	f, err := root.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer root.Remove(tmp)
	if err = json.NewEncoder(f).Encode(clock); err != nil {
		return errors.Join(err, f.Close())
	}
	if err = errors.Join(f.Sync(), f.Close()); err != nil {
		return err
	}
	if err = root.Rename(tmp, name); err != nil {
		return err
	}
	dir, err := root.Open(".")
	if err != nil {
		return err
	}
	return errors.Join(dir.Sync(), dir.Close())
}

// Recover the remaining wall-clock delay once. All subsequent delays use a
// monotonic timer, even if the system clock has regressed. A changed mounted
// catalog must honor its own retained timer before any cleanup.
func scheduledRetention(ctx context.Context, p BackupRetentionPolicy, previous *retentionClock) (BackupRetentionOperation, time.Duration, error) {
	var op BackupRetentionOperation
	root, err := os.OpenRoot(p.Catalog)
	if err != nil {
		return op, p.SweepInterval, diagnostic.Wrap("recovery.retention.open_catalog", err)
	}
	defer root.Close()
	name, policy := p.clockName(), p.clockPolicy()
	var clock retentionClock
	found, err := readRecoveryOperationEvent(root, name, &clock)
	if err == nil && found && (clock.ID != p.ID || clock.At.IsZero() || !protocol.ValidDigest(clock.Policy) || (clock.State != retentionPending && clock.State != retentionFinished)) {
		err = operationInvalid()
	}
	if err != nil {
		return op, p.SweepInterval, diagnostic.Wrap("recovery.retention.read_clock", err)
	}
	if found && clock.Policy == policy && clock != *previous {
		*previous = clock
		elapsed := time.Since(clock.At)
		if clock.State == retentionPending || elapsed < 0 {
			slog.WarnContext(ctx, "backup retention waiting after interrupted sweep or clock regression", "policy", p.ID, "state", clock.State)
			return op, p.SweepInterval, nil
		}
		if elapsed < p.SweepInterval {
			return op, p.SweepInterval - elapsed, nil
		}
	}
	if err = ctx.Err(); err != nil {
		return op, p.SweepInterval, err
	}
	clock = retentionClock{ID: p.ID, Policy: policy, At: time.Now().UTC(), State: retentionPending}
	if err = saveRetentionClock(root, name, clock); err != nil {
		return op, p.SweepInterval, diagnostic.Wrap("recovery.retention.admit_clock", err)
	}
	op, err = sweepBackupRetentionAt(ctx, root, p)
	clock.At, clock.State = time.Now().UTC(), retentionFinished
	if e := saveRetentionClock(root, name, clock); e != nil {
		return op, p.SweepInterval, errors.Join(err, diagnostic.Wrap("recovery.retention.finish_clock", e))
	}
	*previous = clock
	return op, p.SweepInterval, err
}

// RunBackupRetention schedules a fresh selection only when due. Never
// replay a previous cleanup intent. Failures do not prevent management.
func RunBackupRetention(ctx context.Context, p BackupRetentionPolicy) {
	new(RetentionWorkers).runBackupRetention(ctx, p)
}

func (w *RetentionWorkers) runBackupRetention(ctx context.Context, p BackupRetentionPolicy) {
	if p.Paused {
		return
	}
	if err := p.Validate(); err != nil {
		slog.Warn("backup retention disabled", "error", err.Error())
		return
	}
	var previous retentionClock
	for ctx.Err() == nil {
		w.admission.RLock()
		if ctx.Err() != nil {
			w.admission.RUnlock()
			return
		}
		sweepCtx := ctx
		cancel := func() {}
		if p.Timeout > 0 {
			sweepCtx, cancel = context.WithTimeout(ctx, p.Timeout)
		}
		op, delay, err := scheduledRetention(sweepCtx, p, &previous)
		cancel()
		w.admission.RUnlock()
		attrs := []any{"policy", p.ID, "operation_id", op.ID, "state", op.State, "recorded_items", len(op.Items)}
		if err != nil {
			slog.WarnContext(ctx, "backup retention interrupted", append(attrs, diagnostic.Describe(err).Attrs()...)...)
		} else if op.ID != "" {
			slog.InfoContext(ctx, "backup retention completed", attrs...)
		}
		if !backupScheduleWait(ctx, delay) {
			return
		}
	}
}
