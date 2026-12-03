package controller

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"time"

	"github.com/AChWorks/nodrix/internal/diagnostic"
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

// RunBackupRetention uses the same fixed-delay wait and recorded executor.
// A restart evaluates current files against the configured policy, never
// replays a prior cleanup intent. Failures do not prevent management.
func RunBackupRetention(ctx context.Context, p BackupRetentionPolicy) {
	RunBackupRetentionUntil(ctx, ctx, p)
}
func RunBackupRetentionUntil(ctx, stop context.Context, p BackupRetentionPolicy) {
	if p.Paused {
		return
	}
	if err := p.Validate(); err != nil {
		slog.Warn("backup retention disabled", "error", err.Error())
		return
	}
	for ctx.Err() == nil && stop.Err() == nil {
		sweepCtx := ctx
		cancel := func() {}
		if p.Timeout > 0 {
			sweepCtx, cancel = context.WithTimeout(ctx, p.Timeout)
		}
		op, err := sweepBackupRetention(sweepCtx, p)
		cancel()
		attrs := []any{"policy", p.ID, "operation_id", op.ID, "state", op.State, "recorded_items", len(op.Items)}
		if err != nil {
			slog.WarnContext(ctx, "backup retention interrupted", append(attrs, diagnostic.Describe(err).Attrs()...)...)
		} else if op.ID != "" {
			slog.InfoContext(ctx, "backup retention completed", attrs...)
		}
		if !backupScheduleWait(stop, p.SweepInterval) {
			return
		}
	}
}
