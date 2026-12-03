package controller

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"reflect"
	"time"

	"github.com/AChWorks/nodrix/internal/diagnostic"
)

const backupDeliveryPlanMember = "delivery-plan.json"

// The independent plan is published after schedule attribution and before
// native creation. Its failure never erases the schedule cadence or a
// separately valid native completion. Older schedule records are unchanged.
type BackupScheduleDeliveryPlan struct {
	BackupID   string                    `json:"backup_id"`
	ScheduleID string                    `json:"schedule_id"`
	Selections []BackupDeliverySelection `json:"selections"`
}

// The selection is a durable, non-credential binding, published with the
// backup schedule attribution before native backup creation. The ID is an
// operator-chosen destination generation: change it when replacing a
// destination (including its trusted proxy route). Credentials and raw
// credential-bearing URLs remain in independently selected configuration.
type BackupDeliverySelection struct {
	ID          string                      `json:"id"`
	Destination TelegramDestinationEvidence `json:"destination"`
}

func sameTelegramDestination(a, b TelegramDestinationEvidence) bool {
	return reflect.DeepEqual(a, b)
}

func sameBackupDeliverySelection(a, b BackupDeliverySelection) bool {
	return a.ID == b.ID && sameTelegramDestination(a.Destination, b.Destination)
}

func validDeliverySelections(selections []BackupDeliverySelection) bool {
	ids := make(map[string]bool, len(selections))
	for _, selection := range selections {
		if selection.ID == "" || selection.Destination.Server == "" || selection.Destination.ChatID == "" || ids[selection.ID] {
			return false
		}
		ids[selection.ID] = true
	}
	return true
}

// BackupDeliveryPolicy independently opts a schedule into delivery.
// RetryInterval zero selects a single automatic attempt; a positive
// interval retries only observed not-started or definitive rate-limited
// attempts. Uncertain remote effects remain available for explicit resend.
type BackupDeliveryPolicy struct {
	ID, ScheduleID, Catalog               string
	Destination                           TelegramBackupDestination `json:"-"`
	CheckInterval, RetryInterval, Timeout time.Duration
	Paused                                bool
}

func (p BackupDeliveryPolicy) Selection() (BackupDeliverySelection, error) {
	if p.ID == "" || p.ScheduleID == "" || p.Catalog == "" || p.CheckInterval <= 0 || p.RetryInterval < 0 || p.Timeout < 0 {
		return BackupDeliverySelection{}, errors.New("backup delivery needs an ID, schedule, catalog, positive check interval and optional nonnegative retry interval and timeout")
	}
	if _, _, err := telegramMultipartSizes(p.Destination); err != nil {
		return BackupDeliverySelection{}, err
	}
	_, destination, err := telegramRequestDestination(p.Destination)
	if err != nil {
		return BackupDeliverySelection{}, err
	}
	return BackupDeliverySelection{ID: p.ID, Destination: destination}, nil
}

func scheduledDeliveryMatches(e BackupEntry, scheduleID string, selection BackupDeliverySelection) bool {
	if e.Schedule == nil || e.ScheduleFailure != nil || e.Schedule.ScheduleID != scheduleID || e.State != BackupCompleted || e.Completion == nil || e.DeliveryPlan == nil || e.DeliveryPlanFailure != nil {
		return false
	}
	for _, selected := range e.DeliveryPlan.Selections {
		if sameBackupDeliverySelection(selected, selection) {
			return true
		}
	}
	return false
}

func deliveryIntentMatches(a BackupDeliveryEntry, selection BackupDeliverySelection, artifact BackupArtifact) bool {
	return a.Intent != nil && sameTelegramDestination(a.Intent.Destination, selection.Destination) && a.Intent.Artifact == artifact
}

// A retry never overrides uncertainty, invalid evidence or an acknowledgement.
// Manual delivery to the same recorded bot/chat/topic and exact artifact can
// satisfy a scheduled delivery. Other independently selected attempts do not.
// An unattributed invalid/preparing attempt cannot establish safe automation;
// it does not prohibit a deliberate, independently authorized manual resend.
func deliveryRelevant(a BackupDeliveryEntry, selection BackupDeliverySelection, artifact BackupArtifact) bool {
	if a.SelectionFailure != nil {
		return true
	}
	// A valid explicit selection is authoritative even when its safe
	// destination summary is identical to another generation's summary.
	// Intent equivalence is a fallback only for unattributed attempts.
	if a.Selection != nil {
		return sameBackupDeliverySelection(*a.Selection, selection)
	}
	if a.State == DeliveryRecordInvalid {
		return true
	}
	if a.Intent != nil {
		return deliveryIntentMatches(a, selection, artifact)
	}
	return a.State != DeliveryNotStarted
}

func retryAfterPending(c *BackupDeliveryCompletion, now time.Time) bool {
	return c != nil && c.State == DeliveryRejected && c.ErrorCode == http.StatusTooManyRequests &&
		c.RetryAfter != nil && (now.Before(c.At) || int64(now.Sub(c.At)/time.Second) < *c.RetryAfter)
}

func scheduledDeliveryDue(attempts []BackupDeliveryEntry, selection BackupDeliverySelection, artifact BackupArtifact, retry time.Duration, now time.Time) (due, throttled bool) {
	var latest *BackupDeliveryCompletion
	blocked := false
	for _, a := range attempts {
		relevant := deliveryRelevant(a, selection, artifact)
		if a.SelectionFailure != nil || (a.Intent != nil && a.Intent.Artifact != artifact) {
			if relevant {
				blocked = true
			}
			continue
		}
		// Retain the existing provider-delay observation for the same
		// destination summary and artifact, even across generation IDs.
		// This is only a temporary wait, not another selection's retry
		// history, acknowledgement or uncertain outcome.
		if retryAfterPending(a.Completion, now) && (relevant || deliveryIntentMatches(a, selection, artifact)) {
			throttled = true
		}
		if !relevant {
			continue
		}
		switch a.State {
		case DeliveryNotStarted, DeliveryRejected:
			if a.Completion == nil {
				blocked = true
				continue
			}
			if a.State == DeliveryRejected && a.Completion.ErrorCode != http.StatusTooManyRequests {
				blocked = true
			}
			if latest == nil || a.Completion.At.After(latest.At) {
				latest = a.Completion
			}
		default:
			blocked = true
		}
	}
	if blocked || throttled {
		return false, throttled
	}
	if latest == nil {
		return true, false
	}
	return retry > 0 && !now.Before(latest.At) && now.Sub(latest.At) >= retry, false
}

// Read metadata only, then invoke the existing verified streaming executor
// for each due archive. No separate queue, archive copy, or backup lifecycle.
// This worker is process-local like the existing backup schedule. The
// protected catalog and independent caller remain responsible for exclusive
// orchestration across processes and explicit simultaneous manual sends.
func sweepScheduledBackupDelivery(ctx context.Context, p BackupDeliveryPolicy, selection BackupDeliverySelection, client *http.Client) error {
	return sweepScheduledBackupDeliveryUntil(ctx, ctx, p, selection, client)
}
func sweepScheduledBackupDeliveryUntil(ctx, stop context.Context, p BackupDeliveryPolicy, selection BackupDeliverySelection, client *http.Client) error {
	catalog, err := ListBackupCatalog(ctx, p.Catalog)
	if err != nil {
		return err
	}
	var candidates []BackupEntry
	now := time.Now()
	throttled := false
	for _, b := range catalog.Entries {
		if !scheduledDeliveryMatches(b, p.ScheduleID, selection) {
			continue
		}
		deliveries, err := ListBackupDeliveries(ctx, p.Catalog, b.ID)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			slog.WarnContext(ctx, "scheduled backup delivery history unavailable", append([]any{"policy", p.ID, "backup_id", b.ID}, diagnostic.Describe(err).Attrs()...)...)
			continue
		}
		due, paused := scheduledDeliveryDue(deliveries.Attempts, selection, *b.Completion.Artifact, p.RetryInterval, now)
		throttled = throttled || paused
		if due && completedArchiveCandidate(b) {
			candidates = append(candidates, b)
		}
	}
	if throttled {
		return nil
	}
	// The catalog orders newest first. Deliver older pending selections
	// first; no fixed cap or repeated catch-up for unselected old backups.
	for i := len(candidates) - 1; i >= 0 && ctx.Err() == nil && stop.Err() == nil; i-- {
		b := candidates[i]
		attemptCtx := ctx
		cancel := func() {}
		if p.Timeout > 0 {
			attemptCtx, cancel = context.WithTimeout(ctx, p.Timeout)
		}
		// Reobserve immutable attempt history immediately before executing.
		// This also catches earlier work completed during the metadata scan.
		history, err := ListBackupDeliveries(attemptCtx, p.Catalog, b.ID)
		if err != nil {
			cancel()
			return err
		}
		due, paused := scheduledDeliveryDue(history.Attempts, selection, *b.Completion.Artifact, p.RetryInterval, time.Now())
		if paused {
			cancel()
			break
		}
		if !due {
			cancel()
			continue
		}
		if stop.Err() != nil {
			cancel()
			break
		}
		admission := &configuredDeliveryAdmission{Selection: selection, ScheduleID: p.ScheduleID, Artifact: *b.Completion.Artifact}
		var a BackupDeliveryEntry
		var resumeID string
		for _, prior := range history.Attempts {
			if prior.Intent != nil && prior.Intent.Multipart != nil && deliveryRelevant(prior, selection, *b.Completion.Artifact) &&
				(prior.State == DeliveryNotStarted || prior.State == DeliveryRejected) {
				resumeID = prior.ID
				break
			}
		}
		if resumeID != "" {
			a, err = resumeMultipartBackupDelivery(attemptCtx, p.Catalog, b.ID, resumeID, p.Destination, client, admission)
		} else {
			destination := p.Destination
			// History is newest first. Retain the first durable relevant
			// ordinary intent, including the legacy empty (English) locale.
			// A not-started attempt without an intent selected no caption.
			for i := len(history.Attempts) - 1; i >= 0; i-- {
				prior := history.Attempts[i]
				if prior.Intent != nil && prior.Intent.Multipart == nil &&
					deliveryRelevant(prior, selection, *b.Completion.Artifact) &&
					deliveryIntentMatches(prior, selection, *b.Completion.Artifact) {
					destination.CaptionLanguage = prior.Intent.CaptionLanguage
					break
				}
			}
			a, err = deliverCatalogBackup(attemptCtx, p.Catalog, b.ID, destination, client, admission)
		}
		cancel()
		attrs := []any{"policy", p.ID, "backup_id", b.ID, "delivery_id", a.ID, "state", a.State}
		if err != nil {
			slog.WarnContext(ctx, "scheduled backup delivery failed or uncertain", append(attrs, diagnostic.Describe(err).Attrs()...)...)
		} else {
			slog.InfoContext(ctx, "scheduled backup delivery completed", attrs...)
		}
		// Rate-limit or uncertain publication of the latest attempt stops
		// this sweep. Subsequent sweeps reconstruct the durable evidence.
		if a.RecordFailure != nil || a.SelectionFailure != nil || a.ObservedCompletion != nil || a.Completion == nil ||
			(a.Completion.State == DeliveryRejected && a.Completion.ErrorCode == http.StatusTooManyRequests) {
			break
		}
	}
	return ctx.Err()
}

func RunBackupDeliveryPolicy(ctx context.Context, p BackupDeliveryPolicy, client *http.Client) {
	RunBackupDeliveryPolicyUntil(ctx, ctx, p, client)
}
func RunBackupDeliveryPolicyUntil(ctx, stop context.Context, p BackupDeliveryPolicy, client *http.Client) {
	if p.Paused {
		return
	}
	selection, err := p.Selection()
	if err != nil {
		slog.WarnContext(ctx, "backup delivery policy disabled", "error", err.Error())
		return
	}
	for ctx.Err() == nil && stop.Err() == nil {
		if err := sweepScheduledBackupDeliveryUntil(ctx, stop, p, selection, client); err != nil && ctx.Err() == nil {
			slog.WarnContext(ctx, "backup delivery sweep failed", append([]any{"policy", p.ID}, diagnostic.Describe(err).Attrs()...)...)
		}
		if !backupScheduleWait(stop, p.CheckInterval) {
			return
		}
	}
}
