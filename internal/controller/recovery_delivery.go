package controller

import (
	"context"
	"errors"
	"net/http"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/recovery"
)

const (
	deliveryPrefix       = "delivery-"
	deliveryIntentMember = "intent.json"
	// Existing journal member now also binds explicitly configured manual sends.
	deliverySelectionMember = "schedule-delivery.json"
	DeliveryPreparing       = "preparing"
	DeliveryNotStarted      = "not_started"
	DeliveryOutcomeUnknown  = "outcome_unknown"
	DeliveryRejected        = "rejected"
	DeliveryDelivered       = "delivered"
	DeliveryRecordInvalid   = "record_invalid"
)

type BackupDeliveryIntent struct {
	ID              string                      `json:"id"`
	BackupID        string                      `json:"backup_id"`
	At              time.Time                   `json:"at"`
	Artifact        BackupArtifact              `json:"artifact"`
	Destination     TelegramDestinationEvidence `json:"destination"`
	CaptionLanguage string                      `json:"caption_language,omitempty"`
	Multipart       *recovery.PartPlan          `json:"multipart,omitempty"`
}
type BackupDeliveryCompletion struct {
	ID         string                   `json:"id"`
	At         time.Time                `json:"at"`
	State      string                   `json:"state"`
	HTTPStatus int                      `json:"http_status,omitempty"`
	ErrorCode  int                      `json:"error_code,omitempty"`
	RetryAfter *int64                   `json:"retry_after_seconds,omitempty"`
	Receipt    *TelegramDeliveryReceipt `json:"receipt,omitempty"`
	Failure    *BackupFailure           `json:"failure,omitempty"`
}
type BackupDeliveryEntry struct {
	ID               string                    `json:"id"`
	BackupID         string                    `json:"backup_id"`
	Start            *RecoveryOperationStart   `json:"start,omitempty"`
	Intent           *BackupDeliveryIntent     `json:"intent,omitempty"`
	Completion       *BackupDeliveryCompletion `json:"completion,omitempty"`
	State            string                    `json:"state"`
	RecordFailure    *BackupFailure            `json:"record_failure,omitempty"`
	Selection        *BackupDeliverySelection  `json:"selection,omitempty"`
	SelectionFailure *BackupFailure            `json:"selection_failure,omitempty"`
	Parts            []MultipartPartDelivery   `json:"parts,omitempty"`
	DeliveredParts   uint64                    `json:"delivered_parts,omitempty"`
	// Immediate executor evidence only if record publication failed.
	// An acknowledged remote send may otherwise be unrecoverable.
	ObservedCompletion *BackupDeliveryCompletion `json:"observed_completion,omitempty"`
	// Immediate per-part result if publication failed; never a durable receipt.
	ObservedPart *MultipartPartDelivery `json:"observed_part,omitempty"`
}
type BackupDeliveries struct {
	Attempts        []BackupDeliveryEntry `json:"attempts"`
	LastDeliveredID string                `json:"last_delivered_id,omitempty"`
}

func deliveryInvalid(message string) error {
	return diagnostic.Known("recovery.delivery.record", "validation", errors.New(message))
}

// DeliverCatalogBackup is an explicit attempt to deliver an independently
// selected catalog artifact to an independently configured Telegram bot/chat.
// It records intent before remote effect, verifies the exact opened ZIP,
// streams it unchanged when it fits the selected document size, or sends
// verified ZIP parts, and records each actual receipt or uncertainty.
// It never retries, deletes or changes the local backup. A deliberate retry
// is another attempt with fresh independently supplied configuration;
// an uncertain prior attempt may already have delivered a document.
// ResumeMultipartBackupDelivery continues a known incomplete multipart set.
// Other recovery operations do not imply delivery; the separately
// configured schedule worker uses the same internal executor.
func DeliverCatalogBackup(ctx context.Context, catalog, backupID string, d TelegramBackupDestination, client *http.Client) (BackupDeliveryEntry, error) {
	return deliverCatalogBackup(ctx, catalog, backupID, d, client, nil)
}

// DeliverSelectedCatalogBackup retains the explicit configured generation in
// the native attempt journal without requiring a scheduled backup.
func DeliverSelectedCatalogBackup(ctx context.Context, catalog, backupID string, p BackupDeliveryPolicy, client *http.Client) (BackupDeliveryEntry, error) {
	selection, err := p.Selection()
	if err != nil {
		return BackupDeliveryEntry{}, err
	}
	if p.Catalog != catalog {
		return BackupDeliveryEntry{}, deliveryInvalid("selected delivery catalog differs")
	}
	return deliverCatalogBackup(ctx, catalog, backupID, p.Destination, client, &configuredDeliveryAdmission{Selection: selection})
}

// An empty ScheduleID represents a deliberate configured manual selection.
// Scheduled admissions additionally bind the exact artifact and schedule.
type configuredDeliveryAdmission struct {
	Selection  BackupDeliverySelection
	ScheduleID string
	Artifact   BackupArtifact
}

func deliverCatalogBackup(ctx context.Context, catalog, backupID string, d TelegramBackupDestination, client *http.Client, admitted *configuredDeliveryAdmission) (BackupDeliveryEntry, error) {
	if catalog == "" {
		return BackupDeliveryEntry{}, backupInvalid("path", "explicit backup catalog directory required")
	}
	if err := ctx.Err(); err != nil {
		return BackupDeliveryEntry{}, diagnostic.Wrap("recovery.delivery", err)
	}
	root, err := os.OpenRoot(catalog)
	if err != nil {
		return BackupDeliveryEntry{}, diagnostic.Wrap("recovery.delivery.open_catalog", err)
	}
	defer root.Close()
	backup, err := openBackupDirectory(root, backupID)
	if err != nil {
		return BackupDeliveryEntry{}, err
	}
	defer backup.Close()
	id := diagnostic.NewRequestID()
	entry := BackupDeliveryEntry{ID: id, BackupID: backupID, State: DeliveryPreparing}
	j, err := createRecoveryOperationJournalAt(backup, deliveryPrefix+id, id)
	if err != nil {
		return entry, err
	}
	defer j.root.Close()
	if admitted != nil {
		if err := j.publish(deliverySelectionMember, admitted.Selection); err != nil {
			return readBackupDelivery(j.root, backupID, id), err
		}
	}
	result := telegramDeliveryResult{State: DeliveryNotStarted}
	multipartStarted := false
	var multipartObservation multipartExecutionObservation
	executionErr := func() error {
		endpoint, destination, err := telegramRequestDestination(d)
		if err != nil {
			return err
		}
		f, source, artifact, err := openBackupArchive(ctx, backup, backupID)
		if err != nil {
			return err
		}
		defer f.Close()
		if admitted != nil && (!sameTelegramDestination(destination, admitted.Selection.Destination) ||
			(admitted.ScheduleID != "" && (!scheduledDeliveryMatches(source, admitted.ScheduleID, admitted.Selection) || artifact != admitted.Artifact))) {
			return deliveryInvalid("configured delivery selection or scheduled artifact changed before admission")
		}
		intent := BackupDeliveryIntent{ID: id, BackupID: backupID, At: time.Now().UTC(), Artifact: artifact, Destination: destination, CaptionLanguage: d.CaptionLanguage}
		upload, partBytes, err := telegramMultipartSizes(d)
		if err != nil {
			return err
		}
		if artifact.Bytes > upload {
			lock, err := lockMultipart(backup)
			if err != nil {
				return err
			}
			defer lock.Close()
			plan, err := recovery.PlanParts(ctx, f, artifact.Bytes, artifact.SHA256, partBytes)
			if err != nil {
				return err
			}
			intent.Multipart = &plan
			multipartStarted = true
			if err := j.publish(deliveryIntentMember, intent); err != nil {
				return err
			}
			multipartObservation, err = runMultipartDelivery(ctx, j, readBackupDelivery(j.root, backupID, id), f, endpoint, client)
			return err
		}
		if err := j.publish(deliveryIntentMember, intent); err != nil {
			return err
		}
		result, err = sendTelegramBackup(ctx, client, endpoint, destination, f, artifact, "nodrix-"+backupID+".zip", backupCaption(intent, 0))
		return err
	}()
	if multipartStarted {
		return multipartObservation.apply(readBackupDelivery(j.root, backupID, id)), executionErr
	}
	completion := BackupDeliveryCompletion{ID: id, At: time.Now().UTC(), State: result.State, HTTPStatus: result.HTTPStatus,
		ErrorCode: result.ErrorCode, RetryAfter: result.RetryAfter, Receipt: result.Receipt, Failure: backupFailure(executionErr)}
	recordErr := j.publish(recoveryOperationResult, completion)
	entry = readBackupDelivery(j.root, backupID, id)
	if recordErr != nil {
		entry.ObservedCompletion = &completion
		if entry.RecordFailure == nil {
			entry.RecordFailure = backupFailure(recordErr)
		}
	}
	return entry, errors.Join(executionErr, recordErr)
}

func validDeliveryIntent(i BackupDeliveryIntent, backupID, id string) bool {
	return i.ID == id && i.BackupID == backupID && !i.At.IsZero() && validBackupArtifact(&i.Artifact) &&
		validCaptionLanguage(i.CaptionLanguage) && i.Destination.Server != "" && i.Destination.ChatID != "" && (i.Multipart == nil || validMultipartIntent(&i))
}
func validDeliveryCompletion(c BackupDeliveryCompletion, id string, i *BackupDeliveryIntent) bool {
	if (i != nil && i.Multipart != nil) || c.ID != id || c.At.IsZero() || (c.Failure != nil && c.Failure.Class == "") || (c.RetryAfter != nil && *c.RetryAfter < 0) {
		return false
	}
	switch c.State {
	case DeliveryNotStarted:
		return c.Receipt == nil && c.Failure != nil && c.HTTPStatus == 0 && c.ErrorCode == 0 && c.RetryAfter == nil
	case DeliveryOutcomeUnknown:
		return i != nil && c.Receipt == nil && c.Failure != nil
	case DeliveryRejected:
		return i != nil && c.Failure != nil &&
			telegramAcknowledgementState(c.HTTPStatus, c.ErrorCode, c.RetryAfter, c.Receipt != nil) == DeliveryRejected
	case DeliveryDelivered:
		return i != nil && c.Failure == nil &&
			telegramAcknowledgementState(c.HTTPStatus, c.ErrorCode, c.RetryAfter, c.Receipt != nil) == DeliveryDelivered &&
			telegramReceiptMatches(i.Destination, i.Artifact, c.Receipt)
	default:
		return false
	}
}
func readBackupDelivery(root *os.Root, backupID, id string) (e BackupDeliveryEntry) {
	e = BackupDeliveryEntry{ID: id, BackupID: backupID, State: DeliveryPreparing}
	invalid := func(err error) BackupDeliveryEntry {
		e.State = DeliveryRecordInvalid
		e.RecordFailure = backupFailure(err)
		return e
	}
	var start RecoveryOperationStart
	ok, err := readRecoveryOperationEvent(root, recoveryOperationStart, &start)
	if err != nil {
		return invalid(err)
	}
	if !ok {
		return e
	}
	if start.Version != recoveryOperationVersion || start.ID != id || start.CreatedAt.IsZero() {
		return invalid(deliveryInvalid("invalid delivery start"))
	}
	e.Start = &start
	// Read completion first so its earlier intent cannot be missed.
	var c BackupDeliveryCompletion
	complete, completionErr := readRecoveryOperationEvent(root, recoveryOperationResult, &c)
	// Even an unreadable terminal event must not erase the separately
	// admitted intent; its possible remote effect still needs review.
	var selection BackupDeliverySelection
	var intent BackupDeliveryIntent
	admitted, err := readRecoveryOperationEvent(root, deliveryIntentMember, &intent)
	if err != nil {
		return invalid(err)
	}
	if admitted {
		if !validDeliveryIntent(intent, backupID, id) {
			return invalid(deliveryInvalid("invalid delivery intent"))
		}
		e.Intent = &intent
		e.State = DeliveryOutcomeUnknown
	}
	selected, selectionErr := readRecoveryOperationEvent(root, deliverySelectionMember, &selection)
	if selectionErr != nil {
		e.SelectionFailure = backupFailure(selectionErr)
	} else if selected {
		if !validDeliverySelections([]BackupDeliverySelection{selection}) ||
			(e.Intent != nil && !sameTelegramDestination(selection.Destination, e.Intent.Destination)) {
			e.SelectionFailure = backupFailure(deliveryInvalid("invalid configured delivery selection"))
		} else {
			e.Selection = &selection
		}
	}
	if completionErr != nil {
		return invalid(completionErr)
	}
	if e.Intent != nil && e.Intent.Multipart != nil {
		return readMultipartDelivery(root, e, complete)
	}
	if !complete {
		return e
	}
	if !validDeliveryCompletion(c, id, e.Intent) {
		return invalid(deliveryInvalid("invalid delivery completion"))
	}
	e.Completion = &c
	e.State = c.State
	return e
}

// ListBackupDeliveries reopens only private attempt metadata, independent
// of current local file availability or Controller database reachability.
// Recorded success is a Bot API acknowledgement, not a readback guarantee.
func ListBackupDeliveries(ctx context.Context, catalog, backupID string) (BackupDeliveries, error) {
	out := BackupDeliveries{Attempts: []BackupDeliveryEntry{}}
	if catalog == "" {
		return out, backupInvalid("path", "explicit backup catalog directory required")
	}
	if err := ctx.Err(); err != nil {
		return out, diagnostic.Wrap("recovery.delivery.list", err)
	}
	root, err := os.OpenRoot(catalog)
	if err != nil {
		return out, diagnostic.Wrap("recovery.delivery.open_catalog", err)
	}
	defer root.Close()
	dir, err := openBackupDirectory(root, backupID)
	if err != nil {
		return out, err
	}
	defer dir.Close()
	d, err := dir.Open(".")
	if err != nil {
		return out, diagnostic.Wrap("recovery.delivery.open_entry", err)
	}
	defer d.Close()
	names, err := d.ReadDir(-1)
	if err != nil {
		return out, diagnostic.Wrap("recovery.delivery.list", err)
	}
	var latest time.Time
	for _, name := range names {
		if err := ctx.Err(); err != nil {
			return BackupDeliveries{}, diagnostic.Wrap("recovery.delivery.list", err)
		}
		id, ok := strings.CutPrefix(name.Name(), deliveryPrefix)
		if !ok || !diagnostic.ValidRequestID(id) {
			continue
		}
		entry := BackupDeliveryEntry{ID: id, BackupID: backupID, State: DeliveryRecordInvalid}
		info, err := dir.Lstat(name.Name())
		if err == nil && !info.IsDir() {
			err = deliveryInvalid("delivery entry is not a directory")
		}
		if err == nil {
			r, openErr := dir.OpenRoot(name.Name())
			if openErr == nil {
				entry = readBackupDelivery(r, backupID, id)
				r.Close()
			} else {
				err = openErr
			}
		}
		if err != nil {
			entry.RecordFailure = backupFailure(err)
		}
		out.Attempts = append(out.Attempts, entry)
		if entry.State == DeliveryDelivered && (entry.Completion.At.After(latest) || (entry.Completion.At.Equal(latest) && id > out.LastDeliveredID)) {
			latest = entry.Completion.At
			out.LastDeliveredID = id
		}
	}
	sort.Slice(out.Attempts, func(i, j int) bool {
		a, b := out.Attempts[i], out.Attempts[j]
		var at, bt time.Time
		if a.Start != nil {
			at = a.Start.CreatedAt
		}
		if b.Start != nil {
			bt = b.Start.CreatedAt
		}
		if at.Equal(bt) {
			return a.ID > b.ID
		}
		return at.After(bt)
	})
	return out, nil
}
