package controller

import (
	"context"
	"errors"
	"os"
	"reflect"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"golang.org/x/sys/unix"
)

const (
	backupRetentionPrefix = "retention-"
	backupRetentionIntent = "intent.json"
	retentionItemPrefix   = "item-"
	retentionItemSuffix   = ".json"

	RetentionPreparing      = "preparing"
	RetentionOutcomeUnknown = "outcome_unknown"
	RetentionCompleted      = "completed"
	RetentionInterrupted    = "interrupted"
	RetentionRecordInvalid  = "record_invalid"

	RetentionRemoved          = "removed"
	RetentionNotRemoved       = "not_removed"
	RetentionRemovalUncertain = "removal_uncertain"
)

type BackupRetentionIntent struct {
	ID       string                 `json:"id"`
	At       time.Time              `json:"at"`
	PolicyID string                 `json:"policy_id,omitempty"`
	Preview  BackupRetentionPreview `json:"preview"`
}
type BackupRetentionItem struct {
	BackupID string         `json:"backup_id"`
	At       time.Time      `json:"at"`
	State    string         `json:"state"`
	Failure  *BackupFailure `json:"failure,omitempty"`
}
type BackupRetentionCompletion struct {
	ID      string         `json:"id"`
	At      time.Time      `json:"at"`
	State   string         `json:"state"`
	Failure *BackupFailure `json:"failure,omitempty"`
}
type BackupRetentionOperation struct {
	ID     string                  `json:"id"`
	State  string                  `json:"state"`
	Start  *RecoveryOperationStart `json:"start,omitempty"`
	Intent *BackupRetentionIntent  `json:"intent,omitempty"`
	// Each item is independently recorded. No item result after admission
	// means unknown/not observed, not proof of removal or nonexecution.
	Items              []BackupRetentionItem      `json:"items"`
	Completion         *BackupRetentionCompletion `json:"completion,omitempty"`
	RecordFailure      *BackupFailure             `json:"record_failure,omitempty"`
	ObservedItem       *BackupRetentionItem       `json:"observed_item,omitempty"`
	ObservedCompletion *BackupRetentionCompletion `json:"observed_completion,omitempty"`
}

func retentionConflict(message string) error {
	return diagnostic.WithDetail("recovery.retention.selection", "conflict", message, ErrConflict)
}

func retentionItemMember(id string) string { return retentionItemPrefix + id + retentionItemSuffix }

// Compare the approved exact candidate set and the remaining completed
// count, not unrelated usage metadata. A new selection is never applied
// implicitly. Times are normalized by the actual preview producer.
func sameRetentionSelection(a, b BackupRetentionPreview) bool {
	return a.CatalogIdentity == b.CatalogIdentity &&
		a.RemainingCompleted == b.RemainingCompleted &&
		a.CandidateBytes == b.CandidateBytes && reflect.DeepEqual(a.Candidates, b.Candidates)
}

func validRetentionIntent(intent BackupRetentionIntent, id string) bool {
	p := intent.Preview
	if intent.ID != id || intent.At.IsZero() || p.RemainingCompleted < 0 ||
		p.Selection.MaxArtifacts != nil && *p.Selection.MaxArtifacts < 0 || len(p.Candidates) == 0 {
		return false
	}
	var bytes uint64
	seen := make(map[string]bool, len(p.Candidates))
	for i, c := range p.Candidates {
		if !diagnostic.ValidRequestID(c.ID) || seen[c.ID] || c.CompletedAt.IsZero() || !validBackupArtifact(&c.Artifact) ||
			(!c.OlderThan && !c.ExcessCount) || c.Generation.ModifiedAt.IsZero() || c.Generation.ChangedAt.IsZero() {
			return false
		}
		age := !p.Selection.OlderThan.IsZero() && c.CompletedAt.Before(p.Selection.OlderThan)
		count := p.Selection.MaxArtifacts != nil && (p.RemainingCompleted >= *p.Selection.MaxArtifacts ||
			i >= *p.Selection.MaxArtifacts-p.RemainingCompleted)
		if c.OlderThan != age || c.ExcessCount != count {
			return false
		}
		if i > 0 {
			prev := p.Candidates[i-1]
			if c.CompletedAt.After(prev.CompletedAt) || c.CompletedAt.Equal(prev.CompletedAt) && c.ID >= prev.ID {
				return false
			}
		}
		seen[c.ID] = true
		if ^uint64(0)-bytes < c.Artifact.Bytes {
			return false
		}
		bytes += c.Artifact.Bytes
	}
	return bytes == p.CandidateBytes
}

func validRetentionItem(item BackupRetentionItem, backupID string) bool {
	if item.BackupID != backupID || item.At.IsZero() || (item.Failure != nil && item.Failure.Class == "") {
		return false
	}
	switch item.State {
	case RetentionRemoved:
		return item.Failure == nil
	case RetentionNotRemoved, RetentionRemovalUncertain:
		return item.Failure != nil
	}
	return false
}

// Read terminal event before earlier intent/items. Missing results never
// authorize replay. Preserve valid earlier evidence despite bad records.
func readBackupRetention(root *os.Root, id string) BackupRetentionOperation {
	return readBackupRetentionRecords(id, func(name string, v any) (bool, error) {
		return readRecoveryOperationEvent(root, name, v)
	})
}

func readBackupRetentionRecords(id string, readEvent func(string, any) (bool, error)) (e BackupRetentionOperation) {
	e = BackupRetentionOperation{ID: id, State: RetentionPreparing, Items: []BackupRetentionItem{}}
	invalid := func(err error) {
		e.State = RetentionRecordInvalid
		if e.RecordFailure == nil {
			e.RecordFailure = backupFailure(err)
		}
	}
	var start RecoveryOperationStart
	ok, err := readEvent(recoveryOperationStart, &start)
	if err != nil {
		invalid(err)
		return e
	}
	if !ok {
		return e
	}
	if start.Version != recoveryOperationVersion || start.ID != id || start.CreatedAt.IsZero() {
		invalid(operationInvalid())
		return e
	}
	e.Start = &start
	var result BackupRetentionCompletion
	complete, completionErr := readEvent(recoveryOperationResult, &result)
	var intent BackupRetentionIntent
	admitted, err := readEvent(backupRetentionIntent, &intent)
	if err != nil {
		invalid(err)
		return e
	}
	if admitted {
		if !validRetentionIntent(intent, id) {
			invalid(operationInvalid())
			return e
		}
		e.Intent = &intent
		e.State = RetentionOutcomeUnknown
		// Later item records imply earlier publications. Read in reverse
		// order to avoid manufacturing a hole during concurrent execution.
		later := false
		for i := len(intent.Preview.Candidates) - 1; i >= 0; i-- {
			candidate := intent.Preview.Candidates[i]
			var item BackupRetentionItem
			found, err := readEvent(retentionItemMember(candidate.ID), &item)
			if err != nil {
				invalid(err)
				continue
			}
			if !found {
				if later {
					invalid(operationInvalid())
				}
				continue
			}
			if !validRetentionItem(item, candidate.ID) {
				invalid(operationInvalid())
				continue
			}
			if later && item.State != RetentionRemoved {
				invalid(operationInvalid())
			}
			e.Items = append(e.Items, item)
			later = true
		}
		slices.Reverse(e.Items)
	}
	if completionErr != nil {
		invalid(completionErr)
		return e
	}
	if !complete {
		return e
	}
	if e.RecordFailure != nil {
		return e
	}
	if !admitted || result.ID != id || result.At.IsZero() || (result.Failure != nil && result.Failure.Class == "") {
		invalid(operationInvalid())
		return e
	}
	switch result.State {
	case RetentionCompleted:
		if result.Failure != nil || len(e.Items) != len(intent.Preview.Candidates) {
			invalid(operationInvalid())
			return e
		}
		for _, item := range e.Items {
			if item.State != RetentionRemoved {
				invalid(operationInvalid())
				return e
			}
		}
	case RetentionInterrupted:
		if result.Failure == nil {
			invalid(operationInvalid())
			return e
		}
	default:
		invalid(operationInvalid())
		return e
	}
	e.Completion = &result
	e.State = result.State
	return e
}

// ReadBackupRetention reopens immutable operation evidence, not a replay
// token or a claim about currently available files. Catalog observations
// independently report whether an archive is now present or missing.
func ReadBackupRetention(ctx context.Context, catalog, id string) (BackupRetentionOperation, error) {
	if catalog == "" || !diagnostic.ValidRequestID(id) {
		return BackupRetentionOperation{}, backupInvalid("retention_record", "catalog and valid retention operation ID required")
	}
	if err := ctx.Err(); err != nil {
		return BackupRetentionOperation{}, err
	}
	root, err := os.OpenRoot(catalog)
	if err != nil {
		return BackupRetentionOperation{}, diagnostic.Wrap("recovery.retention.open_catalog", err)
	}
	defer root.Close()
	return readBackupRetentionAt(root, id)
}

func readBackupRetentionAt(root *os.Root, id string) (BackupRetentionOperation, error) {
	info, err := root.Lstat(backupRetentionPrefix + id)
	if err != nil {
		return BackupRetentionOperation{}, diagnostic.Wrap("recovery.retention.inspect_record", err)
	}
	if !info.IsDir() {
		return BackupRetentionOperation{}, operationInvalid()
	}
	dir, err := root.OpenRoot(backupRetentionPrefix + id)
	if err != nil {
		return BackupRetentionOperation{}, diagnostic.Wrap("recovery.retention.open_record", err)
	}
	defer dir.Close()
	return readBackupRetention(dir, id), nil
}

// ListBackupRetentions discovers recorded cleanup operations after restart.
// A damaged individual directory is reported without losing other records.
func ListBackupRetentions(ctx context.Context, catalog string) ([]BackupRetentionOperation, error) {
	if catalog == "" {
		return nil, backupInvalid("path", "explicit backup catalog directory required")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(catalog)
	if err != nil {
		return nil, diagnostic.Wrap("recovery.retention.open_catalog", err)
	}
	defer root.Close()
	dir, err := root.Open(".")
	if err != nil {
		return nil, diagnostic.Wrap("recovery.retention.list", err)
	}
	defer dir.Close()
	names, err := dir.ReadDir(-1)
	if err != nil {
		return nil, diagnostic.Wrap("recovery.retention.list", err)
	}
	out := []BackupRetentionOperation{}
	for _, name := range names {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		id, ok := strings.CutPrefix(name.Name(), backupRetentionPrefix)
		if !ok || !diagnostic.ValidRequestID(id) {
			continue
		}
		e, err := readBackupRetentionAt(root, id)
		if err != nil {
			e = BackupRetentionOperation{ID: id, State: RetentionRecordInvalid, RecordFailure: backupFailure(err)}
		}
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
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

// ExecuteBackupRetention is a trusted local backend operation accepting
// the caller-confirmed exact preview, not a public authorization boundary.
// Only its managed regular archive members may be removed; all backup,
// schedule, delivery and operation records remain. No default policy.
// The catalog must stay protected from out-of-band replacement/mutation
// during execution, as for existing immutable backup/delivery operations.
func ExecuteBackupRetention(ctx context.Context, catalog string, accepted BackupRetentionPreview) (BackupRetentionOperation, error) {
	if catalog == "" {
		return BackupRetentionOperation{}, backupInvalid("path", "explicit backup catalog directory required")
	}
	if err := ctx.Err(); err != nil {
		return BackupRetentionOperation{}, err
	}
	if accepted.Selection.MaxArtifacts != nil && *accepted.Selection.MaxArtifacts < 0 {
		return BackupRetentionOperation{}, errors.New("maximum backup artifact count must be nonnegative")
	}
	root, err := os.OpenRoot(catalog)
	if err != nil {
		return BackupRetentionOperation{}, diagnostic.Wrap("recovery.retention.open_catalog", err)
	}
	defer root.Close()
	current, err := previewBackupRetentionAt(ctx, root, accepted.Selection)
	if err != nil {
		return BackupRetentionOperation{}, err
	}
	if !sameRetentionSelection(accepted, current) {
		return BackupRetentionOperation{}, retentionConflict("retention selection changed; refresh and confirm the preview")
	}
	return executeBackupRetentionAt(ctx, root, current, "")
}

// Apply only the freshly observed, authorized candidate set. Manual
// execution has revalidated confirmation; the optional worker derives
// its set directly from the independently configured policy.
func executeBackupRetentionAt(ctx context.Context, root *os.Root, current BackupRetentionPreview, policyID string) (BackupRetentionOperation, error) {
	if err := ctx.Err(); err != nil {
		return BackupRetentionOperation{}, err
	}
	if len(current.Candidates) == 0 {
		return BackupRetentionOperation{State: RetentionCompleted, Items: []BackupRetentionItem{}}, nil
	}
	id := diagnostic.NewRequestID()
	j, err := createRecoveryOperationJournalAt(root, backupRetentionPrefix+id, id)
	if err != nil {
		return BackupRetentionOperation{ID: id, State: RetentionPreparing}, err
	}
	defer j.root.Close()
	intent := BackupRetentionIntent{ID: id, At: time.Now().UTC(), Preview: current, PolicyID: policyID}
	if !validRetentionIntent(intent, id) {
		return readBackupRetention(j.root, id), operationInvalid()
	}
	if err := j.publish(backupRetentionIntent, intent); err != nil {
		return readBackupRetention(j.root, id), err
	}
	var executionErr error
	for _, candidate := range current.Candidates {
		if executionErr = ctx.Err(); executionErr != nil {
			break
		}
		state, err := removeRetentionCandidate(ctx, root, candidate)
		item := BackupRetentionItem{BackupID: candidate.ID, At: time.Now().UTC(), State: state, Failure: backupFailure(err)}
		if recordErr := j.publish(retentionItemMember(candidate.ID), item); recordErr != nil {
			out := readBackupRetention(j.root, id)
			out.ObservedItem = &item
			if out.RecordFailure == nil {
				out.RecordFailure = backupFailure(recordErr)
			}
			return out, errors.Join(err, recordErr)
		}
		if err != nil {
			executionErr = err
			break
		}
	}
	completion := BackupRetentionCompletion{ID: id, At: time.Now().UTC(), State: RetentionCompleted, Failure: backupFailure(executionErr)}
	if executionErr != nil {
		completion.State = RetentionInterrupted
	}
	recordErr := j.publish(recoveryOperationResult, completion)
	out := readBackupRetention(j.root, id)
	if recordErr != nil {
		out.ObservedCompletion = &completion
		if out.RecordFailure == nil {
			out.RecordFailure = backupFailure(recordErr)
		}
	}
	return out, errors.Join(executionErr, recordErr)
}

func removeRetentionCandidate(ctx context.Context, root *os.Root, c BackupRetentionCandidate) (string, error) {
	if err := ctx.Err(); err != nil {
		return RetentionNotRemoved, err
	}
	dir, err := openBackupDirectory(root, c.ID)
	if err != nil {
		return RetentionNotRemoved, err
	}
	defer dir.Close()
	e := readBackupEntry(dir, c.ID)
	if !completedArchiveCandidate(e) || !e.Completion.At.Equal(c.CompletedAt) || !reflect.DeepEqual(*e.Completion.Artifact, c.Artifact) {
		return RetentionNotRemoved, retentionConflict("backup record or archive changed since confirmation")
	}
	info, err := dir.Lstat(backupArchive)
	if err != nil {
		return RetentionNotRemoved, diagnostic.Wrap("recovery.retention.stat_archive", err)
	}
	if !info.Mode().IsRegular() || uint64(info.Size()) != c.Artifact.Bytes || backupFileGeneration(info) != c.Generation {
		return RetentionNotRemoved, retentionConflict("backup file generation changed since confirmation")
	}
	d, err := dir.Open(".")
	if err != nil {
		return RetentionNotRemoved, diagnostic.Wrap("recovery.retention.open_archive_directory", err)
	}
	defer d.Close()
	if err := ctx.Err(); err != nil {
		return RetentionNotRemoved, err
	}
	// Unlink only the fixed archive member, never a replacement directory.
	// Existing open descriptors
	// (e.g. a download) remain usable on Linux. Never recurse or remove
	// historical records. Sync the containing directory before success.
	if err := unix.Unlinkat(int(d.Fd()), backupArchive, 0); err != nil {
		return RetentionRemovalUncertain, diagnostic.Wrap("recovery.retention.unlink_archive", err)
	}
	if err := d.Sync(); err != nil {
		return RetentionRemovalUncertain, diagnostic.WithDetail("recovery.retention.sync_archive_directory", "outcome_unknown", "archive name removed; durability not confirmed", err)
	}
	return RetentionRemoved, nil
}
