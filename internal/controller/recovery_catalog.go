package controller

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/AChWorks/nodrix/internal/recovery"
)

const (
	backupPrefix  = "backup-"
	backupArchive = "backup.zip"

	BackupOutcomeUnknown       = "outcome_unknown"
	BackupRecordInvalid        = "record_invalid"
	BackupCompleted            = "completed"
	BackupFailed               = "failed"
	BackupPublicationUncertain = "publication_uncertain"

	BackupArtifactMissing     = "missing"
	BackupArtifactPresent     = "present_unverified"
	BackupArtifactDifferent   = "size_mismatch"
	BackupArtifactChanged     = "changed_or_digest_mismatch"
	BackupArtifactBadArchive  = "invalid_archive"
	BackupArtifactUnavailable = "unavailable"
	BackupArtifactInvalid     = "invalid_type"
	BackupArtifactVerified    = "verified"
)

// BackupArtifact is compact private metadata for an ordinary native ZIP.
// No database credentials, archived paths, locator or full manifest enter
// the catalog. SHA256 binds the entire file, not just its named members.
type BackupArtifact struct {
	FormatVersion                int       `json:"format_version"`
	DatabaseScope                string    `json:"database_scope"`
	OmittedTelemetryObservations int64     `json:"omitted_telemetry_observations,omitempty"`
	SnapshotAt                   time.Time `json:"snapshot_at"`
	SchemaVersion                int       `json:"schema_version"`
	Bytes                        uint64    `json:"bytes"`
	SHA256                       string    `json:"sha256"`
}

type BackupFailure struct {
	Stage    string `json:"stage,omitempty"`
	Class    string `json:"class"`
	SQLState string `json:"sqlstate,omitempty"`
}

func backupFailure(err error) *BackupFailure {
	if err == nil {
		return nil
	}
	d := diagnostic.Describe(err)
	return &BackupFailure{Stage: d.Stage, Class: d.Class, SQLState: d.SQLState}
}

type BackupCompletion struct {
	ID       string          `json:"id"`
	At       time.Time       `json:"at"`
	State    string          `json:"state"`
	Artifact *BackupArtifact `json:"artifact,omitempty"`
	Failure  *BackupFailure  `json:"failure,omitempty"`
}

// State describes recorded execution, not current file integrity.
// ArtifactState and ObservedBytes describe a separate current observation.
// No missing completion is interpreted as rollback, failure, liveness or
// success. An independently verified download does not rewrite history.
type BackupEntry struct {
	ID                  string                      `json:"id"`
	Start               *RecoveryOperationStart     `json:"start,omitempty"`
	Schedule            *BackupScheduleAttempt      `json:"schedule,omitempty"`
	ScheduleFailure     *BackupFailure              `json:"schedule_failure,omitempty"`
	DeliveryPlan        *BackupScheduleDeliveryPlan `json:"delivery_plan,omitempty"`
	DeliveryPlanFailure *BackupFailure              `json:"delivery_plan_failure,omitempty"`
	Completion          *BackupCompletion           `json:"completion,omitempty"`
	State               string                      `json:"state"`
	ArtifactState       string                      `json:"artifact_state"`
	ObservedBytes       *uint64                     `json:"observed_bytes,omitempty"`
	RecordFailure       *BackupFailure              `json:"record_failure,omitempty"`
	ArtifactFailure     *BackupFailure              `json:"artifact_failure,omitempty"`
	// Returned only to the invoking caller when terminal record publication
	// fails. This is execution evidence, never a durable catalog result.
	ObservedCompletion *BackupCompletion `json:"observed_completion,omitempty"`
}

type BackupCatalog struct {
	Entries []BackupEntry `json:"entries"`
	// Historical successful completion; availability/integrity is separate.
	LastCompletedID string `json:"last_completed_id,omitempty"`
}

func backupInvalid(stage, message string) error {
	return diagnostic.Known("recovery.backup_catalog."+stage, "validation", errors.New(message))
}

func backupDirectory(catalog, id string) string {
	return filepath.Join(catalog, backupPrefix+id)
}

func artifactSummary(r recovery.ArchiveReceipt) BackupArtifact {
	var omitted int64
	if r.Manifest.Snapshot.OmittedTelemetryObservations != nil {
		omitted = *r.Manifest.Snapshot.OmittedTelemetryObservations
	}
	return BackupArtifact{FormatVersion: r.Manifest.Version, DatabaseScope: r.Manifest.DatabaseScope,
		OmittedTelemetryObservations: omitted, SnapshotAt: r.Manifest.Snapshot.StartedAt, SchemaVersion: r.Manifest.Snapshot.SchemaVersion,
		Bytes: r.Bytes, SHA256: r.SHA256}
}

func validBackupArtifact(a *BackupArtifact) bool {
	return a != nil && a.FormatVersion > 0 && a.DatabaseScope != "" && !a.SnapshotAt.IsZero() &&
		a.SchemaVersion > 0 && a.Bytes > 0 && protocol.ValidDigest(a.SHA256) && a.OmittedTelemetryObservations >= 0 &&
		(a.FormatVersion == recovery.HistoryFormatVersion) == (a.DatabaseScope == string(recovery.WithoutTelemetryHistory)) &&
		(a.OmittedTelemetryObservations == 0 || a.DatabaseScope == string(recovery.WithoutTelemetryHistory))
}

func validBackupCompletion(id string, c BackupCompletion) bool {
	if c.ID != id || c.At.IsZero() || (c.Failure != nil && c.Failure.Class == "") {
		return false
	}
	switch c.State {
	case BackupCompleted:
		return validBackupArtifact(c.Artifact) && c.Failure == nil
	case BackupPublicationUncertain:
		return validBackupArtifact(c.Artifact) && c.Failure != nil
	case BackupFailed:
		return c.Artifact == nil && c.Failure != nil
	default:
		return false
	}
}

// CreateCatalogBackup is the internal on-demand managed backup operation.
// It reuses the exact native snapshot exporter, loaded runtime material,
// native ZIP and existing immutable recovery operation record. The catalog
// is an independently chosen, existing protected local directory. Each
// invocation creates its own record and artifact. No DB schema, delivery,
// scheduler, automatic retention or public UI/API is introduced here.
func (s *Store) CreateCatalogBackup(ctx context.Context, catalog string, material recovery.Material, options BackupOptions) (BackupEntry, error) {
	return s.createScheduledCatalogBackup(ctx, catalog, "", material, options)
}

func (s *Store) createScheduledCatalogBackup(ctx context.Context, catalog, scheduleID string, material recovery.Material, options BackupOptions, deliveries ...BackupDeliverySelection) (BackupEntry, error) {
	return createCatalogBackupForSchedule(ctx, catalog, scheduleID, func(ctx context.Context, path string) (recovery.ArchiveReceipt, error) {
		return s.createRecoveryBundleWithReceipt(ctx, path, material, options)
	}, deliveries...)
}

func createCatalogBackup(ctx context.Context, catalog string, create func(context.Context, string) (recovery.ArchiveReceipt, error)) (BackupEntry, error) {
	return createCatalogBackupForSchedule(ctx, catalog, "", create)
}

func createCatalogBackupForSchedule(ctx context.Context, catalog, scheduleID string, create func(context.Context, string) (recovery.ArchiveReceipt, error), deliveries ...BackupDeliverySelection) (BackupEntry, error) {
	if catalog == "" {
		return BackupEntry{}, backupInvalid("path", "explicit backup catalog directory required")
	}
	if err := ctx.Err(); err != nil {
		return BackupEntry{}, diagnostic.Wrap("recovery.backup_catalog.create", err)
	}
	id := diagnostic.NewRequestID()
	entry := BackupEntry{ID: id, State: BackupOutcomeUnknown, ArtifactState: BackupArtifactUnavailable}
	path, err := filepath.Abs(backupDirectory(catalog, id))
	if err != nil {
		return entry, diagnostic.Wrap("recovery.backup_catalog.path", err)
	}
	j, err := createRecoveryOperationJournal(path, id)
	if err != nil {
		return entry, err
	}
	defer j.root.Close()
	if scheduleID != "" {
		attempt := BackupScheduleAttempt{ID: id, ScheduleID: scheduleID, At: j.start.CreatedAt}
		if err := j.publish(backupScheduleMember, attempt); err != nil {
			return readBackupEntry(j.root, id), err
		}
		if len(deliveries) != 0 {
			plan := BackupScheduleDeliveryPlan{BackupID: id, ScheduleID: scheduleID, Selections: deliveries}
			if err := j.publish(backupDeliveryPlanMember, plan); err != nil {
				return readBackupEntry(j.root, id), err
			}
		}
	}
	r, createErr := create(ctx, filepath.Join(path, backupArchive))
	completion := BackupCompletion{ID: id, At: time.Now().UTC(), State: BackupFailed}
	// Only the trusted publisher can supply a receipt; the native
	// implementation returns it only after a final name was published.
	if r.Bytes != 0 {
		a := artifactSummary(r)
		if err := recovery.ValidateManifest(r.Manifest); err != nil || !validBackupArtifact(&a) {
			createErr = errors.Join(createErr, backupInvalid("receipt", "invalid native backup publication receipt"))
		} else {
			completion.Artifact = &a
		}
	}
	if createErr == nil && completion.Artifact == nil {
		createErr = backupInvalid("receipt", "native backup returned no publication receipt")
	}
	if createErr == nil {
		completion.State = BackupCompleted
	} else if completion.Artifact != nil {
		completion.State = BackupPublicationUncertain
	}
	completion.Failure = backupFailure(createErr)
	// Preserve terminal evidence even after cancellation. If persisting
	// it fails, never delete a usable backup or infer terminal success.
	recordErr := j.publish(recoveryOperationResult, completion)
	entry = readBackupEntry(j.root, id)
	if recordErr != nil {
		entry.ObservedCompletion = &completion
		if entry.RecordFailure == nil {
			entry.RecordFailure = backupFailure(recordErr)
		}
	}
	return entry, errors.Join(createErr, recordErr)
}

func observeBackupArtifact(root *os.Root, entry *BackupEntry) {
	info, err := root.Lstat(backupArchive)
	if errors.Is(err, os.ErrNotExist) {
		entry.ArtifactState = BackupArtifactMissing
		return
	}
	if err != nil {
		entry.ArtifactState = BackupArtifactUnavailable
		entry.ArtifactFailure = backupFailure(diagnostic.Wrap("recovery.backup_catalog.stat_archive", err))
		return
	}
	if !info.Mode().IsRegular() {
		entry.ArtifactState = BackupArtifactInvalid
		entry.ArtifactFailure = backupFailure(backupInvalid("archive_type", "managed backup member is not a regular file"))
		return
	}
	n := uint64(info.Size())
	entry.ObservedBytes = &n
	entry.ArtifactState = BackupArtifactPresent
	if c := entry.Completion; c != nil && c.Artifact != nil && c.Artifact.Bytes != n {
		entry.ArtifactState = BackupArtifactDifferent
	}
}

func readBackupEntry(root *os.Root, id string) BackupEntry {
	e := readBackupEntryRecords(id, func(name string, v any) (bool, error) {
		return readRecoveryOperationEvent(root, name, v)
	})
	observeBackupArtifact(root, &e)
	return e
}

func readBackupEntryRecords(id string, readEvent func(string, any) (bool, error)) (e BackupEntry) {
	e = BackupEntry{ID: id, State: BackupOutcomeUnknown}
	invalidRecord := func(err error) BackupEntry {
		e.State = BackupRecordInvalid
		e.RecordFailure = backupFailure(err)
		return e
	}
	var start RecoveryOperationStart
	ok, err := readEvent(recoveryOperationStart, &start)
	if err != nil {
		return invalidRecord(err)
	}
	if !ok {
		// A reader may see the directory before initialization finishes.
		// Do not claim this invocation has stopped.
		return e
	}
	if start.Version != recoveryOperationVersion || start.ID != id || start.CreatedAt.IsZero() {
		return invalidRecord(backupInvalid("record", "invalid backup start record"))
	}
	e.Start = &start
	// Observe immutable events in reverse publication order: result,
	// delivery plan, then schedule. A later event cannot be observed
	// after an earlier prerequisite was read as absent during ordinary
	// publication. Validate relationships after retaining these reads;
	// invalid optional evidence never erases independent valid evidence.
	var c BackupCompletion
	complete, completionErr := readEvent(recoveryOperationResult, &c)
	var plan BackupScheduleDeliveryPlan
	planned, planErr := readEvent(backupDeliveryPlanMember, &plan)
	var scheduled BackupScheduleAttempt
	if ok, err := readEvent(backupScheduleMember, &scheduled); err != nil {
		e.ScheduleFailure = backupFailure(err)
	} else if ok {
		if scheduled.ID != id || scheduled.ScheduleID == "" || !scheduled.At.Equal(start.CreatedAt) {
			e.ScheduleFailure = backupFailure(backupInvalid("schedule", "invalid backup schedule attempt"))
		} else {
			e.Schedule = &scheduled
		}
	}
	if planErr != nil {
		e.DeliveryPlanFailure = backupFailure(planErr)
	} else if planned {
		if e.Schedule == nil || plan.BackupID != id || plan.ScheduleID != e.Schedule.ScheduleID ||
			len(plan.Selections) == 0 || !validDeliverySelections(plan.Selections) {
			e.DeliveryPlanFailure = backupFailure(backupInvalid("delivery_plan", "invalid backup delivery plan"))
		} else {
			e.DeliveryPlan = &plan
		}
	}
	if completionErr != nil {
		return invalidRecord(completionErr)
	}
	if !complete {
		return e
	}
	if !validBackupCompletion(id, c) {
		return invalidRecord(backupInvalid("record", "invalid backup completion record"))
	}
	e.Completion = &c
	e.State = c.State
	return e
}

func openBackupDirectory(root *os.Root, id string) (*os.Root, error) {
	if !diagnostic.ValidRequestID(id) {
		return nil, backupInvalid("id", "invalid backup identifier")
	}
	name := backupPrefix + id
	info, err := root.Lstat(name)
	if err != nil {
		return nil, diagnostic.Wrap("recovery.backup_catalog.inspect_entry", err)
	}
	if !info.IsDir() {
		return nil, backupInvalid("entry_type", "managed backup entry is not a directory")
	}
	return root.OpenRoot(name)
}

// ListBackupCatalog reads only small immutable records and file metadata,
// not entire archives or the Controller DB. A damaged/unavailable entry
// is reported individually. Unmanaged files and directories are untouched.
// There is no imposed retention, count limit or hidden repair/replay.
func ListBackupCatalog(ctx context.Context, catalog string) (BackupCatalog, error) {
	out := BackupCatalog{Entries: []BackupEntry{}}
	if catalog == "" {
		return out, backupInvalid("path", "explicit backup catalog directory required")
	}
	if err := ctx.Err(); err != nil {
		return out, diagnostic.Wrap("recovery.backup_catalog.list", err)
	}
	root, err := os.OpenRoot(catalog)
	if err != nil {
		return out, diagnostic.Wrap("recovery.backup_catalog.open", err)
	}
	defer root.Close()
	return listBackupCatalogAt(ctx, root)
}

func listBackupCatalogAt(ctx context.Context, root *os.Root) (BackupCatalog, error) {
	out := BackupCatalog{Entries: []BackupEntry{}}
	directory, err := root.Open(".")
	if err != nil {
		return out, diagnostic.Wrap("recovery.backup_catalog.list", err)
	}
	defer directory.Close()
	names, err := directory.ReadDir(-1)
	if err != nil {
		return out, diagnostic.Wrap("recovery.backup_catalog.list", err)
	}
	var latest time.Time
	for _, name := range names {
		if err := ctx.Err(); err != nil {
			return BackupCatalog{}, diagnostic.Wrap("recovery.backup_catalog.list", err)
		}
		id, ok := strings.CutPrefix(name.Name(), backupPrefix)
		if !ok || !diagnostic.ValidRequestID(id) {
			continue
		}
		entryRoot, err := openBackupDirectory(root, id)
		if err != nil {
			out.Entries = append(out.Entries, BackupEntry{ID: id, State: BackupRecordInvalid, ArtifactState: BackupArtifactUnavailable, RecordFailure: backupFailure(err)})
			continue
		}
		entry := readBackupEntry(entryRoot, id)
		entryRoot.Close()
		out.Entries = append(out.Entries, entry)
		if entry.State == BackupCompleted && (entry.Completion.At.After(latest) ||
			(entry.Completion.At.Equal(latest) && id > out.LastCompletedID)) {
			latest = entry.Completion.At
			out.LastCompletedID = id
		}
	}
	sort.Slice(out.Entries, func(i, j int) bool {
		a, b := out.Entries[i], out.Entries[j]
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

type backupContextReader struct {
	ctx context.Context
	r   io.Reader
}

func (r backupContextReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.r.Read(p)
}

// OpenCatalogBackup verifies exact bytes against a previously recorded
// publication receipt and returns the same descriptor, positioned at 0.
// Incomplete/invalid records do not make a valid ordinary ZIP unusable:
// when no trusted receipt exists, fully inspect the opened archive and
// derive new observation evidence without promoting recorded execution.
// Neither case authenticates a sender or authorizes delivery/restore.
// The caller owns the file and must keep its generation stable, including
// during any later transfer. Unmanaged/legacy files retain normal restore.
func OpenCatalogBackup(ctx context.Context, catalog, id string) (file *os.File, entry BackupEntry, artifact BackupArtifact, err error) {
	if catalog == "" {
		return nil, entry, artifact, backupInvalid("path", "explicit backup catalog directory required")
	}
	if e := ctx.Err(); e != nil {
		return nil, entry, artifact, diagnostic.Wrap("recovery.backup_catalog.open_archive", e)
	}
	root, e := os.OpenRoot(catalog)
	if e != nil {
		return nil, entry, artifact, diagnostic.Wrap("recovery.backup_catalog.open", e)
	}
	defer root.Close()
	dir, e := openBackupDirectory(root, id)
	if e != nil {
		return nil, entry, artifact, e
	}
	defer dir.Close()
	return openBackupArchive(ctx, dir, id)
}

// Use the already selected backup directory for the actual opened file.
func openBackupArchive(ctx context.Context, dir *os.Root, id string) (file *os.File, entry BackupEntry, artifact BackupArtifact, err error) {
	entry = readBackupEntry(dir, id)
	f, e := dir.OpenFile(backupArchive, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
	if e != nil {
		return nil, entry, artifact, diagnostic.Wrap("recovery.backup_catalog.open_archive", e)
	}
	defer func() {
		if file == nil {
			f.Close()
		}
	}()
	before, e := f.Stat()
	if e != nil {
		return nil, entry, artifact, diagnostic.Wrap("recovery.backup_catalog.stat_archive", e)
	}
	if !before.Mode().IsRegular() {
		return nil, entry, artifact, backupInvalid("archive_type", "managed backup member is not a regular file")
	}
	// A trusted receipt is sufficient to verify the entire generated
	// archive with one sequential pass. An unrecorded artifact also
	// needs structural and member integrity verification.
	var expected *BackupArtifact
	if entry.Completion != nil {
		expected = entry.Completion.Artifact
	}
	if expected != nil && expected.Bytes != uint64(before.Size()) {
		err := diagnostic.Known("recovery.backup_catalog.archive_changed", "conflict", errors.New("backup size differs from recorded publication"))
		entry.ArtifactState = BackupArtifactDifferent
		entry.ArtifactFailure = backupFailure(err)
		return nil, entry, artifact, err
	}
	if expected == nil {
		m, e := recovery.VerifyArchiveFile(ctx, f)
		if e != nil {
			// Verification may be interrupted or fail due to I/O;
			// do not classify every unsuccessful read as corruption.
			entry.ArtifactFailure = backupFailure(e)
			if entry.ArtifactFailure.Class == "validation" {
				entry.ArtifactState = BackupArtifactBadArchive
			}
			return nil, entry, artifact, e
		}
		artifact = artifactSummary(recovery.ArchiveReceipt{Manifest: m})
	} else {
		artifact = *expected
	}
	h := sha256.New()
	n, e := io.Copy(h, backupContextReader{ctx: ctx, r: f})
	if e != nil {
		return nil, entry, BackupArtifact{}, diagnostic.Wrap("recovery.backup_catalog.hash_archive", e)
	}
	after, e := f.Stat()
	if e != nil {
		return nil, entry, BackupArtifact{}, diagnostic.Wrap("recovery.backup_catalog.stat_archive", e)
	}
	digest := hex.EncodeToString(h.Sum(nil))
	if n != before.Size() || after.Size() != before.Size() || !after.ModTime().Equal(before.ModTime()) ||
		(expected != nil && expected.SHA256 != digest) {
		err := diagnostic.Known("recovery.backup_catalog.archive_changed", "conflict", errors.New("backup bytes differ from recorded publication or changed during verification"))
		entry.ArtifactState = BackupArtifactChanged
		entry.ArtifactFailure = backupFailure(err)
		return nil, entry, BackupArtifact{}, err
	}
	if _, e := f.Seek(0, io.SeekStart); e != nil {
		return nil, entry, BackupArtifact{}, diagnostic.Wrap("recovery.backup_catalog.rewind_archive", e)
	}
	if e := ctx.Err(); e != nil {
		return nil, entry, BackupArtifact{}, diagnostic.Wrap("recovery.backup_catalog.open_archive", e)
	}
	artifact.Bytes, artifact.SHA256 = uint64(n), digest
	entry.ArtifactState = BackupArtifactVerified
	entry.ObservedBytes = &artifact.Bytes
	entry.ArtifactFailure = nil
	return f, entry, artifact, nil
}
