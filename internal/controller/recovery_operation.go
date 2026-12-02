package controller

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/recovery"
	"github.com/jackc/pgx/v5"
)

const (
	recoveryOperationVersion   = 1
	recoveryOperationStart     = "operation.json"
	restoreOperationIntent     = "intent.json"
	recoveryOperationResult    = "result.json"
	recoveryEventStagingPrefix = ".event-"
	recoveryEventStagingSuffix = ".partial"

	// Preparing is an observation of a record without intent/result,
	// not proof that an active invocation will never start.
	RestorePreparing = "preparing"
)

type RecoveryOperationStart struct {
	Version   int       `json:"version"`
	ID        string    `json:"id"`
	CreatedAt time.Time `json:"created_at"`
}

// Intent is published and synced before the native process is launched.
// It contains the verified manifest and freshly matched observation,
// not DSNs, private material, destination native profile settings or
// executable paths. Manifest metadata itself can be sensitive.
type RestoreOperationIntent struct {
	ID     string            `json:"id"`
	At     time.Time         `json:"at"`
	Source recovery.Manifest `json:"source"`
	Target *RestoreTarget    `json:"target"`
}

type RestoreOperationCompletion struct {
	ID                    string         `json:"id"`
	At                    time.Time      `json:"at"`
	State                 string         `json:"state"`
	NativeExitCode        *int           `json:"native_exit_code,omitempty"`
	After                 *RestoreTarget `json:"after,omitempty"`
	RestoredEpoch         string         `json:"restored_epoch,omitempty"`
	RestoredSchemaVersion int            `json:"restored_schema_version,omitempty"`
	FailureStage          string         `json:"failure_stage,omitempty"`
	FailureClass          string         `json:"failure_class,omitempty"`
	FailureSQLState       string         `json:"failure_sqlstate,omitempty"`
}

// RestoreOperation is an immutable recorded execution history. No
// observation turns an uncertain execution into a successful execution.
type RestoreOperation struct {
	Start      RecoveryOperationStart      `json:"start"`
	Intent     *RestoreOperationIntent     `json:"intent,omitempty"`
	Completion *RestoreOperationCompletion `json:"completion,omitempty"`
	State      string                      `json:"state"`
}

type recoveryOperationJournal struct {
	root  *os.Root
	start RecoveryOperationStart
}

// Use a newly created private directory in a trusted, caller-selected
// parent. Its creation is synced before any effect may be admitted.
// Failed/incomplete initialization is retained for inspection, never
// adopted by a later invocation or automatically removed.
func createRestoreOperationJournal(path string) (*recoveryOperationJournal, error) {
	return createRecoveryOperationJournal(path, diagnostic.NewRequestID())
}

func createRecoveryOperationJournal(path, id string) (*recoveryOperationJournal, error) {
	if path == "" {
		return nil, diagnostic.Known("recovery.operation.path", "configuration", errors.New("explicit operation record directory required"))
	}
	absolute, err := filepath.Abs(path)
	if err != nil {
		return nil, diagnostic.Wrap("recovery.operation.path", err)
	}
	parent, err := os.OpenRoot(filepath.Dir(absolute))
	if err != nil {
		return nil, diagnostic.Wrap("recovery.operation.parent", err)
	}
	defer parent.Close()
	return createRecoveryOperationJournalAt(parent, filepath.Base(absolute), id)
}

// Create a new private record within the already opened trusted parent.
func createRecoveryOperationJournalAt(parent *os.Root, name, id string) (*recoveryOperationJournal, error) {
	dir, err := parent.Open(".")
	if err != nil {
		return nil, diagnostic.Wrap("recovery.operation.parent_directory", err)
	}
	defer dir.Close()
	if err := parent.Mkdir(name, 0700); err != nil {
		return nil, diagnostic.Wrap("recovery.operation.create", err)
	}
	root, err := parent.OpenRoot(name)
	if err != nil {
		return nil, diagnostic.Wrap("recovery.operation.open", err)
	}
	j := &recoveryOperationJournal{root: root, start: RecoveryOperationStart{Version: recoveryOperationVersion, ID: id, CreatedAt: time.Now().UTC()}}
	if err := j.publish(recoveryOperationStart, j.start); err != nil {
		root.Close()
		return nil, err
	}
	if err := dir.Sync(); err != nil {
		root.Close()
		return nil, diagnostic.WithDetail("recovery.operation.sync_parent", "publication_uncertain", "operation directory exists; durability not confirmed; no operation started", err)
	}
	return j, nil
}

// Atomic no-replace publication, with the same file and parent sync
// contract as recovery archive publication. Temporary names are unique
// and never interpreted as admitted or completed events by readers.
func (j *recoveryOperationJournal) publish(name string, value any) (err error) {
	tmp := recoveryEventStagingPrefix + diagnostic.NewRequestID() + recoveryEventStagingSuffix
	f, err := j.root.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return diagnostic.Wrap("recovery.operation.create_event", err)
	}
	defer func() {
		if cleanup := j.root.Remove(tmp); cleanup != nil && !errors.Is(cleanup, os.ErrNotExist) {
			err = errors.Join(err, diagnostic.Wrap("recovery.operation.cleanup_event", cleanup))
		}
	}()
	if err := json.NewEncoder(f).Encode(value); err != nil {
		return diagnostic.Wrap("recovery.operation.write_event", errors.Join(err, f.Close()))
	}
	if err := errors.Join(f.Sync(), f.Close()); err != nil {
		return diagnostic.Wrap("recovery.operation.sync_event", err)
	}
	if err := j.root.Link(tmp, name); err != nil {
		return diagnostic.Wrap("recovery.operation.publish_event", err)
	}
	if err := j.root.Remove(tmp); err != nil {
		return diagnostic.WithDetail("recovery.operation.remove_event_staging", "publication_uncertain", "event published; cleanup or durability not confirmed", err)
	}
	d, err := j.root.Open(".")
	if err != nil {
		return diagnostic.Wrap("recovery.operation.open_event_directory", err)
	}
	if err := errors.Join(d.Sync(), d.Close()); err != nil {
		return diagnostic.WithDetail("recovery.operation.sync_event_directory", "publication_uncertain", "event published; directory durability not confirmed", err)
	}
	return nil
}

// RestoreRecoveryDatabaseRecorded is the durable local orchestration
// path. It does not replace the existing internal executor or add an
// exposed interface. A new operation directory is selected explicitly
// per invocation; it is never a resume/retry token for a prior effect.
func RestoreRecoveryDatabaseRecorded(ctx context.Context, archive string, in RestoreDatabaseInput, recordPath string) (RestoreDatabaseResult, error) {
	notStarted := RestoreDatabaseResult{State: RestoreNotStarted}
	if err := ctx.Err(); err != nil {
		return notStarted, diagnostic.Wrap("recovery.operation", err)
	}
	journal, err := createRestoreOperationJournal(recordPath)
	if err != nil {
		return notStarted, err
	}
	defer journal.root.Close()
	result, executionErr := restoreRecoveryDatabase(ctx, archive, in, func(r RestoreDatabaseResult) error {
		return journal.publish(restoreOperationIntent, RestoreOperationIntent{ID: journal.start.ID, At: time.Now().UTC(), Source: r.Source, Target: r.Before})
	})
	completion := RestoreOperationCompletion{ID: journal.start.ID, At: time.Now().UTC(), State: result.State, NativeExitCode: result.NativeExitCode,
		After: result.After, RestoredEpoch: result.RestoredEpoch, RestoredSchemaVersion: result.RestoredSchemaVersion}
	if executionErr != nil {
		d := diagnostic.Describe(executionErr)
		completion.FailureStage, completion.FailureClass, completion.FailureSQLState = d.Stage, d.Class, d.SQLState
	}
	// Persist terminal evidence even on context cancellation. A failed
	// publication does not erase the returned executor state; the earlier
	// intent stays uncertain for a future independent observer.
	if err := journal.publish(recoveryOperationResult, completion); err != nil {
		return result, errors.Join(executionErr, err)
	}
	return result, executionErr
}

func readRecoveryOperationEvent(root *os.Root, name string, v any) (bool, error) {
	// The operation directory is a trusted local record, not archive
	// input. Reject nonregular/foreign member shapes before reading.
	info, err := root.Lstat(name)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, diagnostic.Wrap("recovery.operation.inspect_event", err)
	}
	if !info.Mode().IsRegular() {
		return false, operationInvalid()
	}
	f, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return false, diagnostic.Wrap("recovery.operation.read_event", err)
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil {
		return false, diagnostic.Wrap("recovery.operation.stat_event", err)
	}
	if !opened.Mode().IsRegular() || !os.SameFile(info, opened) {
		return false, operationInvalid()
	}
	decoder := json.NewDecoder(f)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(v); err != nil {
		return false, diagnostic.Wrap("recovery.operation.decode_event", err)
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		return false, operationInvalid()
	}
	return true, nil
}

func operationInvalid() error {
	return diagnostic.Known("recovery.operation.record", "validation", errors.New("invalid or incomplete recovery operation record; inspect protected record before reconciliation"))
}

// ReadRestoreOperation reads the existing immutable events; no locks,
// repair, replay, cleanup or writes occur. Read completion before intent
// so a concurrently published completion cannot outrun its earlier
// intent in this observation. Missing completion is never inferred
// rollback or evidence that a native child has stopped.
func ReadRestoreOperation(path string) (o RestoreOperation, err error) {
	root, err := os.OpenRoot(path)
	if err != nil {
		return o, diagnostic.Wrap("recovery.operation.open_record", err)
	}
	defer root.Close()
	ok, err := readRecoveryOperationEvent(root, recoveryOperationStart, &o.Start)
	if err != nil {
		return o, err
	}
	if !ok || o.Start.Version != recoveryOperationVersion || !diagnostic.ValidRequestID(o.Start.ID) || o.Start.CreatedAt.IsZero() {
		return o, operationInvalid()
	}
	o.State = RestorePreparing
	var completion RestoreOperationCompletion
	complete, err := readRecoveryOperationEvent(root, recoveryOperationResult, &completion)
	if err != nil {
		return o, err
	}
	var intent RestoreOperationIntent
	admitted, err := readRecoveryOperationEvent(root, restoreOperationIntent, &intent)
	if err != nil {
		return o, err
	}
	if admitted {
		if intent.ID != o.Start.ID || intent.At.IsZero() || intent.Target == nil || intent.Target.DatabaseOID == 0 ||
			intent.Target.Database == "" || intent.Target.PostgreSQLVersion <= 0 ||
			intent.Target.ObservedAt.IsZero() || intent.Target.Connection.Endpoint == "" ||
			intent.Target.Connection.Login == "" || intent.Target.Connection.EffectiveRole == "" ||
			intent.Target.NonSystemRelations != 0 || intent.Target.ControllerIdentityRelation {
			return o, operationInvalid()
		}
		if err := recovery.ValidateManifest(intent.Source); err != nil {
			return o, err
		}
		o.Intent = &intent
		o.State = RestoreOutcomeUnknown
	}
	if !complete {
		return o, nil
	}
	if completion.ID != o.Start.ID || completion.At.IsZero() ||
		(completion.State != RestoreIdentityVerified &&
			(completion.RestoredEpoch != "" || completion.RestoredSchemaVersion != 0)) {
		return o, operationInvalid()
	}
	switch completion.State {
	case RestoreNotStarted:
		if completion.NativeExitCode != nil || completion.After != nil {
			return o, operationInvalid()
		}
	case RestoreOutcomeUnknown:
		if !admitted || completion.After != nil ||
			(completion.NativeExitCode != nil && *completion.NativeExitCode == 0) {
			return o, operationInvalid()
		}
	case RestoreUnverified, RestoreIdentityVerified:
		if !admitted || completion.NativeExitCode == nil || *completion.NativeExitCode != 0 {
			return o, operationInvalid()
		}
		if completion.State == RestoreIdentityVerified && (!sameRestoreDatabase(intent.Target, completion.After) ||
			!completion.After.ControllerIdentityRelation || completion.RestoredEpoch != intent.Source.Snapshot.Epoch ||
			completion.RestoredSchemaVersion != intent.Source.Snapshot.SchemaVersion) {
			return o, operationInvalid()
		}
	default:
		return o, operationInvalid()
	}
	o.Completion = &completion
	o.State = completion.State
	return o, nil
}

// ReconcileRestoreOperation is an independently selected read-only
// observation; it never resolves credentials from the journal, opens a
// Store, updates the record or calls pg_restore. Even a matching epoch
// does not establish causality, complete data equality, exclusive
// ownership, process termination or safe writer activation.
func ReconcileRestoreOperation(ctx context.Context, path string, target *pgx.ConnConfig) (RestoreOperation, RestoreIdentityObservation, error) {
	return reconcileRestoreOperationWith(ctx, path, target, nil)
}

func reconcileRestoreOperationWith(ctx context.Context, path string, target *pgx.ConnConfig, observe func(pgx.Tx, string) error) (RestoreOperation, RestoreIdentityObservation, error) {
	o, err := ReadRestoreOperation(path)
	observation := RestoreIdentityObservation{State: RestoreIdentityUnobserved}
	if err != nil {
		return o, observation, err
	}
	if o.Intent == nil || o.State == RestoreNotStarted {
		return o, observation, nil
	}
	if target == nil {
		return o, observation, diagnostic.Known("recovery.operation.target", "configuration", errors.New("explicit independent reconciliation connection required"))
	}
	conn, err := pgx.ConnectConfig(ctx, target.Copy())
	if err != nil {
		return o, observation, diagnostic.Wrap("recovery.operation.connect_target", err)
	}
	defer conn.Close(context.Background())
	observation, err = observeRestoredIdentityWith(ctx, conn, o.Intent.Source, o.Intent.Target, observe)
	return o, observation, err
}
