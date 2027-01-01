package deployment

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/AChWorks/nodrix/internal/artifact"
	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/privatefs"
	"github.com/AChWorks/nodrix/internal/protocol"
	"golang.org/x/sys/unix"
)

// ActivationRequest binds one explicitly admitted local role transition to
// its exact service binding and selected predecessor. It is not authority
// to adopt a unit, mutate a database, or bypass compatibility checks.
type ActivationRequest struct {
	ID       string            `json:"id"`
	Role     Role              `json:"role"`
	Service  string            `json:"service"`
	Previous artifact.Identity `json:"previous"`
	Target   artifact.Identity `json:"target"`
	// Optional independently selected running identity when the previous
	// selector and live process differ after an interrupted activation.
	ExpectedRunning artifact.Identity `json:"expected_running,omitzero"`
	// Preparation binds the caller-selected protected application/configuration
	// and backup policy. Quiesce requests a native offline capture, not a
	// product-wide requirement to stop every service for an upgrade.
	Preparation string `json:"preparation,omitempty"`
	// Explicit restart of the selected service, even when the running bytes
	// already match (for example, to load a changed route configuration).
	Restart bool `json:"restart,omitempty"`
	Quiesce bool `json:"quiesce,omitempty"`
	// Ordinary first installation may require verified persistent service enablement.
	EnableOnBoot bool `json:"enable_on_boot,omitempty"`
}

// ActivationRuntime is the narrow local service boundary. Its implementation
// verifies the independently selected service's native identity on every
// operation. MainPID returns zero only for observed stopped state. Preflight
// verifies state compatibility and rollback preparation without changing
// service state or selectors. Restart rechecks the expected process before
// requesting the native effect. Ready verifies the selected application's
// actual readiness (not merely that the service manager reports active).
// No callbacks come from remote command payloads.
// StatePreparation identifies retained recovery material independently of
// an executable. The application supplies the verified native identity
// (archive bytes or canonical manifest), not a claim of universal rollback.
type StatePreparation struct {
	Kind     string            `json:"kind"`
	Path     string            `json:"path"`
	Identity artifact.Identity `json:"identity"`
}

func (s StatePreparation) valid() bool {
	return s.Kind != "" && filepath.IsAbs(s.Path) && validVersion(s.Identity)
}

type ActivationRuntime struct {
	Service    string
	Role       Role
	Executable string
	Config     string
	// Exact protected configuration bytes observed by the application binder.
	ConfigurationIdentity artifact.Identity
	UnitGeneration        string
	UID, GID              uint32
	MainPID               func(context.Context) (int, error)
	Preflight             func(context.Context, ActivationRequest, Observation) error
	Preparation           string
	// PrepareState captures and validates independently selected native
	// state. On recovery before publication it may capture fresh material
	// but must never overwrite or trust an old unverified backup.
	PrepareState func(context.Context, ActivationRequest, Observation) (StatePreparation, error)
	// Recheck retained native preparation before resuming a not-yet-requested restart.
	VerifyPreparedState func(context.Context, StatePreparation) error
	Stop                func(context.Context, *ProcessEvidence) error
	Restart             func(context.Context, *ProcessEvidence) error
	Ready               func(context.Context, int) error
	// Selected owned native boot enablement, executed only while completing
	// an admitted activation under the existing role lock.
	enableBoot func(context.Context, ProcessEvidence) error
}

type ActivationRecord struct {
	Request          ActivationRequest `json:"request"`
	Phase            string            `json:"phase"`
	PreparedAt       time.Time         `json:"prepared_at"`
	RestartRequested bool              `json:"restart_requested"`
	StopRequested    bool              `json:"stop_requested,omitempty"`
	Backup           *StatePreparation `json:"backup,omitempty"`
	PreviousProcess  *ProcessEvidence  `json:"previous_process,omitempty"`
	VerifiedProcess  *ProcessEvidence  `json:"verified_process,omitempty"`
	VerifiedAt       *time.Time        `json:"verified_at,omitempty"`
}

func activationError(stage, class, detail string) error {
	return diagnostic.Known("deployment.activation_"+stage, class, errors.New(detail))
}

func (p ActivationRequest) validate(runtime ActivationRuntime) error {
	if !protocol.ValidID(p.ID) || (p.Role != AgentRole && p.Role != ControllerRole) ||
		p.Service == "" || p.Service != runtime.Service || p.Role != runtime.Role ||
		p.Preparation != runtime.Preparation || (p.Preparation != "" && !protocol.ValidDigest(p.Preparation)) ||
		(p.Quiesce && p.Preparation == "") || (p.EnableOnBoot && runtime.enableBoot == nil) ||
		(p.ExpectedRunning != (artifact.Identity{}) && !validVersion(p.ExpectedRunning)) ||
		(p.Previous != (artifact.Identity{}) && !validVersion(p.Previous)) || !validVersion(p.Target) ||
		runtime.MainPID == nil || runtime.Ready == nil {
		return activationError("request", "validation", "exact operation, role, service and artifact identities required")
	}
	return nil
}

func activationName(p ActivationRequest) string {
	return ".nodrix-activation-" + protocol.Digest([]byte(p.ID)) + ".json"
}

func readActivation(root *os.Root, name string) (ActivationRecord, error) {
	var out ActivationRecord
	f, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return out, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return out, err
	}
	if !safeStoreEntry(st, false) || st.Mode().Perm() != 0600 || st.Sys().(*syscall.Stat_t).Nlink != 1 {
		return out, activationError("record", "integrity", "foreign activation record")
	}
	d := json.NewDecoder(f)
	d.DisallowUnknownFields()
	if err = d.Decode(&out); err != nil {
		return ActivationRecord{}, diagnostic.Wrap("deployment.activation_read", err)
	}
	var extra json.RawMessage
	if err = d.Decode(&extra); err != io.EOF {
		return ActivationRecord{}, activationError("record", "integrity", "invalid activation record")
	}
	now, err := root.Lstat(name)
	if err != nil {
		return ActivationRecord{}, err
	}
	if !sameObservation(st, now) || out.PreparedAt.IsZero() {
		return ActivationRecord{}, activationError("record", "integrity", "activation record changed or incomplete")
	}
	if out.StopRequested && (!out.Request.Quiesce || out.PreviousProcess == nil) {
		return ActivationRecord{}, activationError("record", "integrity", "inconsistent stop intent")
	}
	if out.Backup != nil && (!out.Backup.valid() || out.Request.Preparation == "") {
		return ActivationRecord{}, activationError("record", "integrity", "invalid preparation evidence")
	}
	switch out.Phase {
	case "preparing":
		if out.Request.Preparation == "" || out.Backup != nil || out.RestartRequested ||
			out.VerifiedProcess != nil || out.VerifiedAt != nil {
			return ActivationRecord{}, activationError("record", "integrity", "inconsistent preparation intent")
		}
	case "prepared":
		if out.RestartRequested || out.VerifiedProcess != nil || out.VerifiedAt != nil {
			return ActivationRecord{}, activationError("record", "integrity", "inconsistent prepared activation")
		}
	case "restart_requested":
		if !out.RestartRequested || out.VerifiedProcess != nil || out.VerifiedAt != nil {
			return ActivationRecord{}, activationError("record", "integrity", "inconsistent restart intent")
		}
	case "verified":
		if out.VerifiedAt == nil || out.VerifiedProcess == nil || out.VerifiedProcess.State != "observed" ||
			out.VerifiedProcess.PID <= 0 || out.VerifiedProcess.StartTicks == "" ||
			out.VerifiedProcess.File == nil || out.VerifiedProcess.File.Identity != out.Request.Target ||
			(out.Request.Restart && (!out.RestartRequested || sameProcessIncarnation(out.PreviousProcess, out.VerifiedProcess))) {
			return ActivationRecord{}, activationError("record", "integrity", "inconsistent activation receipt")
		}
	default:
		return ActivationRecord{}, activationError("record", "integrity", "unknown activation record phase")
	}
	if out.Phase != "preparing" && out.Request.Preparation != "" && out.Backup == nil {
		return ActivationRecord{}, activationError("record", "integrity", "prepared operation lacks native backup evidence")
	}
	return out, nil
}

// ActivationStatus reads a historical or pending local operation without
// consulting, starting or stopping its service. A receipt is not live health.
func (s VersionStore) ActivationStatus(ctx context.Context, id string) (ActivationRecord, error) {
	if !protocol.ValidID(id) {
		return ActivationRecord{}, activationError("status", "validation", "exact operation ID required")
	}
	root, err := s.open(ctx)
	if err != nil {
		return ActivationRecord{}, err
	}
	defer root.Close()
	record, err := readActivation(root, activationName(ActivationRequest{ID: id}))
	if err != nil {
		return ActivationRecord{}, err
	}
	if record.Request.ID != id {
		return ActivationRecord{}, activationError("status", "conflict", "operation identity differs")
	}
	return record, ctx.Err()
}

// Each new phase is published atomically and durably before the next effect.
// Publication uncertainty is returned rather than treated as permission to
// repeat a restart. Only the selected operation file is replaced.
func writeActivation(ctx context.Context, root *os.Root, name string, record ActivationRecord, create bool) (err error) {
	if err = ctx.Err(); err != nil {
		return err
	}
	tmp := ".nodrix-activation-" + diagnostic.NewRequestID() + ".partial"
	if err = privatefs.WriteFile(root, tmp, 0600, func(w io.Writer) error {
		return json.NewEncoder(w).Encode(record)
	}); err != nil {
		// WriteFile may fail after exclusive creation. The private name is
		// invocation-owned unless creation itself reported a conflict.
		if !errors.Is(err, os.ErrExist) {
			cleanup := root.Remove(tmp)
			if cleanup != nil && !errors.Is(cleanup, os.ErrNotExist) {
				err = errors.Join(err, cleanup)
			}
		}
		return diagnostic.Wrap("deployment.activation_stage", err)
	}
	published := false
	defer func() {
		if !published {
			if cleanup := root.Remove(tmp); cleanup != nil {
				err = errors.Join(err, cleanup)
			}
		}
	}()
	if err = ctx.Err(); err != nil {
		return err
	}
	d, err := root.Open(".")
	if err != nil {
		return err
	}
	defer d.Close()
	if create {
		err = unix.Renameat2(int(d.Fd()), tmp, int(d.Fd()), name, unix.RENAME_NOREPLACE)
	} else {
		err = root.Rename(tmp, name)
	}
	if err != nil {
		return diagnostic.Wrap("deployment.activation_publish", err)
	}
	published = true
	if err = d.Sync(); err != nil {
		return diagnostic.WithDetail("deployment.activation_sync", "publication_uncertain", "activation record published; durability unconfirmed; reconcile before any further effect", err)
	}
	return nil
}

func inspectActivationProcess(ctx context.Context, path string, runtime ActivationRuntime) (Observation, error) {
	pid, err := runtime.MainPID(ctx)
	if err != nil {
		return Observation{}, diagnostic.Wrap("deployment.activation_service", err)
	}
	if pid < 0 {
		return Observation{}, activationError("service", "unknown", "invalid main process observation")
	}
	var selected *int
	if pid > 0 {
		selected = &pid
	}
	o, err := Observe(ctx, path, selected)
	if err != nil {
		return o, err
	}
	if pid > 0 && (o.Running == nil || o.Running.State != "observed" || o.Running.File == nil || o.Running.StartTicks == "" || o.Running.BootID == "") {
		return o, activationError("process", "unknown", "exact main process identity unavailable")
	}
	again, err := runtime.MainPID(ctx)
	if err != nil {
		return o, err
	}
	if again != pid {
		return o, activationError("process", "conflict", "main process changed during observation")
	}
	return o, nil
}

func sameProcessIncarnation(a, b *ProcessEvidence) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return a.PID == b.PID && a.StartTicks == b.StartTicks && a.BootID != "" && a.BootID == b.BootID
}

func sameActivationProcess(a, b *ProcessEvidence) bool {
	return sameProcessIncarnation(a, b) && (a == nil || a.File != nil && b.File != nil && *a.File == *b.File)
}

func exactActivated(o Observation, target artifact.Identity) bool {
	return o.Relation == "same_file" && o.Disk.File != nil && o.Disk.File.Identity == target &&
		o.Running != nil && o.Running.File != nil && o.Running.File.Identity == target
}

// Activate implements an explicitly selected independent role switch. The
// caller owns native state preparation, service ownership and authorization.
// Replaying an operation never repeats a possibly invoked native restart;
// it observes the selected running executable and application readiness
// instead. A verified record is a historical receipt, not live health.
func (s VersionStore) Activate(ctx context.Context, p ActivationRequest, runtime ActivationRuntime) (ActivationRecord, error) {
	if err := p.validate(runtime); err != nil {
		return ActivationRecord{}, err
	}
	root, err := s.open(ctx)
	if err != nil {
		return ActivationRecord{}, err
	}
	defer root.Close()
	lock, err := lockRole(root, p.Role)
	if err != nil {
		return ActivationRecord{}, err
	}
	defer lock.Close()
	return s.activateLocked(ctx, root, p, runtime)
}

// Caller holds the role lock and has validated the request. Guided
// recovery keeps this same lock across observation and a compatible
// reverse transition so a competing selection cannot interleave.
func (s VersionStore) activateLocked(ctx context.Context, root *os.Root, p ActivationRequest, runtime ActivationRuntime) (ActivationRecord, error) {
	name := activationName(p)
	executable, _ := s.Executable(p.Role)
	if runtime.Executable != executable {
		return ActivationRecord{}, activationError("request", "validation", "service binding differs from selected role executable")
	}

	record, err := readActivation(root, name)
	if err == nil {
		if record.Request != p {
			return ActivationRecord{}, activationError("replay", "conflict", "operation identity belongs to a different activation")
		}
		// Recover an uncertain directory sync before relying on a receipt.
		if err = privatefs.SyncDirectory(root, "."); err != nil {
			return record, diagnostic.Wrap("deployment.activation_reconcile_sync", err)
		}
		if record.Phase == "verified" {
			return record, nil
		}
		switch record.Phase {
		case "preparing":
			return s.prepareActivationState(ctx, root, name, record, executable, runtime)
		case "prepared":
			return s.resumePreparedActivation(ctx, root, name, record, executable, runtime)
		}
		return s.finishActivation(ctx, root, name, record, executable, runtime)
	}
	if !errors.Is(err, os.ErrNotExist) {
		return ActivationRecord{}, diagnostic.Wrap("deployment.activation_read", err)
	}
	before, err := s.initialActivationObservation(ctx, root, p, runtime, executable)
	if err != nil {
		return ActivationRecord{}, err
	}

	record = ActivationRecord{Request: p, Phase: "prepared", PreparedAt: time.Now().UTC(), PreviousProcess: before.Running}
	if p.Preparation != "" {
		record.Phase = "preparing"
		record.StopRequested = p.Quiesce && before.Running != nil
	}
	if err = writeActivation(ctx, root, name, record, true); err != nil {
		return record, err
	}
	if record.Phase == "preparing" {
		var stopErr error
		if record.StopRequested {
			// Persist the intent before requesting a stop. A lost reply can
			// be reconciled from a positively observed stopped service.
			stopErr = runtime.Stop(ctx, before.Running)
		}
		out, err := s.prepareActivationState(ctx, root, name, record, executable, runtime)
		if err != nil {
			return out, errors.Join(diagnostic.Wrap("deployment.activation_stop", stopErr), err)
		}
		return out, nil
	}
	return s.applyPreparedActivation(ctx, root, name, record, executable, p.Previous.SHA256, before.Running, runtime)
}

// ActivationPreview distinguishes a new read-only preflight from a retained
// operation. Neither is admission to execute; preparation, native effects,
// and readiness are still evaluated by Activate under the role lock.
type ActivationPreview struct {
	Request     ActivationRequest `json:"request"`
	State       string            `json:"state"`
	Observation *Observation      `json:"observation,omitempty"`
	Record      *ActivationRecord `json:"record,omitempty"`
}

func (s VersionStore) PreviewActivation(ctx context.Context, p ActivationRequest, runtime ActivationRuntime) (ActivationPreview, error) {
	out := ActivationPreview{Request: p, State: "unqualified"}
	if err := p.validate(runtime); err != nil {
		return out, err
	}
	root, err := s.open(ctx)
	if err != nil {
		return out, err
	}
	defer root.Close()
	lock, err := lockRole(root, p.Role)
	if err != nil {
		return out, err
	}
	defer lock.Close()
	executable, _ := s.Executable(p.Role)
	if runtime.Executable != executable {
		return out, activationError("request", "validation", "service binding differs from selected role executable")
	}
	record, err := readActivation(root, activationName(p))
	if err == nil {
		if record.Request != p {
			return out, activationError("replay", "conflict", "operation identity belongs to a different activation")
		}
		out.State, out.Record = "recorded", &record
		return out, ctx.Err()
	}
	if !errors.Is(err, os.ErrNotExist) {
		return out, diagnostic.Wrap("deployment.activation_read", err)
	}
	o, err := s.initialActivationObservation(ctx, root, p, runtime, executable)
	if err != nil {
		return out, err
	}
	out.State, out.Observation = "preflight_passed", &o
	return out, nil
}

// Share the exact initial admission checks between preview and activation.
// The caller holds the role lock. No record, selection, stop, backup,
// restart or readiness effect is performed here.
func (s VersionStore) initialActivationObservation(ctx context.Context, root *os.Root, p ActivationRequest, runtime ActivationRuntime, executable string) (Observation, error) {
	if runtime.Preflight == nil || runtime.Restart == nil ||
		(p.Preparation != "" && runtime.PrepareState == nil) || (p.Quiesce && runtime.Stop == nil) {
		return Observation{}, activationError("request", "validation", "selected local preparation and service activation functions required")
	}
	selected, err := readSelection(root, p.Role)
	if err != nil {
		return Observation{}, err
	}
	if selected != p.Previous.SHA256 {
		return Observation{}, activationError("predecessor", "conflict", "selected predecessor changed")
	}
	if p.Previous != (artifact.Identity{}) {
		if err = inspectVersion(ctx, root, p.Previous); err != nil {
			return Observation{}, err
		}
	}
	if err = inspectVersion(ctx, root, p.Target); err != nil {
		return Observation{}, err
	}
	before, err := inspectActivationProcess(ctx, executable, runtime)
	if err != nil {
		return Observation{}, err
	}
	if p.ExpectedRunning != (artifact.Identity{}) {
		if before.Running == nil || before.Running.File.Identity != p.ExpectedRunning {
			return Observation{}, activationError("predecessor", "conflict", "running executable differs from explicitly selected recovery identity")
		}
		if err = inspectVersion(ctx, root, p.ExpectedRunning); err != nil {
			return Observation{}, err
		}
	} else if before.Running != nil && (selected == "" ||
		(before.Running.File.Identity != p.Previous && before.Running.File.Identity != p.Target)) {
		return Observation{}, activationError("predecessor", "conflict", "running executable does not match the selected predecessor or target")
	}
	if err = runtime.Preflight(ctx, p, before); err != nil {
		return Observation{}, diagnostic.Wrap("deployment.activation_preflight", err)
	}
	afterPreflight, err := inspectActivationProcess(ctx, executable, runtime)
	if err != nil {
		return Observation{}, err
	}
	if !sameActivationProcess(before.Running, afterPreflight.Running) {
		return Observation{}, activationError("preflight", "conflict", "main process changed during preparation")
	}

	return before, ctx.Err()
}

// Reconciliation of preparation never repeats a possibly invoked Stop.
// A verified stopped Agent can safely capture fresh state again before
// selection; an online capture requires the same predecessor incarnation.
func (s VersionStore) prepareActivationState(ctx context.Context, root *os.Root, name string, record ActivationRecord, executable string, runtime ActivationRuntime) (ActivationRecord, error) {
	p := record.Request
	if runtime.PrepareState == nil || runtime.Preflight == nil || runtime.Restart == nil {
		return record, activationError("preparation", "validation", "selected preparation consumer unavailable")
	}
	selected, err := readSelection(root, p.Role)
	if err != nil {
		return record, err
	}
	if selected != p.Previous.SHA256 {
		return record, activationError("preparation", "conflict", "predecessor selection changed before native state capture")
	}
	if validVersion(p.Previous) {
		if err = inspectVersion(ctx, root, p.Previous); err != nil {
			return record, err
		}
	}
	if err = inspectVersion(ctx, root, p.Target); err != nil {
		return record, err
	}
	before, err := inspectActivationProcess(ctx, executable, runtime)
	if err != nil {
		return record, err
	}
	if p.Quiesce {
		if before.Running != nil {
			return record, activationError("preparation", "unknown", "selected service not observed stopped; do not repeat an uncertain stop")
		}
	} else if !sameActivationProcess(before.Running, record.PreviousProcess) {
		return record, activationError("preparation", "conflict", "online predecessor changed before state capture")
	}
	// Revalidate the selected configuration after any interruption/stop,
	// before invoking the state consumer.
	if err = runtime.Preflight(ctx, p, before); err != nil {
		return record, diagnostic.Wrap("deployment.activation_preflight", err)
	}
	backup, err := runtime.PrepareState(ctx, p, before)
	if err != nil {
		return record, diagnostic.Wrap("deployment.activation_prepare_state", err)
	}
	if !backup.valid() {
		return record, activationError("preparation", "integrity", "native preparation evidence incomplete")
	}
	after, err := inspectActivationProcess(ctx, executable, runtime)
	if err != nil {
		return record, err
	}
	if !sameActivationProcess(before.Running, after.Running) {
		return record, activationError("preparation", "conflict", "service changed during native state capture")
	}
	record.Phase, record.Backup, record.PreparedAt = "prepared", &backup, time.Now().UTC()
	if err = writeActivation(ctx, root, name, record, false); err != nil {
		return record, err
	}
	return s.applyPreparedActivation(ctx, root, name, record, executable, p.Previous.SHA256, after.Running, runtime)
}

// A durable prepared record has not yet published any restart intent.
// Resume only the selected predecessor/target and unchanged process. Once
// restart intent exists, the separate finish path remains observation-only.
func (s VersionStore) resumePreparedActivation(ctx context.Context, root *os.Root, name string, record ActivationRecord, executable string, runtime ActivationRuntime) (ActivationRecord, error) {
	p := record.Request
	selected, err := readSelection(root, p.Role)
	if err != nil {
		return record, err
	}
	if selected != p.Previous.SHA256 && selected != p.Target.SHA256 {
		return record, activationError("reconcile", "conflict", "selection changed outside the prepared activation")
	}
	if err = inspectVersion(ctx, root, p.Target); err != nil {
		return record, err
	}
	before, err := inspectActivationProcess(ctx, executable, runtime)
	if err != nil {
		return record, err
	}
	if !p.Restart && selected == p.Target.SHA256 && exactActivated(before, p.Target) {
		return s.finishActivation(ctx, root, name, record, executable, runtime)
	}
	expected := record.PreviousProcess
	if p.Quiesce {
		expected = nil
	}
	if !sameActivationProcess(expected, before.Running) {
		return record, activationError("reconcile", "conflict", "prepared predecessor process changed; inspect before further effects")
	}
	if runtime.Preflight == nil || runtime.Restart == nil {
		return record, activationError("request", "validation", "selected local preparation and activation functions required")
	}
	if validVersion(p.Previous) {
		if err = inspectVersion(ctx, root, p.Previous); err != nil {
			return record, err
		}
	}
	if err = runtime.Preflight(ctx, p, before); err != nil {
		return record, diagnostic.Wrap("deployment.activation_preflight", err)
	}
	if record.Backup != nil && runtime.VerifyPreparedState != nil {
		if err = runtime.VerifyPreparedState(ctx, *record.Backup); err != nil {
			return record, diagnostic.Wrap("deployment.activation_prepared_backup", err)
		}
	}
	after, err := inspectActivationProcess(ctx, executable, runtime)
	if err != nil {
		return record, err
	}
	if !sameActivationProcess(before.Running, after.Running) {
		return record, activationError("reconcile", "conflict", "service changed during prepared replay")
	}
	return s.applyPreparedActivation(ctx, root, name, record, executable, selected, after.Running, runtime)
}

func (s VersionStore) applyPreparedActivation(ctx context.Context, root *os.Root, name string, record ActivationRecord, executable, selected string, expected *ProcessEvidence, runtime ActivationRuntime) (ActivationRecord, error) {
	p := record.Request
	selection, err := s.selectLocked(ctx, root, p.Role, selected, p.Target)
	if err != nil || !selection.Durable {
		return record, errors.Join(err, activationError("selection", "unknown", "durable target selection not established"))
	}
	after, err := inspectActivationProcess(ctx, executable, runtime)
	if err != nil {
		return record, err
	}
	if !p.Restart && exactActivated(after, p.Target) {
		return s.finishActivation(ctx, root, name, record, executable, runtime)
	}
	if !sameActivationProcess(expected, after.Running) {
		return record, activationError("restart", "conflict", "main process changed before native activation")
	}
	record.Phase, record.RestartRequested = "restart_requested", true
	if err = writeActivation(ctx, root, name, record, false); err != nil {
		return record, err
	}
	if err = ctx.Err(); err != nil {
		return record, err
	}
	// Even a failed/lost reply may have started the selected service. The
	// durable restart intent means replay will never blindly repeat it.
	restartErr := runtime.Restart(ctx, after.Running)
	out, err := s.finishActivation(ctx, root, name, record, executable, runtime)
	if err != nil {
		return out, errors.Join(diagnostic.Wrap("deployment.activation_restart", restartErr), err)
	}
	return out, nil
}

// VerifyActivationReadiness observes current health of an already verified
// activation. A historical receipt is not evidence that its service is
// still running. No restart, state change or receipt rewrite is implied.
func (s VersionStore) VerifyActivationReadiness(ctx context.Context, p ActivationRequest, runtime ActivationRuntime) (ProcessEvidence, error) {
	if err := p.validate(runtime); err != nil {
		return ProcessEvidence{}, err
	}
	root, err := s.open(ctx)
	if err != nil {
		return ProcessEvidence{}, err
	}
	defer root.Close()
	lock, err := lockRole(root, p.Role)
	if err != nil {
		return ProcessEvidence{}, err
	}
	defer lock.Close()
	record, err := readActivation(root, activationName(p))
	if err != nil {
		return ProcessEvidence{}, err
	}
	executable, _ := s.Executable(p.Role)
	if record.Request != p || record.Phase != "verified" || runtime.Executable != executable {
		return ProcessEvidence{}, activationError("readiness", "conflict", "select an exact verified activation and service binding")
	}
	return verifyActivatedProcess(ctx, root, p, executable, runtime)
}

// Caller holds the role lock. Reuse this same fresh identity and
// application readiness qualification when completing an activation.
func verifyActivatedProcess(ctx context.Context, root *os.Root, p ActivationRequest, executable string, runtime ActivationRuntime) (ProcessEvidence, error) {
	selected, err := readSelection(root, p.Role)
	if err != nil {
		return ProcessEvidence{}, err
	}
	if selected != p.Target.SHA256 {
		return ProcessEvidence{}, activationError("reconcile", "conflict", "selected target not established; inspect before further effects")
	}
	if err = inspectVersion(ctx, root, p.Target); err != nil {
		return ProcessEvidence{}, err
	}
	o, err := inspectActivationProcess(ctx, executable, runtime)
	if err != nil {
		return ProcessEvidence{}, err
	}
	if !exactActivated(o, p.Target) {
		return ProcessEvidence{}, activationError("reconcile", "unknown", "selected target not verified as the running service")
	}
	if err = runtime.Ready(ctx, o.Running.PID); err != nil {
		return ProcessEvidence{}, diagnostic.Wrap("deployment.activation_readiness", err)
	}
	again, err := inspectActivationProcess(ctx, executable, runtime)
	if err != nil {
		return ProcessEvidence{}, err
	}
	if !exactActivated(again, p.Target) || !sameActivationProcess(o.Running, again.Running) {
		return ProcessEvidence{}, activationError("reconcile", "conflict", "service incarnation changed during readiness verification")
	}
	selected, err = readSelection(root, p.Role)
	if err != nil {
		return ProcessEvidence{}, err
	}
	if selected != p.Target.SHA256 {
		return ProcessEvidence{}, activationError("reconcile", "conflict", "target selection changed during readiness verification")
	}
	return *again.Running, nil
}

func (s VersionStore) finishActivation(ctx context.Context, root *os.Root, name string, record ActivationRecord, executable string, runtime ActivationRuntime) (ActivationRecord, error) {
	process, err := verifyActivatedProcess(ctx, root, record.Request, executable, runtime)
	if err != nil {
		return record, err
	}
	// Exact executable identity and local readiness alone cannot establish
	// a requested same-version restart. An unsuccessful or lost restart
	// that left the original process alive remains unresolved.
	if record.Request.Restart && (!record.RestartRequested || sameProcessIncarnation(record.PreviousProcess, &process)) {
		return record, activationError("restart", "unknown", "selected service restart not observed; inspect the current process before another explicit action")
	}
	if record.Request.EnableOnBoot {
		if err = runtime.enableBoot(ctx, process); err != nil {
			return record, diagnostic.Wrap("deployment.activation_enablement", err)
		}
		current, e := verifyActivatedProcess(ctx, root, record.Request, executable, runtime)
		if e != nil {
			return record, e
		}
		if !sameActivationProcess(&process, &current) {
			return record, activationError("enablement", "conflict", "service incarnation changed during boot enablement")
		}
		process = current
	}
	// Historical receipt is published only after positive native and
	// application evidence for the same selected service incarnation.
	now := time.Now().UTC()
	verified := record
	verified.Phase, verified.VerifiedAt, verified.VerifiedProcess = "verified", &now, &process
	if err = writeActivation(ctx, root, name, verified, false); err != nil {
		return record, err
	}
	return verified, nil
}
