package deployment

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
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
}

// ActivationRuntime is the narrow local service boundary. Its implementation
// verifies the independently selected service's native identity on every
// operation. MainPID returns zero only for observed stopped state. Preflight
// verifies state compatibility and rollback preparation without changing
// service state or selectors. Restart rechecks the expected process before
// requesting the native effect. Ready verifies the selected application's
// actual readiness (not merely that the service manager reports active).
// No callbacks come from remote command payloads.
type ActivationRuntime struct {
	Service    string
	Role       Role
	Executable string
	MainPID    func(context.Context) (int, error)
	Preflight  func(context.Context, ActivationRequest, Observation) error
	Restart    func(context.Context, *ProcessEvidence) error
	Ready      func(context.Context, int) error
}

type ActivationRecord struct {
	Request          ActivationRequest `json:"request"`
	Phase            string            `json:"phase"`
	PreparedAt       time.Time         `json:"prepared_at"`
	RestartRequested bool              `json:"restart_requested"`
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
	switch out.Phase {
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
			out.VerifiedProcess.File == nil || out.VerifiedProcess.File.Identity != out.Request.Target {
			return ActivationRecord{}, activationError("record", "integrity", "inconsistent activation receipt")
		}
	default:
		return ActivationRecord{}, activationError("record", "integrity", "unknown activation record phase")
	}
	return out, nil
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
	if pid > 0 && (o.Running == nil || o.Running.State != "observed" || o.Running.File == nil || o.Running.StartTicks == "") {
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

func sameActivationProcess(a, b *ProcessEvidence) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return a.PID == b.PID && a.StartTicks == b.StartTicks && a.File != nil && b.File != nil && *a.File == *b.File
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
		return s.finishActivation(ctx, root, name, record, executable, runtime)
	}
	if !errors.Is(err, os.ErrNotExist) {
		return ActivationRecord{}, diagnostic.Wrap("deployment.activation_read", err)
	}
	if runtime.Preflight == nil || runtime.Restart == nil {
		return ActivationRecord{}, activationError("request", "validation", "local preflight and service activation functions required")
	}
	selected, err := readSelection(root, p.Role)
	if err != nil {
		return ActivationRecord{}, err
	}
	if selected != p.Previous.SHA256 {
		return ActivationRecord{}, activationError("predecessor", "conflict", "selected predecessor changed")
	}
	if p.Previous != (artifact.Identity{}) {
		if err = inspectVersion(ctx, root, p.Previous); err != nil {
			return ActivationRecord{}, err
		}
	}
	if err = inspectVersion(ctx, root, p.Target); err != nil {
		return ActivationRecord{}, err
	}
	before, err := inspectActivationProcess(ctx, executable, runtime)
	if err != nil {
		return ActivationRecord{}, err
	}
	if p.ExpectedRunning != (artifact.Identity{}) {
		if before.Running == nil || before.Running.File.Identity != p.ExpectedRunning {
			return ActivationRecord{}, activationError("predecessor", "conflict", "running executable differs from explicitly selected recovery identity")
		}
		if err = inspectVersion(ctx, root, p.ExpectedRunning); err != nil {
			return ActivationRecord{}, err
		}
	} else if before.Running != nil && (selected == "" ||
		(before.Running.File.Identity != p.Previous && before.Running.File.Identity != p.Target)) {
		return ActivationRecord{}, activationError("predecessor", "conflict", "running executable does not match the selected predecessor or target")
	}
	if err = runtime.Preflight(ctx, p, before); err != nil {
		return ActivationRecord{}, diagnostic.Wrap("deployment.activation_preflight", err)
	}
	afterPreflight, err := inspectActivationProcess(ctx, executable, runtime)
	if err != nil {
		return ActivationRecord{}, err
	}
	if !sameActivationProcess(before.Running, afterPreflight.Running) {
		return ActivationRecord{}, activationError("preflight", "conflict", "main process changed during preparation")
	}

	record = ActivationRecord{Request: p, Phase: "prepared", PreparedAt: time.Now().UTC(), PreviousProcess: before.Running}
	if err = writeActivation(ctx, root, name, record, true); err != nil {
		return record, err
	}
	selection, err := s.selectLocked(ctx, root, p.Role, p.Previous.SHA256, p.Target)
	if err != nil || !selection.Durable {
		return record, errors.Join(err, activationError("selection", "unknown", "durable target selection not established"))
	}
	after, err := inspectActivationProcess(ctx, executable, runtime)
	if err != nil {
		return record, err
	}
	if exactActivated(after, p.Target) {
		return s.finishActivation(ctx, root, name, record, executable, runtime)
	}
	if !sameActivationProcess(before.Running, after.Running) {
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

func (s VersionStore) finishActivation(ctx context.Context, root *os.Root, name string, record ActivationRecord, executable string, runtime ActivationRuntime) (ActivationRecord, error) {
	selected, err := readSelection(root, record.Request.Role)
	if err != nil {
		return record, err
	}
	if selected != record.Request.Target.SHA256 {
		return record, activationError("reconcile", "conflict", "selected target not established; inspect before further effects")
	}
	if err = inspectVersion(ctx, root, record.Request.Target); err != nil {
		return record, err
	}
	o, err := inspectActivationProcess(ctx, executable, runtime)
	if err != nil {
		return record, err
	}
	if !exactActivated(o, record.Request.Target) {
		return record, activationError("reconcile", "unknown", "selected target not verified as the running service")
	}
	if err = runtime.Ready(ctx, o.Running.PID); err != nil {
		return record, diagnostic.Wrap("deployment.activation_readiness", err)
	}
	again, err := inspectActivationProcess(ctx, executable, runtime)
	if err != nil {
		return record, err
	}
	if !exactActivated(again, record.Request.Target) || !sameActivationProcess(o.Running, again.Running) {
		return record, activationError("reconcile", "conflict", "service incarnation changed during readiness verification")
	}
	selected, err = readSelection(root, record.Request.Role)
	if err != nil {
		return record, err
	}
	if selected != record.Request.Target.SHA256 {
		return record, activationError("reconcile", "conflict", "target selection changed during readiness verification")
	}
	// Historical receipt is published only after positive native and
	// application evidence for the same selected service incarnation.
	now := time.Now().UTC()
	verified := record
	verified.Phase, verified.VerifiedAt, verified.VerifiedProcess = "verified", &now, again.Running
	if err = writeActivation(ctx, root, name, verified, false); err != nil {
		return record, err
	}
	return verified, nil
}
