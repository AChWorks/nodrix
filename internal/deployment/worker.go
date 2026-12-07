package deployment

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"github.com/AChWorks/nodrix/internal/artifact"
	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/privatefs"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// WorkerSubmission is local manager admission evidence, never an
// activation receipt. The independently durable activation operation
// remains the source of truth for progress and native effects.
type WorkerSubmission struct {
	Operation    string            `json:"operation"`
	Unit         string            `json:"unit"`
	Plan         string            `json:"plan"`
	PlanIdentity artifact.Identity `json:"plan_identity"`
	Worker       artifact.Identity `json:"worker"`
	State        string            `json:"state"`
	Job          string            `json:"job,omitempty"`
}

type workerPlanIdentity struct {
	Operation string            `json:"operation"`
	Worker    artifact.Identity `json:"worker"`
	Plan      artifact.Identity `json:"plan"`
}

const workerPlanFile = "plan.json"
const workerIdentityFile = "identity.json"

func workerUnit(store, operation string) string {
	raw, _ := json.Marshal([2]string{store, operation})
	return "nodrix-deployment-" + protocol.Digest(raw) + ".service"
}

// ScheduleWorker admits only a caller-selected immutable worker and
// privately published activation plan. The local caller already owns
// authority to request the selected deployment. This starts a separate
// transient systemd service, never a subprocess in the updating service
// or a new remote execution/privilege interface.
func (s VersionStore) ScheduleWorker(ctx context.Context, operation string, worker artifact.Identity, plan []byte, busctl string) (WorkerSubmission, error) {
	client, err := selectedNativeClient(busctl, "busctl")
	if err != nil {
		return WorkerSubmission{}, diagnostic.Wrap("deployment.worker_bus_client", err)
	}
	return s.scheduleWorker(ctx, operation, worker, plan, client, nativeSystemdCommand)
}

// PrepareWorkerPlan publishes and verifies the exact private plan without
// asking the service manager to run anything. The Agent binds that intent
// to its existing journal before remote scheduling.
func (s VersionStore) PrepareWorkerPlan(ctx context.Context, operation string, worker artifact.Identity, plan []byte) (WorkerSubmission, error) {
	out, _, err := s.prepareWorkerPlan(ctx, operation, worker, plan)
	return out, err
}

func (s VersionStore) prepareWorkerPlan(ctx context.Context, operation string, worker artifact.Identity, plan []byte) (WorkerSubmission, artifact.Identity, error) {
	if !protocol.ValidID(operation) || !validVersion(worker) || len(plan) == 0 {
		return WorkerSubmission{}, artifact.Identity{}, activationError("worker", "validation", "exact local operation, worker and plan required")
	}
	if _, err := s.VerifiedExecutable(ctx, worker); err != nil {
		return WorkerSubmission{}, artifact.Identity{}, err
	}
	identity, err := artifact.Hash(ctx, bytes.NewReader(plan))
	if err != nil {
		return WorkerSubmission{}, artifact.Identity{}, err
	}
	unit := workerUnit(s.directory, operation)
	dir := filepath.Join(s.directory, "."+strings.TrimSuffix(unit, ".service"))
	out := WorkerSubmission{Operation: operation, Unit: unit, Plan: filepath.Join(dir, workerPlanFile), PlanIdentity: identity, Worker: worker, State: "not_submitted"}
	selection := workerPlanIdentity{Operation: operation, Worker: worker, Plan: identity}
	_, err = s.publishWorkerPlan(ctx, dir, selection, plan)
	return out, identity, err
}

func (s VersionStore) scheduleWorker(ctx context.Context, operation string, worker artifact.Identity, plan []byte, client string, run func(context.Context, string, ...string) ([]byte, error)) (WorkerSubmission, error) {
	out, identity, err := s.prepareWorkerPlan(ctx, operation, worker, plan)
	if err != nil {
		return out, err
	}
	// Verify the worker again after plan publication. The protected
	// immutable path is independent of every mutable role selector.
	executable, err := s.VerifiedExecutable(ctx, worker)
	if err != nil {
		return out, err
	}
	if err = ctx.Err(); err != nil {
		return out, err
	}
	out.State = "submission_unconfirmed"
	// StartTransientUnit returns a manager job, not service completion.
	// "fail" never replaces a pre-existing unit/job. The same operation
	// always has the same name; retries after collection still use the
	// original private plan and activation's own idempotence boundary.
	raw, err := run(ctx, client, workerBusArgs(out.Unit, executable, out.Plan, identity.SHA256, uint32(os.Geteuid()), uint32(os.Getegid()))...)
	if err != nil {
		return out, diagnostic.WithDetail("deployment.worker_submit", "unknown", "native worker admission unconfirmed; inspect the selected unit and activation operation before retrying", err)
	}
	v, err := decodeBusValue(raw)
	if err != nil {
		return out, err
	}
	var job string
	if v.Type != "o" || len(v.Data) != 1 || json.Unmarshal(v.Data[0], &job) != nil ||
		!strings.HasPrefix(job, "/org/freedesktop/systemd1/job/") {
		return out, activationError("worker_submit", "unknown", "native worker job identity unavailable")
	}
	id := strings.TrimPrefix(job, "/org/freedesktop/systemd1/job/")
	if n, err := strconv.ParseUint(id, 10, 64); err != nil || n == 0 {
		return out, activationError("worker_submit", "unknown", "native worker job identity unavailable")
	}
	out.State, out.Job = "submitted", job
	return out, nil
}

// StartTransientUnit uses typed D-Bus properties, not a shell, textual
// unit parser, environment inheritance request or an arbitrary command.
// The executable path is a separate field; native ExecStart expands
// dollar variables in argv, so encode literal dollars using the existing
// systemd ExecStart escaping convention. Keep the actual invoking account.
func workerBusArgs(unit, executable, plan, digest string, uid, gid uint32) []string {
	literal := func(s string) string { return strings.ReplaceAll(s, "$", "$$") }
	return []string{
		"--system", "--json=short", "--allow-interactive-authorization=no", "--",
		"call", managerService, "/org/freedesktop/systemd1", managerService + ".Manager", "StartTransientUnit",
		"ssa(sv)a(sa(sv))", unit, "fail", "7",
		"Description", "s", "NODRIX local deployment worker",
		"Type", "s", "oneshot",
		"User", "s", strconv.FormatUint(uint64(uid), 10),
		"Group", "s", strconv.FormatUint(uint64(gid), 10),
		"CollectMode", "s", "inactive-or-failed",
		"UMask", "u", "63",
		"ExecStart", "a(sasb)", "1", executable, "6", literal(executable), "deployment-worker", "-plan", literal(plan), "-plan-sha256", digest, "false",
		"0",
	}
}

// WorkerPlan reads the exact existing protected submission intent, never
// the manager state. It contains local material and must stay local.
func (s VersionStore) WorkerPlan(ctx context.Context, operation string) (artifact.Identity, []byte, error) {
	out, raw, err := s.observeWorkerPlan(ctx, operation)
	return out.Worker, raw, err
}

// ObserveWorkerPlan locates the exact private plan and verifies the selected
// executable independently of its role pointer. It reports retained intent,
// not whether the native manager was ever asked to schedule it, or a current
// activation result. No file, lock or service is created.
func (s VersionStore) ObserveWorkerPlan(ctx context.Context, operation string) (WorkerSubmission, error) {
	out, _, err := s.observeWorkerPlan(ctx, operation)
	if err != nil {
		return out, err
	}
	_, err = s.VerifiedExecutable(ctx, out.Worker)
	return out, err
}

func (s VersionStore) observeWorkerPlan(ctx context.Context, operation string) (WorkerSubmission, []byte, error) {
	if !protocol.ValidID(operation) {
		return WorkerSubmission{}, nil, activationError("worker_plan", "validation", "exact operation required")
	}
	unit := workerUnit(s.directory, operation)
	dir := filepath.Join(s.directory, "."+strings.TrimSuffix(unit, ".service"))
	retained, raw, err := readWorkerPlan(ctx, dir)
	if err != nil {
		return WorkerSubmission{}, nil, err
	}
	if retained.Operation != operation {
		return WorkerSubmission{}, nil, activationError("worker_plan", "conflict", "operation identity differs")
	}
	return WorkerSubmission{Operation: operation, Unit: unit, Plan: filepath.Join(dir, workerPlanFile), PlanIdentity: retained.Plan, Worker: retained.Worker, State: "plan_retained"}, raw, nil
}

func (s VersionStore) publishWorkerPlan(ctx context.Context, dir string, selection workerPlanIdentity, plan []byte) (created bool, err error) {
	_, err = os.Lstat(dir)
	if errors.Is(err, os.ErrNotExist) {
		created, err = privatefs.Publish(ctx, dir, "deployment.worker_plan", ".nodrix-worker-", func(root *os.Root, _ string) error {
			if err := privatefs.WriteFile(root, workerPlanFile, 0600, func(w io.Writer) error {
				_, err := w.Write(plan)
				return err
			}); err != nil {
				return err
			}
			return privatefs.WriteFile(root, workerIdentityFile, 0600, func(w io.Writer) error {
				return json.NewEncoder(w).Encode(selection)
			})
		})
	}
	// A concurrent exact publication may have won. Verify its contents;
	// publication uncertainty otherwise requires explicit reconciliation.
	if err != nil && !errors.Is(err, os.ErrExist) {
		return created, err
	}
	retained, raw, err := readWorkerPlan(ctx, dir)
	if err != nil {
		return created, err
	}
	if retained != selection || !bytes.Equal(raw, plan) {
		return created, activationError("worker_plan", "conflict", "operation already has a different selected worker or plan")
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return created, err
	}
	defer root.Close()
	if err = privatefs.SyncDirectory(root, "."); err != nil {
		return created, err
	}
	// Recover a possibly uncertain publication of this exact plan before
	// asking the native manager to start a worker.
	store, err := s.open(ctx)
	if err != nil {
		return created, err
	}
	defer store.Close()
	return created, privatefs.SyncDirectory(store, ".")
}

func readWorkerPlan(ctx context.Context, dir string) (retained workerPlanIdentity, plan []byte, err error) {
	if err = TrustedInstallDirectory(dir); err != nil {
		return retained, nil, err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return retained, nil, err
	}
	defer root.Close()
	st, err := root.Lstat(".")
	if err != nil {
		return retained, nil, err
	}
	if !safeStoreEntry(st, true) || st.Mode().Perm() != 0700 {
		return retained, nil, activationError("worker_plan", "integrity", "foreign worker plan directory")
	}
	read := func(name string) ([]byte, error) {
		f, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		st, err := f.Stat()
		if err != nil {
			return nil, err
		}
		if !safeStoreEntry(st, false) || st.Mode().Perm() != 0600 || st.Sys().(*syscall.Stat_t).Nlink != 1 {
			return nil, activationError("worker_plan", "integrity", "foreign worker plan file")
		}
		raw, err := io.ReadAll(f)
		if err != nil {
			return nil, err
		}
		now, err := root.Lstat(name)
		if err != nil || !sameObservation(st, now) {
			return nil, activationError("worker_plan", "conflict", "worker plan changed during readback")
		}
		return raw, ctx.Err()
	}
	raw, err := read(workerIdentityFile)
	if err != nil {
		return retained, nil, err
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	var extra json.RawMessage
	if d.Decode(&retained) != nil || d.Decode(&extra) != io.EOF || !protocol.ValidID(retained.Operation) ||
		!validVersion(retained.Worker) || !validVersion(retained.Plan) {
		return retained, nil, activationError("worker_plan", "integrity", "invalid retained worker plan identity")
	}
	plan, err = read(workerPlanFile)
	if err != nil {
		return retained, nil, err
	}
	identity, err := artifact.Hash(ctx, bytes.NewReader(plan))
	if err != nil {
		return retained, nil, err
	}
	if identity != retained.Plan {
		return retained, nil, activationError("worker_plan", "integrity", "retained worker plan differs")
	}
	return retained, plan, nil
}
