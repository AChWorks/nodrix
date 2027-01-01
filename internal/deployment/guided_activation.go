package deployment

import (
	"context"
	"errors"
	"os"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/privatefs"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// GuidedActivation keeps the two native receipts distinct. A successful
// rollback is still a failed update. Only "verified" returns a nil error.
type GuidedActivation struct {
	State            string
	Update, Recovery ActivationRecord
}

func GuidedRollbackOperation(operation string) string {
	return "rollback-" + protocol.Digest([]byte(operation))
}

// GuidedRollbackRequest binds a recovery receipt to its exact primary
// intent, including the unchanged binary restart after a stopped Agent's
// backup failed. Only these two cases can authorize a reverse activation.
func GuidedRollbackRequest(original ActivationRecord) (ActivationRequest, bool) {
	p := original.Request
	undo := ActivationRequest{ID: GuidedRollbackOperation(p.ID), Role: p.Role, Service: p.Service,
		Previous: p.Target, Target: p.Previous, Preparation: p.Preparation, Quiesce: p.Quiesce}
	if original.Phase == "restart_requested" {
		return undo, original.Backup != nil
	}
	if !p.Quiesce || !original.StopRequested || (original.Phase != "preparing" && original.Phase != "prepared") {
		return ActivationRequest{}, false
	}
	undo.Previous, undo.Preparation, undo.Quiesce = p.Previous, "", false
	undo.Service = protocol.Digest([]byte(p.Service + ":" + p.Preparation))
	return undo, true
}

// ActivateWithRecovery is for trusted, explicitly confirmed, same-generation
// release updates. Acquisition and admission are the caller's responsibility.
// Unlike a manual activation, the accepted update also authorizes recovery
// to its observed healthy predecessor. Never overwrite live data from an
// older snapshot. The predecessor must itself accept and capture the current
// state before switching back after a failed start.
func (s VersionStore) ActivateWithRecovery(ctx context.Context, p ActivationRequest, runtime ActivationRuntime, progress func(string)) (out GuidedActivation, err error) {
	out.State = "recovery_required"
	if err = p.validate(runtime); err != nil {
		return out, err
	}
	executable, _ := s.Executable(p.Role)
	if runtime.Executable != executable || p.Preparation == "" || !validVersion(p.Previous) ||
		p.Previous != p.ExpectedRunning || p.Previous == p.Target || p.EnableOnBoot || p.Restart ||
		p.Quiesce != (p.Role == AgentRole) || runtime.Preflight == nil || runtime.PrepareState == nil ||
		runtime.VerifyPreparedState == nil || runtime.Restart == nil || (p.Quiesce && runtime.Stop == nil) {
		return out, activationError("guided", "validation", "select an exact running predecessor, new release and native recovery binding")
	}
	if progress == nil {
		progress = func(string) {}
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

	// Once there is a reverse intent, only reconcile the reverse operation.
	// Never resume a rejected target while recovering its predecessor.
	prior, readErr := readActivation(root, activationName(p))
	if readErr == nil && prior.Request != p {
		return out, activationError("guided", "conflict", "native update operation belongs to another request")
	}
	if readErr != nil && !errors.Is(readErr, os.ErrNotExist) {
		return out, readErr
	}
	reverse, reverseErr := readActivation(root, activationName(ActivationRequest{ID: GuidedRollbackOperation(p.ID)}))
	if reverseErr != nil && !errors.Is(reverseErr, os.ErrNotExist) {
		return out, reverseErr
	}
	var failed *ProcessEvidence
	if reverseErr == nil {
		if readErr != nil || prior.Phase == "verified" {
			return out, activationError("guided", "conflict", "rollback has no matching failed update")
		}
		out.Update = prior
		err = activationError("guided", "unavailable", "reconciling the existing rollback for this update")
	} else {
		out.Update, failed, err = s.guidedTarget(ctx, root, p, runtime, readErr != nil, progress)
		if err == nil {
			if prior.Phase == "verified" {
				// A historical success must not cause a new rollback or be
				// presented as a current healthy build after another update.
				if _, err = verifyActivatedProcess(ctx, root, p, executable, runtime); err != nil {
					return out, err
				}
			}
			out.State = "verified"
			return out, nil
		}
		if ctx.Err() != nil {
			return out, err
		}
		// A publication failure may have happened after rename. Reopen and
		// sync the native record instead of trusting the in-memory phase.
		actual, e := readActivation(root, activationName(p))
		if errors.Is(e, os.ErrNotExist) && readErr != nil {
			out.State = "rejected"
			return out, err
		}
		if e != nil || actual.Request != p || actual.Phase == "verified" {
			return out, errors.Join(err, e)
		}
		out.Update = actual
	}
	if e := privatefs.SyncDirectory(root, "."); e != nil {
		return out, errors.Join(err, e)
	}
	original := out.Update
	undo, ok := GuidedRollbackRequest(original)
	if !ok {
		if !p.Quiesce && original.Phase == "preparing" {
			out.State = "rejected"
		}
		return out, err
	}
	if original.Phase != "restart_requested" {
		// No restart was requested. A failed online backup has changed
		// nothing. Only a positively stopped Agent needs to start its
		// unchanged binary; no second backup is needed for the same build.
		runtime.Preparation = ""
		runtime.Service = undo.Service
		check := runtime.Preflight
		runtime.Preflight = func(ctx context.Context, _ ActivationRequest, o Observation) error {
			if o.Running != nil {
				return activationError("guided", "unknown", "no confirmed stop of the selected Agent")
			}
			return check(ctx, p, o)
		}
	} else if reverseErr != nil {
		// An unavailable manager, another process, or a changed backup
		// leaves the operation uncertain. A manager with a pending job is
		// rejected by MainPID. Never repeat an uncertain native restart.
		if e := runtime.VerifyPreparedState(ctx, *original.Backup); e != nil {
			return out, errors.Join(err, e)
		}
		check := runtime.Preflight
		runtime.Preflight = func(ctx context.Context, req ActivationRequest, o Observation) error {
			if o.Running != nil && !sameActivationProcess(o.Running, failed) &&
				(p.Quiesce || !sameActivationProcess(o.Running, original.PreviousProcess)) {
				return activationError("guided", "unknown", "running process differs from the observed failure")
			}
			return check(ctx, req, o)
		}
	}
	if reverseErr == nil && reverse.Request != undo {
		return out, errors.Join(err, activationError("guided", "conflict", "recovery identity belongs to another activation"))
	}
	if e := undo.validate(runtime); e != nil {
		return out, errors.Join(err, e)
	}
	progress("rolling_back")
	var recoveryErr error
	out.Recovery, recoveryErr = s.activateLocked(ctx, root, undo, runtime)
	if recoveryErr == nil && reverse.Phase == "verified" {
		_, recoveryErr = verifyActivatedProcess(ctx, root, undo, executable, runtime)
	}
	if recoveryErr == nil {
		out.State = "rolled_back"
	}
	return out, errors.Join(err, diagnostic.Wrap("deployment.guided_rollback", recoveryErr))
}

// Keep progress tied to the actual deployment callbacks. The recovery
// decision needs the exact process whose application readiness failed.
func (s VersionStore) guidedTarget(ctx context.Context, root *os.Root, p ActivationRequest, runtime ActivationRuntime, fresh bool, progress func(string)) (ActivationRecord, *ProcessEvidence, error) {
	if fresh {
		// Before any effects, verify the current process, its database
		// or journal, and any additional selected readiness (the panel).
		before := p
		before.Target = p.Previous
		predecessor, e := verifyActivatedProcess(ctx, root, before, runtime.Executable, runtime)
		if e != nil {
			return ActivationRecord{}, nil, diagnostic.Wrap("deployment.guided_predecessor", e)
		}
		original := runtime.Preflight
		runtime.Preflight = func(ctx context.Context, req ActivationRequest, o Observation) error {
			if req == p && o.Running != nil && !sameActivationProcess(o.Running, &predecessor) {
				return activationError("guided", "conflict", "healthy predecessor changed before activation")
			}
			return original(ctx, req, o)
		}
	}
	var failed *ProcessEvidence
	primary := runtime
	primary.PrepareState = func(ctx context.Context, req ActivationRequest, o Observation) (StatePreparation, error) {
		progress("backup")
		backup, e := runtime.PrepareState(ctx, req, o)
		if e == nil {
			progress("activating")
		}
		return backup, e
	}
	primary.Restart = func(ctx context.Context, process *ProcessEvidence) error {
		err := runtime.Restart(ctx, process)
		progress("reconnecting")
		return err
	}
	primary.Ready = func(ctx context.Context, pid int) error {
		progress("checking")
		observed := ObserveRunningProcess(ctx, pid)
		if e := runtime.Ready(ctx, pid); e != nil {
			failed = &observed
			return e
		}
		return nil
	}
	record, err := s.activateLocked(ctx, root, p, primary)
	return record, failed, err
}
