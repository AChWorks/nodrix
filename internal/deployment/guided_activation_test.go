package deployment

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/AChWorks/nodrix/internal/protocol"
)

// Two distinct live ELF builds and actual kernel process evidence. Only
// manager actions and native state capture are substituted here.
func guidedFixture(t *testing.T, role Role) (*activationFixture, ActivationRequest, *activationChild) {
	t.Helper()
	f := newActivationFixture(t)
	p := f.request("guided-update")
	p.Role, p.Service, p.ExpectedRunning, p.Quiesce = role, string(role), f.old, role == AgentRole
	p.Preparation = protocol.Digest([]byte("verified local binding"))
	child := &f.agent
	if role == ControllerRole {
		child = &f.controller
	}
	exe, err := f.store.Executable(role)
	if err != nil {
		t.Fatal(err)
	}
	f.runtime = ActivationRuntime{
		Service: p.Service, Role: p.Role, Executable: exe, Preparation: p.Preparation,
		MainPID: child.pid, Ready: child.ready,
		Preflight: func(context.Context, ActivationRequest, Observation) error { return nil },
		Stop: func(_ context.Context, was *ProcessEvidence) error {
			if was == nil || child.cmd == nil || was.PID != child.cmd.Process.Pid {
				t.Fatal("unexpected stop")
			}
			child.stop()
			return nil
		},
		Restart: func(ctx context.Context, was *ProcessEvidence) error {
			f.restarts++
			if (was == nil) != (child.cmd == nil) || was != nil && was.PID != child.cmd.Process.Pid {
				t.Fatal("wrong process")
			}
			child.stop()
			if err := child.start(ctx, exe); err != nil {
				return err
			}
			return child.ready(ctx, child.cmd.Process.Pid)
		},
		PrepareState: func(ctx context.Context, q ActivationRequest, o Observation) (StatePreparation, error) {
			if p.Quiesce && o.Running != nil {
				t.Fatal("offline backup attempted with an active writer")
			}
			if _, err := f.store.Select(ctx, role, q.Previous.SHA256, q.Target); err == nil {
				t.Fatal("role lock released during operation")
			}
			path := filepath.Join(f.store.directory, "snapshot-"+q.ID)
			data := []byte("fixture snapshot " + q.ID)
			file(t, path, data)
			return StatePreparation{Kind: "fixture", Path: path, Identity: versionBytes(data)}, nil
		},
		VerifyPreparedState: func(ctx context.Context, s StatePreparation) error {
			actual, e := hashPreparedFile(ctx, s.Path)
			if e != nil || actual != s.Identity {
				return errors.New("snapshot changed")
			}
			return nil
		},
	}
	return f, p, child
}

func TestGuidedActivationAndRollback(t *testing.T) {
	for _, role := range []Role{ControllerRole, AgentRole} {
		for _, test := range []string{"success", "failed_health", "failed_capture", "denied", "changed_backup", "failed_recovery"} {
			t.Run(string(role)+"/"+test, func(t *testing.T) {
				f, p, child := guidedFixture(t, role)
				sibling := &f.agent
				if role == AgentRole {
					sibling = &f.controller
				}
				siblingPID := sibling.cmd.Process.Pid
				prepare := f.runtime.PrepareState
				f.runtime.PrepareState = func(ctx context.Context, q ActivationRequest, o Observation) (StatePreparation, error) {
					if test == "failed_capture" || test == "failed_recovery" && q.ID != p.ID {
						return StatePreparation{}, errors.New("incompatible reader")
					}
					return prepare(ctx, q, o)
				}
				healthErr := errors.New("target failed health")
				f.runtime.Ready = func(ctx context.Context, pid int) error {
					if test == "denied" {
						return ErrLocalReadinessDenied
					}
					if f.restarts == 1 && test != "success" && test != "failed_capture" {
						if test == "changed_backup" {
							file(t, f.record(t, p).Backup.Path, []byte("drift"))
						}
						return healthErr
					}
					return child.ready(ctx, pid)
				}
				var stages []string
				result, err := f.store.ActivateWithRecovery(f.ctx, p, f.runtime, func(step string) { stages = append(stages, step) })
				want, starts, selected := "verified", 1, f.target
				switch test {
				case "success":
					if !slices.Equal(stages, []string{"backup", "activating", "reconnecting", "checking"}) {
						t.Fatal(stages)
					}
				case "failed_health":
					want, starts, selected = "rolled_back", 2, f.old
					if !errors.Is(err, healthErr) || result.Recovery.Request.ID != GuidedRollbackOperation(p.ID) ||
						result.Update.Backup == nil || result.Recovery.Backup == nil || result.Update.Backup.Path == result.Recovery.Backup.Path ||
						result.Recovery.VerifiedProcess.File.Identity != f.old || result.Update.Phase != "restart_requested" ||
						stages[len(stages)-1] != "rolling_back" {
						t.Fatal(result, err, stages)
					}
				case "failed_capture":
					want, starts, selected = "rejected", 0, f.old
					if role == AgentRole {
						want, starts = "rolled_back", 1
					}
				case "denied":
					want, starts, selected = "rejected", 0, f.old
					if !errors.Is(err, ErrLocalReadinessDenied) {
						t.Fatal(err)
					}
					if _, e := f.store.ActivationStatus(f.ctx, p.ID); !errors.Is(e, os.ErrNotExist) {
						t.Fatal("denied operation admitted", e)
					}
				case "changed_backup", "failed_recovery":
					want = "recovery_required"
				}
				if result.State != want || (err == nil) != (want == "verified") || f.restarts != starts {
					t.Fatal(result, err, stages, f.restarts)
				}
				f.selected(t, role, selected)
				if sibling.cmd.Process.Pid != siblingPID || sibling.ready(f.ctx, siblingPID) != nil {
					t.Fatal("independent role interrupted")
				}
				if test == "failed_recovery" {
					// An interrupted reversal takes precedence over the
					// original intent on both roles. Reconcile the same
					// backup and switch only when the old reader works.
					f.runtime.PrepareState = prepare
					want, starts = "rolled_back", 2
					resumed, e := f.store.ActivateWithRecovery(f.ctx, p, f.runtime, nil)
					if e == nil || resumed.State != want || f.restarts != starts || resumed.Recovery.Request.ID != result.Recovery.Request.ID {
						t.Fatal(resumed, e, f.restarts)
					}
					f.selected(t, role, f.old)
				}
				if want != "verified" && want != "rolled_back" {
					return
				}
				// Reopen the store and resume without issuing either restart.
				reopened, e := OpenVersionStore(f.ctx, f.store.directory)
				if e != nil {
					t.Fatal(e)
				}
				again, e := reopened.ActivateWithRecovery(f.ctx, p, f.runtime, nil)
				if again.State != want || f.restarts != starts || (e == nil) != (want == "verified") {
					t.Fatal(again, e, f.restarts)
				}
				// A historical receipt cannot attest to current health.
				child.stop()
				if replay, e := reopened.ActivateWithRecovery(f.ctx, p, f.runtime, nil); e == nil || replay.State != "recovery_required" || f.restarts != starts {
					t.Fatal("stale receipt", replay, e)
				}
			})
		}
	}
}

func TestGuidedInterruptedNativeIntent(t *testing.T) {
	for _, mode := range []string{"switched", "old_running", "stopped", "foreign_process", "binding_drift"} {
		t.Run(mode, func(t *testing.T) {
			f, p, child := guidedFixture(t, ControllerRole)
			original := child.cmd.Process.Pid
			interrupted := f.runtime
			interrupted.Ready = func(context.Context, int) error { return errors.New("worker interrupted during readiness") }
			switch mode {
			case "old_running":
				interrupted.Restart = func(context.Context, *ProcessEvidence) error { return errors.New("lost native acknowledgement") }
			case "stopped":
				interrupted.Restart = func(context.Context, *ProcessEvidence) error { child.stop(); return errors.New("target did not start") }
			}
			prior, err := f.store.Activate(f.ctx, p, interrupted)
			if err == nil || prior.Phase != "restart_requested" {
				t.Fatal(prior, err)
			}
			if mode == "binding_drift" {
				p.Preparation = protocol.Digest([]byte("changed"))
				f.runtime.Preparation = p.Preparation
			}
			if mode == "foreign_process" {
				child.stop()
				path, e := f.store.VerifiedExecutable(f.ctx, f.old)
				if e != nil {
					t.Fatal(e)
				}
				if e = child.start(f.ctx, path); e != nil {
					t.Fatal(e)
				}
				if e = child.ready(f.ctx, child.cmd.Process.Pid); e != nil {
					t.Fatal(e)
				}
			}
			result, err := f.store.ActivateWithRecovery(f.ctx, p, f.runtime, nil)
			switch mode {
			case "switched":
				if err != nil || result.State != "verified" || f.restarts != 1 {
					t.Fatal(result, err, f.restarts)
				}
			case "old_running":
				if err == nil || result.State != "rolled_back" || f.restarts != 0 || child.cmd.Process.Pid != original {
					t.Fatal(result, err, f.restarts)
				}
			case "stopped":
				if err == nil || result.State != "rolled_back" || f.restarts != 1 {
					t.Fatal(result, err, f.restarts)
				}
			default:
				if err == nil || result.State != "recovery_required" || f.restarts != 1 {
					t.Fatal(result, err, f.restarts)
				}
				f.selected(t, p.Role, f.target)
			}
		})
	}
}
