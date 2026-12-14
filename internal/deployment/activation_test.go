package deployment

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/artifact"
)

type activationChild struct {
	cmd *exec.Cmd
	in  io.WriteCloser
	out io.ReadCloser
}

func (c *activationChild) start(ctx context.Context, path string) error {
	c.cmd = exec.CommandContext(ctx, path)
	var err error
	if c.in, err = c.cmd.StdinPipe(); err != nil {
		return err
	}
	if c.out, err = c.cmd.StdoutPipe(); err != nil {
		c.in.Close()
		return err
	}
	if err = c.cmd.Start(); err != nil {
		c.in.Close()
		c.out.Close()
		c.cmd = nil
	}
	return err
}

func (c *activationChild) stop() {
	if c.cmd != nil {
		c.in.Close()
		_ = c.cmd.Process.Kill()
		_ = c.cmd.Wait()
		c.cmd = nil
	}
}

func (c *activationChild) pid(context.Context) (int, error) {
	if c.cmd == nil {
		return 0, nil
	}
	return c.cmd.Process.Pid, nil
}

// Real receiver acknowledgement: not merely checking that PID exists.
func (c *activationChild) ready(_ context.Context, pid int) error {
	if c.cmd == nil || c.cmd.Process.Pid != pid {
		return errors.New("fixture process identity changed")
	}
	const message = "activation-ready\n"
	if _, err := io.WriteString(c.in, message); err != nil {
		return err
	}
	b := make([]byte, len(message))
	if _, err := io.ReadFull(c.out, b); err != nil {
		return err
	}
	if string(b) != message {
		return errors.New("fixture receiver did not acknowledge")
	}
	return nil
}

type activationFixture struct {
	ctx                  context.Context
	store                VersionStore
	old, target          artifact.Identity
	agent, controller    activationChild
	runtime              ActivationRuntime
	preflights, restarts int
}

func newActivationFixture(t *testing.T) *activationFixture {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	t.Cleanup(cancel)
	dir := t.TempDir()
	store, err := CreateVersionStore(ctx, filepath.Join(dir, "store"))
	if err != nil {
		t.Fatal(err)
	}
	cat, err := exec.LookPath("cat")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(cat)
	if err != nil {
		t.Fatal(err)
	}
	old := versionBytes(raw)
	// Two exact distinct ELF identities; a trailing fixture marker is
	// ignored by the Linux ELF loader. Both have the real echo behavior.
	marked := append(append([]byte(nil), raw...), []byte("nodrix-fixture-version-2")...)
	target := versionBytes(marked)
	path := filepath.Join(dir, "selected")
	file(t, path, marked)
	for _, selected := range []struct {
		id   artifact.Identity
		path string
	}{{old, cat}, {target, path}} {
		if _, err = store.Install(ctx, selected.id, selected.path); err != nil {
			t.Fatal(err)
		}
	}
	f := &activationFixture{ctx: ctx, store: store, old: old, target: target}
	t.Cleanup(f.agent.stop)
	t.Cleanup(f.controller.stop)
	for _, selected := range []struct {
		role  Role
		child *activationChild
	}{{AgentRole, &f.agent}, {ControllerRole, &f.controller}} {
		out, err := store.Select(ctx, selected.role, "", old)
		if err != nil {
			t.Fatal(err)
		}
		if err = selected.child.start(ctx, out.Executable); err != nil {
			t.Fatal(err)
		}
		if err = selected.child.ready(ctx, selected.child.cmd.Process.Pid); err != nil {
			t.Fatal(err)
		}
	}
	executable, err := store.Executable(AgentRole)
	if err != nil {
		t.Fatal(err)
	}
	f.runtime = ActivationRuntime{
		Service: "fixture-agent", Role: AgentRole, Executable: executable,
		MainPID: f.agent.pid,
		Preflight: func(_ context.Context, p ActivationRequest, o Observation) error {
			f.preflights++
			if o.Running == nil || o.Running.File == nil || p.Service != "fixture-agent" {
				return errors.New("fixture state observation unavailable")
			}
			return nil
		},
		Restart: func(ctx context.Context, expected *ProcessEvidence) error {
			f.restarts++
			if expected == nil || f.agent.cmd == nil || expected.PID != f.agent.cmd.Process.Pid {
				return errors.New("fixture predecessor changed")
			}
			f.agent.stop()
			p, err := store.Executable(AgentRole)
			if err != nil {
				return err
			}
			if err = f.agent.start(ctx, p); err != nil {
				return err
			}
			// Wait for actual child execution, rather than assuming procfs
			// is complete immediately after Start returns.
			return f.agent.ready(ctx, f.agent.cmd.Process.Pid)
		},
		Ready: f.agent.ready,
	}
	return f
}

func (f *activationFixture) request(id string) ActivationRequest {
	return ActivationRequest{ID: id, Role: AgentRole, Service: f.runtime.Service, Previous: f.old, Target: f.target}
}

func (f *activationFixture) record(t *testing.T, p ActivationRequest) ActivationRecord {
	t.Helper()
	root, err := f.store.open(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	record, err := readActivation(root, activationName(p))
	if err != nil {
		t.Fatal(err)
	}
	return record
}

func (f *activationFixture) selected(t *testing.T, role Role, want artifact.Identity) {
	t.Helper()
	if got, err := f.store.Selected(f.ctx, role); err != nil || got != want.SHA256 {
		t.Fatal(role, got, err)
	}
}

func TestActivationDurableIntentAndActualRuntime(t *testing.T) {
	f := newActivationFixture(t)
	p := f.request("upgrade")
	oldPID, siblingPID := f.agent.cmd.Process.Pid, f.controller.cmd.Process.Pid
	restart := f.runtime.Restart
	f.runtime.Restart = func(ctx context.Context, expected *ProcessEvidence) error {
		record := f.record(t, p)
		if record.Phase != "restart_requested" || !record.RestartRequested || record.PreviousProcess.PID != oldPID {
			t.Fatal("native effect before durable intent", record)
		}
		f.selected(t, AgentRole, f.target)
		// The actual role lock is held through the native effect, not just
		// the pointer switch. The unrelated Controller remains available.
		if _, err := f.store.Select(ctx, AgentRole, f.target.SHA256, f.old); err == nil {
			t.Fatal("concurrent same-role selector escaped activation lock")
		}
		if _, err := f.store.Select(ctx, ControllerRole, f.old.SHA256, f.old); err != nil {
			t.Fatal("independent Controller blocked", err)
		}
		if err := restart(ctx, expected); err != nil {
			return err
		}
		return errors.New("simulated lost successful service-manager reply")
	}
	got, err := f.store.Activate(f.ctx, p, f.runtime)
	if err != nil || got.Phase != "verified" || !got.RestartRequested ||
		got.VerifiedProcess == nil || got.VerifiedProcess.PID == oldPID ||
		got.VerifiedProcess.File.Identity != f.target || f.preflights != 1 || f.restarts != 1 {
		t.Fatal(got, err, f.preflights, f.restarts)
	}
	f.selected(t, ControllerRole, f.old)
	if f.controller.cmd.Process.Pid != siblingPID || f.controller.ready(f.ctx, siblingPID) != nil {
		t.Fatal("sibling interrupted")
	}
	// Reopen store as an independent operation handler would after restart.
	reopened, err := OpenVersionStore(f.ctx, f.store.directory)
	if err != nil {
		t.Fatal(err)
	}
	f.runtime.Preflight = nil
	f.runtime.Restart = nil
	replayed, err := reopened.Activate(f.ctx, p, f.runtime)
	if err != nil || !reflect.DeepEqual(replayed, got) || f.restarts != 1 {
		t.Fatal("historical receipt not recovered", replayed, err)
	}
	conflict := p
	conflict.Target = f.old
	if _, err = reopened.Activate(f.ctx, conflict, f.runtime); err == nil {
		t.Fatal("same operation ID admitted another request")
	}
}

func TestActivationReadinessFailureReconcilesWithoutRestart(t *testing.T) {
	f := newActivationFixture(t)
	p := f.request("reconcile")
	f.runtime.Ready = func(context.Context, int) error { return errors.New("application not ready") }
	pending, err := f.store.Activate(f.ctx, p, f.runtime)
	if err == nil || pending.Phase != "restart_requested" || f.restarts != 1 {
		t.Fatal(pending, err, f.restarts)
	}
	f.selected(t, AgentRole, f.target)
	pid := f.agent.cmd.Process.Pid
	reopened, err := OpenVersionStore(f.ctx, f.store.directory)
	if err != nil {
		t.Fatal(err)
	}
	f.runtime.Ready, f.runtime.Preflight, f.runtime.Restart = f.agent.ready, nil, nil
	got, err := reopened.Activate(f.ctx, p, f.runtime)
	if err != nil || got.Phase != "verified" || got.VerifiedProcess.PID != pid ||
		f.restarts != 1 || f.preflights != 1 {
		t.Fatal(got, err, f.restarts)
	}
}

// Exercise real receiver/process readiness and a private native-manager fixture.
// No systemd service on the host is changed. Lost replies retain restart intent
// and reconcile the selected unit rather than restarting the process again.
func TestActivationBootEnablementReconciliation(t *testing.T) {
	for _, mode := range []string{"success", "failed", "lost_reply", "unverified"} {
		t.Run(mode, func(t *testing.T) {
			f := newActivationFixture(t)
			request := f.request("selected-boot")
			request.EnableOnBoot = true
			if _, err := f.store.Activate(f.ctx, request, f.runtime); err == nil || f.restarts != 0 {
				t.Fatal("boot request without native binding was admitted", err)
			}
			m := newLifecycleFixture(t, "fixture-agent.service", AgentRole)
			m.store = f.store
			status, err := m.install(m.data, false)
			if err != nil || status.Ownership == nil {
				t.Fatal(status, err)
			}
			selectPID := func() {
				o := m.native[m.unit()]
				o.MainPID = f.agent.cmd.Process.Pid
				o.ActiveState = "active"
				m.native[m.unit()] = o
			}
			selectPID()
			restart := f.runtime.Restart
			f.runtime.Restart = func(ctx context.Context, p *ProcessEvidence) error {
				if err := restart(ctx, p); err != nil {
					return err
				}
				selectPID()
				return nil
			}
			f.runtime.UnitGeneration = status.Ownership.Generation
			originalRun := m.manager.run
			enables := 0
			m.manager.run = func(ctx context.Context, path string, args ...string) ([]byte, error) {
				if len(args) > 3 && args[3] == "enable" {
					if len(args) != 6 || args[4] != "--" || args[5] != m.unit() {
						t.Fatal("unexpected enable selection", args)
					}
					enables++
					if enables == 1 && mode == "failed" {
						return nil, errors.New("fixture enable failed")
					}
					if enables == 1 && mode == "unverified" {
						return nil, nil
					}
					o := m.native[m.unit()]
					o.UnitFileState = "enabled"
					m.native[m.unit()] = o
					if enables == 1 && mode == "lost_reply" {
						return nil, errors.New("fixture reply lost after enable")
					}
					return nil, nil
				}
				return originalRun(ctx, path, args...)
			}
			f.runtime, err = f.store.bindActivationBootEnablement(m.manager, f.runtime)
			if err != nil {
				t.Fatal(err)
			}
			pending, err := f.store.Activate(f.ctx, request, f.runtime)
			if mode == "success" {
				if err != nil || pending.Phase != "verified" {
					t.Fatal(pending, err)
				}
			} else {
				if err == nil || pending.Phase != "restart_requested" || f.restarts != 1 {
					t.Fatal("unverified boot incorrectly completed", pending, err, f.restarts)
				}
				if retained := f.record(t, request); retained.Phase != "restart_requested" || !retained.Request.EnableOnBoot {
					t.Fatal(retained)
				}
				pid := f.agent.cmd.Process.Pid
				pending, err = f.store.Activate(f.ctx, request, f.runtime)
				if err != nil || pending.Phase != "verified" || pending.VerifiedProcess.PID != pid {
					t.Fatal(pending, err)
				}
			}
			expectedEnables := 1
			if mode == "failed" || mode == "unverified" {
				expectedEnables = 2
			}
			if enables != expectedEnables || f.restarts != 1 || m.native[m.unit()].UnitFileState != "enabled" {
				t.Fatal("unexpected effects", enables, f.restarts, m.native[m.unit()])
			}
			// Status, fresh readiness and verified replay must not become another
			// enablement action if the administrator later disables the unit.
			o := m.native[m.unit()]
			o.UnitFileState = "disabled"
			m.native[m.unit()] = o
			if _, err = f.store.VerifyActivationReadiness(f.ctx, request, f.runtime); err != nil {
				t.Fatal(err)
			}
			if _, err = f.store.Activate(f.ctx, request, f.runtime); err != nil || enables != expectedEnables || f.restarts != 1 {
				t.Fatal(err, enables, f.restarts)
			}
			changed := request
			changed.EnableOnBoot = false
			if _, err = f.store.Activate(f.ctx, changed, f.runtime); err == nil {
				t.Fatal("changed boot selection accepted")
			}
		})
	}
}

func TestActivationFailedEffectExplicitCompatibleRollback(t *testing.T) {
	f := newActivationFixture(t)
	p := f.request("failed")
	oldPID := f.agent.cmd.Process.Pid
	f.runtime.Restart = func(context.Context, *ProcessEvidence) error {
		f.restarts++
		return errors.New("service manager failed before restart")
	}
	pending, err := f.store.Activate(f.ctx, p, f.runtime)
	if err == nil || pending.Phase != "restart_requested" || !pending.RestartRequested || f.restarts != 1 {
		t.Fatal(pending, err)
	}
	f.selected(t, AgentRole, f.target)
	// Repeated calls preserve uncertainty, even though the old service is
	// alive and an explicit compatible rollback is still possible.
	if replay, err := f.store.Activate(f.ctx, p, f.runtime); err == nil || replay.Phase != "restart_requested" || f.restarts != 1 {
		t.Fatal("uncertain restart replayed", replay, err)
	}
	rollback := ActivationRequest{ID: "rollback", Role: AgentRole, Service: p.Service, Previous: f.target, Target: f.old}
	got, err := f.store.Activate(f.ctx, rollback, f.runtime)
	if err != nil || got.Phase != "verified" || got.RestartRequested ||
		got.VerifiedProcess.PID != oldPID || f.restarts != 1 {
		t.Fatal("compatible already-running rollback unnecessarily restarted", got, err)
	}
	f.selected(t, AgentRole, f.old)
	f.selected(t, ControllerRole, f.old)
	if f.record(t, p).Phase != "restart_requested" {
		t.Fatal("previous uncertain operation receipt rewritten")
	}
}

func TestActivationPreflightAndForeignRecordFailWithoutEffect(t *testing.T) {
	f := newActivationFixture(t)
	p := f.request("denied")
	f.runtime.Preflight = func(context.Context, ActivationRequest, Observation) error {
		return errors.New("state compatibility not admitted")
	}
	if _, err := f.store.Activate(f.ctx, p, f.runtime); err == nil || f.restarts != 0 {
		t.Fatal("preflight failure did not prevent effect", err)
	}
	f.selected(t, AgentRole, f.old)
	name := filepath.Join(f.store.directory, activationName(p))
	if _, err := os.Lstat(name); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("failed preflight fabricated a durable intent", err)
	}
	file(t, name, []byte("corrupt"))
	if _, err := f.store.Activate(f.ctx, p, f.runtime); err == nil || f.restarts != 0 {
		t.Fatal("foreign record accepted", err)
	}
	raw, err := os.ReadFile(name)
	if err != nil || string(raw) != "corrupt" {
		t.Fatal("foreign record overwritten", err)
	}
	entries, err := os.ReadDir(f.store.directory)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if strings.HasSuffix(entry.Name(), ".partial") {
			t.Fatal("private partial retained", entry.Name())
		}
	}
}

func TestActivationExplicitRetryAfterUnknownEffect(t *testing.T) {
	f := newActivationFixture(t)
	p := f.request("unknown-effect")
	restart := f.runtime.Restart
	f.runtime.Restart = func(context.Context, *ProcessEvidence) error {
		f.restarts++
		return errors.New("unknown native outcome")
	}
	if r, err := f.store.Activate(f.ctx, p, f.runtime); err == nil || r.Phase != "restart_requested" {
		t.Fatal(r, err)
	}
	f.selected(t, AgentRole, f.target)
	f.runtime.Restart = restart
	// Explicit recovery selects the observed running predecessor separately
	// from the already durable on-disk selector. No blind retry of p.
	retry := ActivationRequest{ID: "explicit-recovery", Role: AgentRole, Service: p.Service, Previous: f.target, Target: f.target, ExpectedRunning: f.old}
	if r, err := f.store.Activate(f.ctx, retry, f.runtime); err != nil || r.Phase != "verified" || !r.RestartRequested || f.restarts != 2 {
		t.Fatal(r, err, f.restarts)
	}
	if f.record(t, p).Phase != "restart_requested" {
		t.Fatal("unknown prior receipt was rewritten")
	}
}

func TestActivationRuntimeScopeMismatch(t *testing.T) {
	f := newActivationFixture(t)
	p := f.request("wrong-service")
	f.runtime.Role = ControllerRole
	if _, err := f.store.Activate(f.ctx, p, f.runtime); err == nil {
		t.Fatal("foreign role runtime accepted")
	}
	f.runtime.Role = AgentRole
	f.runtime.Executable, _ = f.store.Executable(ControllerRole)
	if _, err := f.store.Activate(f.ctx, p, f.runtime); err == nil || f.restarts != 0 || f.preflights != 0 {
		t.Fatal("foreign selector runtime accepted", err)
	}
}

// Use the actual process ownership/selection lock and a deliberately failed
// state capture before any selector change. Recovery must not repeat Stop.
func TestActivationOfflineCaptureReplayAndDurableBackup(t *testing.T) {
	f := newActivationFixture(t)
	p := f.request("offline-capture")
	p.Preparation = versionBytes([]byte("selected config and backup")).SHA256
	p.Quiesce = true
	f.runtime.Preparation = p.Preparation
	f.runtime.Preflight = func(context.Context, ActivationRequest, Observation) error { return nil }
	stops, captures := 0, 0
	previousPID, siblingPID := f.agent.cmd.Process.Pid, f.controller.cmd.Process.Pid
	f.runtime.Stop = func(ctx context.Context, expected *ProcessEvidence) error {
		stops++
		record := f.record(t, p)
		if record.Phase != "preparing" || !record.StopRequested || record.Backup != nil ||
			expected == nil || expected.PID != previousPID {
			t.Fatal("stop without durable exact intent", record, expected)
		}
		f.selected(t, AgentRole, f.old)
		f.agent.stop()
		return errors.New("lost successful stop reply")
	}
	backup := StatePreparation{Kind: "fixture-state", Path: filepath.Join(f.store.directory, "backup"), Identity: versionBytes([]byte("actual backup evidence"))}
	f.runtime.PrepareState = func(ctx context.Context, _ ActivationRequest, o Observation) (StatePreparation, error) {
		captures++
		if o.Running != nil || f.agent.cmd != nil {
			t.Fatal("offline capture on running service")
		}
		f.selected(t, AgentRole, f.old)
		if captures == 1 {
			return StatePreparation{}, errors.New("native snapshot failed")
		}
		return backup, nil
	}
	f.runtime.Restart = func(ctx context.Context, expected *ProcessEvidence) error {
		f.restarts++
		record := f.record(t, p)
		if expected != nil || record.Phase != "restart_requested" || record.Backup == nil ||
			*record.Backup != backup || !record.StopRequested {
			t.Fatal("restart before durable preparation", record, expected)
		}
		f.selected(t, AgentRole, f.target)
		if err := f.agent.start(ctx, f.runtime.Executable); err != nil {
			return err
		}
		return f.agent.ready(ctx, f.agent.cmd.Process.Pid)
	}
	pending, err := f.store.Activate(f.ctx, p, f.runtime)
	if err == nil || pending.Phase != "preparing" || stops != 1 || captures != 1 || f.restarts != 0 {
		t.Fatal(pending, err, stops, captures, f.restarts)
	}
	f.selected(t, AgentRole, f.old)
	reopened, err := OpenVersionStore(f.ctx, f.store.directory)
	if err != nil {
		t.Fatal(err)
	}
	status, err := reopened.ActivationStatus(f.ctx, p.ID)
	if err != nil || status.Phase != "preparing" || !status.StopRequested {
		t.Fatal(status, err)
	}
	got, err := reopened.Activate(f.ctx, p, f.runtime)
	if err != nil || got.Phase != "verified" || got.Backup == nil || *got.Backup != backup ||
		stops != 1 || captures != 2 || f.restarts != 1 {
		t.Fatal(got, err, stops, captures, f.restarts)
	}
	if f.controller.cmd.Process.Pid != siblingPID || f.controller.ready(f.ctx, siblingPID) != nil {
		t.Fatal("sibling interrupted")
	}
	replay, err := reopened.Activate(f.ctx, p, f.runtime)
	if err != nil || !reflect.DeepEqual(got, replay) || stops != 1 || captures != 2 || f.restarts != 1 {
		t.Fatal(replay, err)
	}
}

func TestActivationUnknownStopDoesNotCaptureOrRepeat(t *testing.T) {
	f := newActivationFixture(t)
	p := f.request("unknown-stop")
	p.Preparation = versionBytes([]byte("selection")).SHA256
	p.Quiesce = true
	f.runtime.Preparation = p.Preparation
	stops, captures := 0, 0
	f.runtime.Stop = func(context.Context, *ProcessEvidence) error { stops++; return errors.New("uncertain stop") }
	f.runtime.PrepareState = func(context.Context, ActivationRequest, Observation) (StatePreparation, error) {
		captures++
		return StatePreparation{}, nil
	}
	for range 2 {
		got, err := f.store.Activate(f.ctx, p, f.runtime)
		if err == nil || got.Phase != "preparing" || !got.StopRequested || stops != 1 || captures != 0 || f.restarts != 0 {
			t.Fatal(got, err, stops, captures)
		}
		f.selected(t, AgentRole, f.old)
	}
}

// Reopen the durable record at the exact crash boundary before either the
// selector or native restart intent is published. Once intent is durable,
// existing tests cover observing rather than repeating an uncertain effect.
func TestActivationPreparedReplayBeforeRestart(t *testing.T) {
	for _, switched := range []bool{false, true} {
		t.Run(map[bool]string{false: "before_selection", true: "after_selection"}[switched], func(t *testing.T) {
			f := newActivationFixture(t)
			p := f.request("prepared-interruption")
			old, err := inspectActivationProcess(f.ctx, f.runtime.Executable, f.runtime)
			if err != nil {
				t.Fatal(err)
			}
			root, err := f.store.open(f.ctx)
			if err != nil {
				t.Fatal(err)
			}
			record := ActivationRecord{Request: p, Phase: "prepared", PreparedAt: time.Now().UTC(), PreviousProcess: old.Running}
			err = writeActivation(f.ctx, root, activationName(p), record, true)
			root.Close()
			if err != nil {
				t.Fatal(err)
			}
			if switched {
				if _, err = f.store.Select(f.ctx, AgentRole, f.old.SHA256, f.target); err != nil {
					t.Fatal(err)
				}
			}
			reopened, err := OpenVersionStore(f.ctx, f.store.directory)
			if err != nil {
				t.Fatal(err)
			}
			got, err := reopened.Activate(f.ctx, p, f.runtime)
			if err != nil || got.Phase != "verified" || f.restarts != 1 {
				t.Fatalf("prepared replay: phase=%s restarts=%d err=%v", got.Phase, f.restarts, err)
			}
			f.selected(t, AgentRole, f.target)
			again, err := reopened.Activate(f.ctx, p, f.runtime)
			if err != nil || !reflect.DeepEqual(got, again) || f.restarts != 1 {
				t.Fatal("repeated restart", err)
			}
		})
	}
}

func TestActivationPreparedReplayChecksProcessAndRetainedBackup(t *testing.T) {
	for _, mode := range []string{"changed_boot", "changed_process", "changed_backup", "stopped_with_backup", "already_running_target"} {
		t.Run(mode, func(t *testing.T) {
			f := newActivationFixture(t)
			p := f.request("prepared-" + mode)
			before, err := inspectActivationProcess(f.ctx, f.runtime.Executable, f.runtime)
			if err != nil {
				t.Fatal(err)
			}
			record := ActivationRecord{Request: p, Phase: "prepared", PreparedAt: time.Now().UTC(), PreviousProcess: before.Running}
			checks := 0
			switch mode {
			case "changed_boot":
				record.PreviousProcess.BootID = "other-boot"
			case "changed_process":
				f.agent.stop()
				if err = f.agent.start(f.ctx, f.runtime.Executable); err != nil {
					t.Fatal(err)
				}
				if err = f.agent.ready(f.ctx, f.agent.cmd.Process.Pid); err != nil {
					t.Fatal(err)
				}
			case "changed_backup", "stopped_with_backup":
				p.Quiesce = true
				p.Preparation = versionBytes([]byte("bound-native-backup")).SHA256
				f.runtime.Preparation = p.Preparation
				record.Request = p
				record.StopRequested = true
				record.Backup = &StatePreparation{Kind: "fixture-state", Path: filepath.Join(f.store.directory, "backup"), Identity: versionBytes([]byte("retained"))}
				f.agent.stop()
				f.runtime.Preflight = func(context.Context, ActivationRequest, Observation) error { return nil }
				f.runtime.VerifyPreparedState = func(_ context.Context, b StatePreparation) error {
					checks++
					if b != *record.Backup {
						t.Fatal("changed retained selection")
					}
					if mode == "changed_backup" {
						return errors.New("retained backup changed")
					}
					return nil
				}
				f.runtime.Restart = func(ctx context.Context, expected *ProcessEvidence) error {
					f.restarts++
					if expected != nil {
						t.Fatal("expected stopped predecessor")
					}
					if err := f.agent.start(ctx, f.runtime.Executable); err != nil {
						return err
					}
					return f.agent.ready(ctx, f.agent.cmd.Process.Pid)
				}
			case "already_running_target":
				if _, err = f.store.Select(f.ctx, AgentRole, f.old.SHA256, f.target); err != nil {
					t.Fatal(err)
				}
				f.agent.stop()
				if err = f.agent.start(f.ctx, f.runtime.Executable); err != nil {
					t.Fatal(err)
				}
				if err = f.agent.ready(f.ctx, f.agent.cmd.Process.Pid); err != nil {
					t.Fatal(err)
				}
			}
			root, err := f.store.open(f.ctx)
			if err != nil {
				t.Fatal(err)
			}
			err = writeActivation(f.ctx, root, activationName(p), record, true)
			root.Close()
			if err != nil {
				t.Fatal(err)
			}
			got, err := f.store.Activate(f.ctx, p, f.runtime)
			switch mode {
			case "stopped_with_backup", "already_running_target":
				want := 0
				if mode == "stopped_with_backup" {
					want = 1
				}
				if err != nil || got.Phase != "verified" || f.restarts != want || checks != want {
					t.Fatal(got.Phase, err, f.restarts, checks)
				}
				f.selected(t, AgentRole, f.target)
			default:
				if err == nil || got.Phase != "prepared" || f.restarts != 0 {
					t.Fatal(got.Phase, err, f.restarts)
				}
				if mode == "changed_backup" && checks != 1 {
					t.Fatal("missing backup verification")
				}
				f.selected(t, AgentRole, f.old)
			}
		})
	}
}

func TestActivationPreviewNoEffectsAndRetainedRecord(t *testing.T) {
	f := newActivationFixture(t)
	p := f.request("preview")
	oldPID, siblingPID := f.agent.cmd.Process.Pid, f.controller.cmd.Process.Pid
	preview, err := f.store.PreviewActivation(f.ctx, p, f.runtime)
	if err != nil || preview.State != "preflight_passed" || preview.Observation == nil ||
		preview.Observation.Running == nil || preview.Observation.Running.PID != oldPID ||
		preview.Record != nil || f.preflights != 1 || f.restarts != 0 {
		t.Fatal(preview, err)
	}
	if _, err = f.store.ActivationStatus(f.ctx, p.ID); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("preview admitted operation", err)
	}
	f.selected(t, AgentRole, f.old)
	f.selected(t, ControllerRole, f.old)
	if f.agent.ready(f.ctx, oldPID) != nil || f.controller.ready(f.ctx, siblingPID) != nil {
		t.Fatal("preview interrupted service")
	}
	wrong := p
	wrong.Previous = f.target
	if got, err := f.store.PreviewActivation(f.ctx, wrong, f.runtime); err == nil || got.State != "unqualified" {
		t.Fatal(got, err)
	}
	rec, err := f.store.Activate(f.ctx, p, f.runtime)
	if err != nil || rec.Phase != "verified" || f.restarts != 1 {
		t.Fatal(rec, err)
	}
	f.runtime.Preflight = nil
	f.runtime.Restart = nil
	replay, err := f.store.PreviewActivation(f.ctx, p, f.runtime)
	if err != nil || replay.State != "recorded" || replay.Observation != nil ||
		replay.Record == nil || !reflect.DeepEqual(*replay.Record, rec) || f.restarts != 1 {
		t.Fatal(replay, err)
	}
	if _, err := f.store.PreviewActivation(f.ctx, wrong, f.runtime); err == nil {
		t.Fatal("conflicting operation replay accepted")
	}
}

// An explicit restart must not be confused with an already-running
// exact-version start or a lost manager request that had no effect.
func TestActivationExplicitSameVersionRestart(t *testing.T) {
	for _, mode := range []string{"ordinary_start", "restart", "no_effect", "lost_reply", "prepared_replay"} {
		t.Run(mode, func(t *testing.T) {
			f := newActivationFixture(t)
			p := f.request("same-version-" + mode)
			p.Target = f.old
			p.Restart = mode != "ordinary_start"
			before, err := inspectActivationProcess(f.ctx, f.runtime.Executable, f.runtime)
			if err != nil {
				t.Fatal(err)
			}
			controllerPID := f.controller.cmd.Process.Pid
			restart := f.runtime.Restart
			switch mode {
			case "no_effect":
				f.runtime.Restart = func(context.Context, *ProcessEvidence) error {
					f.restarts++
					return errors.New("fixture lost effect before restart")
				}
			case "lost_reply":
				f.runtime.Restart = func(ctx context.Context, expected *ProcessEvidence) error {
					if err := restart(ctx, expected); err != nil {
						return err
					}
					return errors.New("fixture manager reply lost after restart")
				}
			case "prepared_replay":
				root, err := f.store.open(f.ctx)
				if err != nil {
					t.Fatal(err)
				}
				err = writeActivation(f.ctx, root, activationName(p), ActivationRecord{Request: p, Phase: "prepared", PreparedAt: time.Now().UTC(), PreviousProcess: before.Running}, true)
				root.Close()
				if err != nil {
					t.Fatal(err)
				}
			}
			got, err := f.store.Activate(f.ctx, p, f.runtime)
			if mode == "no_effect" {
				if err == nil || got.Phase != "restart_requested" || f.restarts != 1 {
					t.Fatal("no-effect restart falsely qualified", got, err)
				}
				again, e := f.store.Activate(f.ctx, p, f.runtime)
				if e == nil || again.Phase != "restart_requested" || f.restarts != 1 {
					t.Fatal("uncertain restart repeated or qualified", again, e)
				}
				if err := restart(f.ctx, before.Running); err != nil {
					t.Fatal(err)
				}
				got, err = f.store.Activate(f.ctx, p, f.runtime)
				if err != nil || got.Phase != "verified" || f.restarts != 2 {
					t.Fatal("manual reconciliation failed", got, err)
				}
			} else {
				want := 1
				if mode == "ordinary_start" {
					want = 0
				}
				if err != nil || got.Phase != "verified" || f.restarts != want || got.RestartRequested != p.Restart {
					t.Fatal(got, err, f.restarts)
				}
			}
			if sameActivationProcess(before.Running, got.VerifiedProcess) == p.Restart {
				t.Fatal("wrong process incarnation", got)
			}
			if f.controller.cmd.Process.Pid != controllerPID {
				t.Fatal("independent Controller changed")
			}
			f.selected(t, AgentRole, f.old)
			restarts := f.restarts
			again, err := f.store.Activate(f.ctx, p, f.runtime)
			if err != nil || !reflect.DeepEqual(got, again) || f.restarts != restarts {
				t.Fatal("verified replay repeated effect", again, err)
			}
		})
	}
}
