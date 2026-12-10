package deployment

import (
	"context"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/nativeproc"
)

// NativeUnitPlan selects one fragment in the actual system unit search
// path. Application units use their existing independent role lock;
// auxiliary/engine templates may omit Role. No accounts, packages or
// dependencies are provisioned implicitly.
type NativeUnitPlan struct {
	Fragment  UnitFragment `json:"fragment"`
	Systemctl string       `json:"systemctl,omitempty"`
}

type NativeUnitStatus struct {
	Fragment      UnitFragment   `json:"fragment"`
	Ownership     *UnitOwnership `json:"ownership,omitempty"`
	NativePath    string         `json:"native_path,omitempty"`
	LoadState     string         `json:"load_state,omitempty"`
	ActiveState   string         `json:"active_state,omitempty"`
	UnitFileState string         `json:"unit_file_state,omitempty"`
	MainPID       int            `json:"main_pid,omitempty"`
	Job           string         `json:"job,omitempty"`
	ReloadNeeded  bool           `json:"reload_needed,omitempty"`
	DropIns       bool           `json:"drop_ins,omitempty"`
}

type unitLifecycle struct {
	plan   NativeUnitPlan
	client string
	run    func(context.Context, string, ...string) ([]byte, error)
}

func newUnitLifecycle(p NativeUnitPlan) (unitLifecycle, error) {
	var m unitLifecycle
	if err := p.Fragment.validate(); err != nil {
		return m, err
	}
	path, err := selectedNativeClient(p.Systemctl, "systemctl")
	if err != nil {
		return m, diagnostic.Wrap("deployment.unit_manager", err)
	}
	return unitLifecycle{plan: p, client: path, run: nativeSystemdCommand}, nil
}

func (m unitLifecycle) control(ctx context.Context, args ...string) ([]byte, error) {
	return m.run(ctx, m.client, append([]string{"--system", "--no-pager", "--full"}, args...)...)
}

func (m unitLifecycle) unit() string { return filepath.Base(m.plan.Fragment.Path) }

const lifecycleProperties = "Id,LoadState,ActiveState,MainPID,Job,NeedDaemonReload,FragmentPath,UnitFileState,DropInPaths"

func parseNativeProperties(raw []byte, required string) (map[string]string, error) {
	p, err := nativeproc.SystemdProperties(raw, required)
	return p, diagnostic.Wrap("deployment.unit_manager", err)
}

func (m unitLifecycle) instance(ctx context.Context, name string) (NativeUnitStatus, error) {
	out := NativeUnitStatus{Fragment: m.plan.Fragment}
	raw, err := m.control(ctx, "show", "--property="+lifecycleProperties, "--", name)
	if err != nil {
		return out, diagnostic.Wrap("deployment.unit_show", err)
	}
	p, err := parseNativeProperties(raw, lifecycleProperties)
	if err != nil {
		return out, err
	}
	if p["Id"] != name {
		return out, unitError("manager", "conflict", "native unit identity differs from selection")
	}
	pid, err := strconv.Atoi(p["MainPID"])
	if err != nil || pid < 0 || (p["NeedDaemonReload"] != "yes" && p["NeedDaemonReload"] != "no") {
		return out, unitError("manager", "unknown", "native process or reload state unavailable")
	}
	out.NativePath = p["FragmentPath"]
	out.LoadState = p["LoadState"]
	out.ActiveState = p["ActiveState"]
	out.MainPID = pid
	out.Job = p["Job"]
	out.ReloadNeeded = p["NeedDaemonReload"] == "yes"
	out.UnitFileState = p["UnitFileState"]
	out.DropIns = p["DropInPaths"] != ""
	return out, nil
}

// A systemd template cannot be queried with "show" as a concrete service.
// Enumerate native unit files (one complete successful traversal) and ask
// the manager for the exact template location only when present.
func (m unitLifecycle) files(ctx context.Context) (map[string]string, error) {
	raw, err := m.control(ctx, "list-unit-files", "--no-legend", "--plain", "--type=service")
	if err != nil {
		return nil, diagnostic.Wrap("deployment.unit_files", err)
	}
	out := map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		f := strings.Fields(line)
		if len(f) < 2 {
			return nil, unitError("manager", "unknown", "native unit file inventory incomplete")
		}
		if _, exists := out[f[0]]; exists {
			return nil, unitError("manager", "unknown", "ambiguous native unit file inventory")
		}
		out[f[0]] = f[1]
	}
	return out, nil
}

func (m unitLifecycle) inspect(ctx context.Context) (NativeUnitStatus, error) {
	if !templateUnit(m.unit()) {
		return m.instance(ctx, m.unit())
	}
	out := NativeUnitStatus{Fragment: m.plan.Fragment, LoadState: "not-found"}
	files, err := m.files(ctx)
	if err != nil {
		return out, err
	}
	state, ok := files[m.unit()]
	if !ok {
		return out, nil
	}
	out.UnitFileState = state
	raw, err := m.control(ctx, "cat", "--", m.unit())
	if err != nil {
		return out, diagnostic.Wrap("deployment.unit_template", err)
	}
	first, _, ok := strings.Cut(string(raw), "\n")
	path, ok2 := strings.CutPrefix(first, "# ")
	if !ok || !ok2 || !filepath.IsAbs(path) {
		return out, unitError("manager", "unknown", "native template location unavailable")
	}
	out.LoadState = "template"
	out.NativePath = path
	return out, nil
}

func (m unitLifecycle) matches(o NativeUnitStatus) bool {
	return o.NativePath == m.plan.Fragment.Path && !o.ReloadNeeded && (o.LoadState == "loaded" || o.LoadState == "template")
}

// Share the actual native occupancy admission between preview and apply.
func (m unitLifecycle) checkInstallOccupancy(before NativeUnitStatus, adopt bool) error {
	if adopt {
		if !m.matches(before) {
			return unitError("adopt", "conflict", "selected fragment is not the current effective native unit")
		}
	} else if before.NativePath != "" && before.NativePath != m.plan.Fragment.Path ||
		before.NativePath == "" && (before.LoadState != "not-found" || before.DropIns || before.Job != "") {
		return unitError("install", "conflict", "another native unit or override already occupies the selected identity")
	}
	return nil
}

func (m unitLifecycle) reload(ctx context.Context) error {
	_, err := m.control(ctx, "daemon-reload")
	return diagnostic.Wrap("deployment.unit_reload", err)
}

func (s VersionStore) withLifecycleRole(ctx context.Context, p NativeUnitPlan, fn func() error) error {
	if p.Fragment.Role == "" {
		return fn()
	}
	root, err := s.open(ctx)
	if err != nil {
		return err
	}
	defer root.Close()
	lock, err := lockRole(root, p.Fragment.Role)
	if err != nil {
		return err
	}
	defer lock.Close()
	return fn()
}

// InstallSystemdUnit joins exact fragment publication/adoption to native
// manager readback. It neither enables nor starts the unit. Reconciliation
// after a reload failure reuses the retained exact fragment.
func (s VersionStore) InstallSystemdUnit(ctx context.Context, p NativeUnitPlan, source []byte, adopt bool) (NativeUnitStatus, error) {
	m, err := newUnitLifecycle(p)
	if err != nil {
		return NativeUnitStatus{}, err
	}
	return s.installSystemdUnit(ctx, m, source, adopt)
}

func (s VersionStore) installSystemdUnit(ctx context.Context, m unitLifecycle, source []byte, adopt bool) (out NativeUnitStatus, err error) {
	err = s.withLifecycleRole(ctx, m.plan, func() error {
		before, e := m.inspect(ctx)
		out = before
		if e != nil {
			return e
		}
		if e = m.checkInstallOccupancy(before, adopt); e != nil {
			return e
		}
		owner, e := s.publishUnit(ctx, m.plan.Fragment, source, adopt)
		if owner.Origin != "" {
			out.Ownership = &owner
		}
		if e != nil {
			return e
		}
		// Adoption is observational. Install/recovery requests reload only
		// when the manager has not yet accepted the exact selected file.
		if !adopt && (!m.matches(before) || templateUnit(m.unit())) {
			if e = m.reload(ctx); e != nil {
				return e
			}
		}
		out, e = m.inspect(ctx)
		out.Ownership = &owner
		if e != nil {
			return e
		}
		if !m.matches(out) {
			return unitError("install", "unknown", "selected fragment published; native manager readback differs")
		}
		return nil
	})
	return
}

func (s VersionStore) InspectSystemdUnit(ctx context.Context, p NativeUnitPlan) (NativeUnitStatus, error) {
	m, err := newUnitLifecycle(p)
	if err != nil {
		return NativeUnitStatus{}, err
	}
	out, err := m.inspect(ctx)
	if err != nil {
		return out, err
	}
	owner, err := s.observeUnit(ctx, p.Fragment)
	if err != nil {
		return out, err
	}
	out.Ownership = &owner
	if !m.matches(out) {
		return out, unitError("observe", "conflict", "owned fragment is not the effective native unit")
	}
	return out, nil
}

// Only actual stopped/non-enabled native state is enough for removal.
// Other manager states remain visible, not inferred to be safe.
func stoppedUnit(o NativeUnitStatus) bool {
	if o.MainPID != 0 || o.Job != "" || o.ReloadNeeded || (o.ActiveState != "inactive" && o.ActiveState != "failed") {
		return false
	}
	return o.UnitFileState == "disabled" || o.UnitFileState == "static" || o.UnitFileState == "indirect"
}

func (m unitLifecycle) unused(ctx context.Context) error {
	o, err := m.inspect(ctx)
	if err != nil {
		return err
	}
	if !m.matches(o) {
		return unitError("remove", "conflict", "selected native unit differs from effective fragment")
	}
	if !templateUnit(m.unit()) {
		if !stoppedUnit(o) {
			return unitError("remove", "conflict", "stop and disable the selected service before removing its fragment")
		}
		return nil
	}
	// A template may have independent active or enabled instances even
	// when the template itself has no PID. Qualify actual consumers, not
	// every unit which happens to share a name prefix.
	if o.UnitFileState != "disabled" && o.UnitFileState != "static" && o.UnitFileState != "indirect" {
		return unitError("remove", "conflict", "selected template is enabled or has unresolved native file state")
	}
	files, err := m.files(ctx)
	if err != nil {
		return err
	}
	raw, err := m.control(ctx, "list-units", "--all", "--no-legend", "--plain", "--type=service")
	if err != nil {
		return diagnostic.Wrap("deployment.unit_instances", err)
	}
	names := map[string]bool{}
	for name := range files {
		names[name] = true
	}
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		f := strings.Fields(line)
		if len(f) < 4 {
			return unitError("manager", "unknown", "native service inventory incomplete")
		}
		names[f[0]] = true
	}
	prefix := strings.TrimSuffix(m.unit(), ".service")
	for name := range names {
		if name == m.unit() || !strings.HasPrefix(name, prefix) || !strings.HasSuffix(name, ".service") {
			continue
		}
		instance, err := m.instance(ctx, name)
		if err != nil {
			return err
		}
		if instance.NativePath == m.plan.Fragment.Path && !stoppedUnit(instance) {
			return unitError("remove", "conflict", "selected template still has an active, enabled or unresolved native instance")
		}
	}
	return nil
}

// Detach changes only the retained ownership admission. It deliberately
// does not stop an existing service or undo out-of-band modifications.
func (s VersionStore) DetachSystemdUnit(ctx context.Context, p NativeUnitPlan) error {
	if err := p.Fragment.validate(); err != nil {
		return err
	}
	return s.withLifecycleRole(ctx, p, func() error { return s.releaseUnit(ctx, p.Fragment, false, nil, nil) })
}

// RemoveSystemdUnit deletes only the exact owned fragment after checking
// native stopped/disabled state (and actual template consumers). It does
// not stop anything, erase application state, or claim absence of an
// alternative unmanaged unit which becomes visible after removal.
func (s VersionStore) RemoveSystemdUnit(ctx context.Context, p NativeUnitPlan) (NativeUnitStatus, error) {
	m, err := newUnitLifecycle(p)
	if err != nil {
		return NativeUnitStatus{}, err
	}
	return s.removeSystemdUnit(ctx, m)
}

func (s VersionStore) removeSystemdUnit(ctx context.Context, m unitLifecycle) (out NativeUnitStatus, err error) {
	out.Fragment = m.plan.Fragment
	err = s.withLifecycleRole(ctx, m.plan, func() error {
		return s.releaseUnit(ctx, m.plan.Fragment, true, func() error { return m.unused(ctx) }, func() error {
			// The previous call might have removed the file before losing its
			// reply. Repeating a reload is safe; never repeat stop or disable.
			if e := m.reload(ctx); e != nil {
				return e
			}
			var e error
			out, e = m.inspect(ctx)
			if e != nil {
				return e
			}
			if out.NativePath == m.plan.Fragment.Path || out.ReloadNeeded {
				return unitError("remove", "unknown", "native manager still reports the removed fragment")
			}
			return nil
		})
	})
	return
}

// ManageSystemdApplication covers explicitly selected local stop and
// boot enablement independently. Start/update/rollback reuse Activate
// and its application readiness, recovery and historical receipts.
func (s VersionStore) ManageSystemdApplication(ctx context.Context, p NativeUnitPlan, b SystemdBinding, action string) (out NativeUnitStatus, err error) {
	m, err := newUnitLifecycle(p)
	if err != nil {
		return out, err
	}
	if b.Role != p.Fragment.Role || b.Unit != m.unit() {
		return out, unitError("binding", "conflict", "selected application role/unit differs from native fragment")
	}
	if action != "stop" && action != "enable" && action != "disable" {
		return out, unitError("action", "validation", "select stop, enable or disable; start/update use activation")
	}
	// Use the same native client on both sides of the binding.
	b.Systemctl = m.client
	runtime, err := s.BindSystemdRuntime(b, nil, nil)
	if err != nil {
		return out, err
	}
	err = s.withLifecycleRole(ctx, p, func() error {
		var e error
		out, e = s.manageSystemdApplicationLocked(ctx, m, runtime, action, nil)
		return e
	})
	return
}

// BindActivationBootEnablement selects the same owned native unit for the
// ordinary activation completion step. The callback is private to Activate
// and runs under its existing role lock; it never acquires that lock twice.
func (s VersionStore) BindActivationBootEnablement(p NativeUnitPlan, runtime ActivationRuntime) (ActivationRuntime, error) {
	m, err := newUnitLifecycle(p)
	if err != nil {
		return runtime, err
	}
	return s.bindActivationBootEnablement(m, runtime)
}

func (s VersionStore) bindActivationBootEnablement(m unitLifecycle, runtime ActivationRuntime) (ActivationRuntime, error) {
	if m.plan.Fragment.Role != runtime.Role || runtime.UnitGeneration == "" || runtime.MainPID == nil {
		return runtime, unitError("enable", "conflict", "select the exact owned activation unit")
	}
	selected := runtime
	runtime.enableBoot = func(ctx context.Context, expected ProcessEvidence) error {
		_, err := s.manageSystemdApplicationLocked(ctx, m, selected, "enable", &expected)
		return err
	}
	return runtime, nil
}

// The caller holds the role lock. Reuse one native manager effect and
// readback implementation for explicit lifecycle and activation completion.
func (s VersionStore) manageSystemdApplicationLocked(ctx context.Context, m unitLifecycle, runtime ActivationRuntime, action string, expected *ProcessEvidence) (out NativeUnitStatus, err error) {
	err = func() error {
		owner, e := s.observeUnit(ctx, m.plan.Fragment)
		if e != nil {
			return e
		}
		out, e = m.inspect(ctx)
		out.Ownership = &owner
		if e != nil {
			return e
		}
		if !m.matches(out) {
			return unitError("binding", "conflict", "selected native unit differs from owned fragment")
		}
		pid, e := runtime.MainPID(ctx)
		if e != nil {
			return e
		}
		if expected != nil {
			if owner.Generation != runtime.UnitGeneration || pid != expected.PID || out.MainPID != pid {
				return unitError("enable", "conflict", "selected native ownership or process changed")
			}
			o, e := inspectActivationProcess(ctx, runtime.Executable, runtime)
			if e != nil {
				return e
			}
			if !sameActivationProcess(expected, o.Running) {
				return unitError("enable", "conflict", "selected process incarnation changed")
			}
		}
		switch action {
		case "stop":
			if pid > 0 {
				o, e := inspectActivationProcess(ctx, runtime.Executable, runtime)
				if e != nil {
					return e
				}
				if o.Running == nil || o.Running.PID != pid {
					return unitError("stop", "conflict", "selected process changed")
				}
				if e = runtime.Stop(ctx, o.Running); e != nil {
					return e
				}
			}
		case "enable", "disable":
			// Reconcile an already enabled unit without repeating a manager effect.
			if expected == nil || out.UnitFileState != "enabled" {
				_, e = m.control(ctx, action, "--", m.unit())
				if e != nil {
					return diagnostic.Wrap("deployment.unit_"+action, e)
				}
			}
		}
		out, e = m.inspect(ctx)
		out.Ownership = &owner
		if e != nil {
			return e
		}
		if !m.matches(out) {
			return unitError("action", "unknown", "effective native service changed after manager request")
		}
		afterPID, e := runtime.MainPID(ctx)
		if e != nil {
			return e
		}
		if expected != nil {
			currentOwner, e := s.observeUnit(ctx, m.plan.Fragment)
			if e != nil {
				return e
			}
			if currentOwner != owner || afterPID != expected.PID {
				return unitError("enable", "conflict", "selected native ownership or process changed during enablement")
			}
			o, e := inspectActivationProcess(ctx, runtime.Executable, runtime)
			if e != nil {
				return e
			}
			if !sameActivationProcess(expected, o.Running) {
				return unitError("enable", "conflict", "selected process incarnation changed during enablement")
			}
		}
		if afterPID != out.MainPID {
			return unitError("action", "conflict", "native process changed during readback")
		}
		switch action {
		case "stop":
			if out.MainPID != 0 || out.Job != "" || (out.ActiveState != "inactive" && out.ActiveState != "failed") {
				return unitError("stop", "unknown", "selected service has not stopped")
			}
		case "enable":
			if out.UnitFileState != "enabled" {
				return unitError("enable", "unknown", "persistent native boot enablement not verified")
			}
		case "disable":
			if out.UnitFileState != "disabled" && out.UnitFileState != "static" && out.UnitFileState != "indirect" {
				return unitError("disable", "unknown", "native boot disablement not verified")
			}
		}
		return nil
	}()
	return
}
