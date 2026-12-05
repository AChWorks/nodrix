package deployment

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

type lifecycleFixture struct {
	t          *testing.T
	store      VersionStore
	manager    unitLifecycle
	data       []byte
	native     map[string]NativeUnitStatus
	reloads    int
	reloadFail bool
	fallback   string
}

func newLifecycleFixture(t *testing.T, name string, role Role) *lifecycleFixture {
	t.Helper()
	dir := t.TempDir()
	store, err := CreateVersionStore(context.Background(), filepath.Join(dir, "store"))
	if err != nil {
		t.Fatal(err)
	}
	raw := []byte("[Service]\nExecStart=/selected/executable\n")
	f := &lifecycleFixture{t: t, store: store, data: raw, native: map[string]NativeUnitStatus{}}
	f.manager = unitLifecycle{plan: NativeUnitPlan{Fragment: UnitFragment{Path: filepath.Join(dir, name), Identity: versionBytes(raw), Role: role}}, client: "/fixture/systemctl", run: f.run}
	return f
}
func (f *lifecycleFixture) path() string { return f.manager.plan.Fragment.Path }
func (f *lifecycleFixture) unit() string { return f.manager.unit() }
func (f *lifecycleFixture) run(ctx context.Context, path string, args ...string) ([]byte, error) {
	f.t.Helper()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if path != f.manager.client || len(args) < 4 || strings.Join(args[:3], " ") != "--system --no-pager --full" {
		f.t.Fatal(path, args)
	}
	unit := args[len(args)-1]
	switch args[3] {
	case "show":
		if len(args) != 7 || args[4] != "--property="+lifecycleProperties || args[5] != "--" {
			f.t.Fatal(args)
		}
		o, ok := f.native[unit]
		if !ok {
			o = NativeUnitStatus{LoadState: "not-found", ActiveState: "inactive"}
		}
		reload := "no"
		if o.ReloadNeeded {
			reload = "yes"
		}
		drop := ""
		if o.DropIns {
			drop = "/selected/drop-in"
		}
		return []byte(fmt.Sprintf("Id=%s\nLoadState=%s\nActiveState=%s\nMainPID=%d\nJob=%s\nNeedDaemonReload=%s\nFragmentPath=%s\nUnitFileState=%s\nDropInPaths=%s\n", unit, o.LoadState, o.ActiveState, o.MainPID, o.Job, reload, o.NativePath, o.UnitFileState, drop)), nil
	case "daemon-reload":
		f.reloads++
		if f.reloadFail {
			return nil, errors.New("fixture reload reply lost")
		}
		if _, err := os.Stat(f.path()); err == nil {
			o, ok := f.native[f.unit()]
			if !ok {
				o = NativeUnitStatus{ActiveState: "inactive", UnitFileState: "disabled"}
			}
			o.NativePath = f.path()
			o.LoadState = "loaded"
			o.ReloadNeeded = false
			f.native[f.unit()] = o
		} else if errors.Is(err, os.ErrNotExist) {
			delete(f.native, f.unit())
			if f.fallback != "" {
				f.native[f.unit()] = NativeUnitStatus{NativePath: f.fallback, LoadState: "loaded", ActiveState: "inactive", UnitFileState: "disabled"}
			}
		} else {
			return nil, err
		}
		return nil, nil
	case "list-unit-files", "list-units":
		keys := []string{}
		for name := range f.native {
			keys = append(keys, name)
		}
		sort.Strings(keys)
		var b strings.Builder
		for _, name := range keys {
			o := f.native[name]
			if args[3] == "list-unit-files" {
				fmt.Fprintf(&b, "%s %s -\n", name, o.UnitFileState)
			} else if !templateUnit(name) {
				fmt.Fprintf(&b, "%s %s %s dead fixture\n", name, o.LoadState, o.ActiveState)
			}
		}
		return []byte(b.String()), nil
	case "cat":
		o, ok := f.native[unit]
		if !ok {
			return nil, os.ErrNotExist
		}
		return []byte("# " + o.NativePath + "\n" + string(f.data)), nil
	}
	f.t.Fatalf("unexpected native operation %q", args)
	return nil, errors.New("unexpected")
}

func (f *lifecycleFixture) install(source []byte, adopt bool) (NativeUnitStatus, error) {
	return f.store.installSystemdUnit(context.Background(), f.manager, source, adopt)
}
func (f *lifecycleFixture) remove() (NativeUnitStatus, error) {
	return f.store.removeSystemdUnit(context.Background(), f.manager)
}
func (f *lifecycleFixture) assertFile(want []byte) {
	f.t.Helper()
	raw, err := os.ReadFile(f.path())
	if want == nil {
		if !errors.Is(err, os.ErrNotExist) {
			f.t.Fatal("unexpected unit file", err)
		}
		return
	}
	if err != nil || string(raw) != string(want) {
		f.t.Fatal("unit file changed", err)
	}
}

func TestOwnedNativeUnitInstallReconcileAndRemove(t *testing.T) {
	f := newLifecycleFixture(t, "nodrix-controller.service", ControllerRole)
	ctx := context.Background()
	u := f.manager.plan.Fragment
	sibling := filepath.Join(filepath.Dir(f.path()), "unrelated.service")
	if err := os.WriteFile(sibling, []byte("unrelated"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := f.install([]byte("wrong"), false); err == nil {
		t.Fatal("unverified source installed")
	}
	f.assertFile(nil)
	if f.reloads != 0 {
		t.Fatal("manager mutated after invalid source")
	}
	f.reloadFail = true
	first, err := f.install(f.data, false)
	if err == nil || first.Ownership == nil {
		t.Fatal("lost reload treated as installation success", first, err)
	}
	f.assertFile(f.data)
	f.reloadFail = false
	second, err := f.install(nil, false)
	if err != nil || second.Ownership == nil || second.Ownership.Generation != first.Ownership.Generation || second.NativePath != f.path() || f.reloads != 2 {
		t.Fatal("retained source not recovered", second, err, f.reloads)
	}
	if _, err = f.install(nil, false); err != nil || f.reloads != 2 {
		t.Fatal("unnecessary repeat reload", err, f.reloads)
	}
	// Native active or enabled states are not removal permission.
	o := f.native[f.unit()]
	for _, change := range []NativeUnitStatus{
		{ActiveState: "active", MainPID: 12, UnitFileState: "disabled"},
		{ActiveState: "inactive", UnitFileState: "enabled"},
		{ActiveState: "inactive", UnitFileState: "disabled", Job: "19"},
	} {
		change.LoadState = "loaded"
		change.NativePath = f.path()
		f.native[f.unit()] = change
		if _, err = f.remove(); err == nil {
			t.Fatal("unsafe removal", change)
		}
		f.assertFile(f.data)
	}
	f.native[f.unit()] = o
	// The exact owned file was removed, but manager reload did not finish.
	// A new install cannot turn an unresolved uninstall into a restart.
	f.reloadFail = true
	if _, err = f.remove(); err == nil {
		t.Fatal("lost removal readback accepted")
	}
	f.assertFile(nil)
	if _, err = f.install(f.data, false); err == nil {
		t.Fatal("pending uninstall republished")
	}
	if err = f.store.DetachSystemdUnit(ctx, f.manager.plan); err == nil {
		t.Fatal("pending uninstall detached")
	}
	f.reloadFail = false
	f.fallback = "/vendor/nodrix-controller.service"
	final, err := f.remove()
	if err != nil || final.NativePath != f.fallback || final.Ownership != nil {
		t.Fatal("fallback native unit not preserved/reported", final, err)
	}
	if _, err = f.store.observeUnit(ctx, u); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("ownership not released", err)
	}
	if raw, err := os.ReadFile(sibling); err != nil || string(raw) != "unrelated" {
		t.Fatal("sibling changed", err)
	}
}

func TestNativeUnitExplicitAdoptionDetachAndGeneration(t *testing.T) {
	f := newLifecycleFixture(t, "nodrix-agent.service", AgentRole)
	ctx := context.Background()
	if err := os.WriteFile(f.path(), f.data, 0644); err != nil {
		t.Fatal(err)
	}
	f.native[f.unit()] = NativeUnitStatus{NativePath: f.path(), LoadState: "loaded", ActiveState: "active", MainPID: 42, UnitFileState: "enabled", DropIns: true}
	if _, err := f.install(f.data, false); err == nil {
		t.Fatal("existing exact file implicitly adopted")
	}
	first, err := f.install(nil, true)
	if err != nil || first.Ownership == nil || first.Ownership.Origin != "adopted" || first.MainPID != 42 || f.reloads != 0 {
		t.Fatal(first, err)
	}
	if _, err = f.remove(); err == nil {
		t.Fatal("active adopted unit removed")
	}
	if err = f.store.DetachSystemdUnit(ctx, f.manager.plan); err != nil {
		t.Fatal(err)
	}
	f.assertFile(f.data)
	second, err := f.install(nil, true)
	if err != nil || second.Ownership.Generation == first.Ownership.Generation {
		t.Fatal("re-adoption reused authority incarnation", second, err)
	}
	// Drift must never be deleted, but the local operator can relinquish
	// management of a changed unit without changing its external file.
	changed := []byte("external replacement")
	if err = os.WriteFile(f.path(), changed, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err = f.remove(); err == nil {
		t.Fatal("changed adopted unit removed")
	}
	if err = f.store.DetachSystemdUnit(ctx, f.manager.plan); err != nil {
		t.Fatal(err)
	}
	f.assertFile(changed)
	if f.reloads != 0 {
		t.Fatal("adoption/detach reloaded manager")
	}
}

func TestNativeTemplateActualConsumersAndForeignInstances(t *testing.T) {
	f := newLifecycleFixture(t, "nodrix-frp-client@.service", "")
	if _, err := f.install(f.data, false); err != nil {
		t.Fatal(err)
	}
	same := "nodrix-frp-client@active.service"
	foreign := "nodrix-frp-client@foreign.service"
	f.native[same] = NativeUnitStatus{NativePath: f.path(), LoadState: "loaded", ActiveState: "active", MainPID: 99, UnitFileState: "enabled"}
	f.native[foreign] = NativeUnitStatus{NativePath: "/other/independent.service", LoadState: "loaded", ActiveState: "active", MainPID: 100, UnitFileState: "enabled"}
	if _, err := f.remove(); err == nil {
		t.Fatal("active template consumer ignored")
	}
	f.assertFile(f.data)
	f.native[same] = NativeUnitStatus{NativePath: f.path(), LoadState: "loaded", ActiveState: "inactive", UnitFileState: "disabled"}
	final, err := f.remove()
	if err != nil || final.LoadState != "not-found" || f.native[foreign].MainPID != 100 {
		t.Fatal(final, err)
	}
	f.assertFile(nil)
}

func TestNativeUnitConflictAndRoleLock(t *testing.T) {
	f := newLifecycleFixture(t, "nodrix-agent.service", AgentRole)
	ctx := context.Background()
	f.native[f.unit()] = NativeUnitStatus{NativePath: "/vendor/other.service", LoadState: "loaded", ActiveState: "inactive"}
	if _, err := f.install(f.data, false); err == nil {
		t.Fatal("shadowed native unit allowed")
	}
	f.assertFile(nil)
	delete(f.native, f.unit())
	root, err := f.store.open(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	lock, err := lockRole(root, AgentRole)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.install(f.data, false); err == nil {
		t.Fatal("concurrent same-role lifecycle allowed")
	}
	lock.Close()
	if err = os.Symlink("/foreign", f.path()); err != nil {
		t.Fatal(err)
	}
	if _, err = f.install(f.data, false); err == nil {
		t.Fatal("foreign link replaced")
	}
	if got, err := os.Readlink(f.path()); err != nil || got != "/foreign" {
		t.Fatal(got, err)
	}
	if err = os.Remove(f.path()); err != nil {
		t.Fatal(err)
	}
	// Interruption after durable ownership admission but before fragment
	// publication; retry uses retained bytes independently of source.
	if err = f.store.publishUnitOwner(ctx, f.manager.plan.Fragment, "installed", f.data); err != nil {
		t.Fatal(err)
	}
	if _, err = f.install(nil, false); err != nil {
		t.Fatal(err)
	}
	f.assertFile(f.data)
	// Unexpected private members must fail before touching public unit.
	marker := filepath.Join(f.store.directory, unitOwnerName(f.manager.plan.Fragment), "foreign")
	if err = os.WriteFile(marker, []byte("foreign"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = f.remove(); err == nil {
		t.Fatal("foreign record member ignored")
	}
	f.assertFile(f.data)
}
