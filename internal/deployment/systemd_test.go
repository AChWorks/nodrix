package deployment

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/AChWorks/nodrix/internal/artifact"
)

type systemdFixture struct {
	t                  *testing.T
	unit               systemdService
	props              map[string]string
	config             []byte
	execPath           string
	argv               []string
	ignore             bool
	extra              bool
	restarts           int
	showCalls          int
	changeOnSecondShow bool
}

func newSystemdFixture(t *testing.T) *systemdFixture {
	t.Helper()
	f := &systemdFixture{t: t, config: []byte("# /selected/nodrix-test.service\n[Service]\n# accepted fixture bytes\n")}
	f.unit = systemdService{binding: SystemdBinding{Role: AgentRole, Unit: "nodrix-test.service", Config: "/selected config/agent.json", EffectiveUnit: versionBytes(f.config), UID: uint32(os.Getuid()), GID: uint32(os.Getgid()), Systemctl: "/fixture/systemctl", Busctl: "/fixture/busctl"}, argv: []string{"/selected store/agent/nodrix", "agent", "-config", "/selected config/agent.json"}}
	f.unit.run = f.run
	f.execPath = f.unit.argv[0]
	f.argv = append([]string(nil), f.unit.argv...)
	f.props = map[string]string{"Id": f.unit.binding.Unit, "LoadState": "loaded", "ActiveState": "inactive", "SubState": "dead", "MainPID": "0", "Job": "", "NeedDaemonReload": "no", "User": strconv.Itoa(os.Getuid()), "Group": strconv.Itoa(os.Getgid())}
	return f
}

func (f *systemdFixture) run(ctx context.Context, path string, args ...string) ([]byte, error) {
	f.t.Helper()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	match := func(want ...string) {
		if !reflect.DeepEqual(args, want) {
			f.t.Fatalf("unexpected native argv: %q != %q", args, want)
		}
	}
	if path == f.unit.binding.Systemctl {
		if len(args) < 4 {
			f.t.Fatal("short systemctl command", args)
		}
		switch args[3] {
		case "show":
			match("--system", "--no-pager", "--full", "show", "--property="+serviceProperties, "--", f.unit.binding.Unit)
			f.showCalls++
			if f.changeOnSecondShow && f.showCalls == 2 {
				f.props["ActiveState"] = "activating"
			}
			keys := make([]string, 0, len(f.props))
			for k := range f.props {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			var b strings.Builder
			for _, k := range keys {
				fmt.Fprintf(&b, "%s=%s\n", k, f.props[k])
			}
			return []byte(b.String()), nil
		case "cat":
			match("--system", "--no-pager", "--full", "cat", "--", f.unit.binding.Unit)
			return f.config, nil
		case "restart":
			match("--system", "--no-pager", "--full", "restart", "--", f.unit.binding.Unit)
			f.restarts++
			return nil, nil
		}
	}
	if path == f.unit.binding.Busctl {
		const object = "/org/freedesktop/systemd1/unit/nodrix_2dtest_2eservice"
		if len(args) < 3 {
			f.t.Fatal("short busctl command", args)
		}
		switch args[2] {
		case "call":
			match("--system", "--json=short", "call", managerService, "/org/freedesktop/systemd1", managerService+".Manager", "LoadUnit", "s", f.unit.binding.Unit)
			return json.Marshal(map[string]any{"type": "o", "data": []string{object}})
		case "get-property":
			match("--system", "--json=short", "get-property", managerService, object, managerService+".Service", "ExecStart")
			entry := []any{f.execPath, f.argv, f.ignore, 0, 0, 0, 0, 0, 0, 0}
			entries := [][]any{entry}
			if f.extra {
				entries = append(entries, entry)
			}
			return json.Marshal(map[string]any{"type": "a(sasbttttuii)", "data": entries})
		}
	}
	f.t.Fatalf("unexpected native command %q %q", path, args)
	return nil, errors.New("unexpected command")
}

func TestSystemdExactServiceBindingAndNativeRestart(t *testing.T) {
	f := newSystemdFixture(t)
	ctx := context.Background()
	if pid, err := f.unit.mainPID(ctx); err != nil || pid != 0 {
		t.Fatal(pid, err)
	}
	if err := f.unit.restart(ctx, nil); err != nil || f.restarts != 1 {
		t.Fatal(err, f.restarts)
	}
	// Structured argv distinguishes a path containing spaces from a
	// different argument list with an identical textual rendering.
	f.argv = []string{f.unit.argv[0], "agent", "-config", "/selected", "config/agent.json"}
	if err := f.unit.restart(ctx, nil); err == nil || f.restarts != 1 {
		t.Fatal("wrong native argv admitted", err)
	}
}

func TestSystemdNoEffectOnForeignOrUnknownIdentity(t *testing.T) {
	cases := map[string]func(*systemdFixture){
		"wrong unit":             func(f *systemdFixture) { f.props["Id"] = "foreign.service" },
		"absent unit":            func(f *systemdFixture) { f.props["LoadState"] = "not-found" },
		"unknown account":        func(f *systemdFixture) { delete(f.props, "Group") },
		"changed account":        func(f *systemdFixture) { f.props["Group"] = strconv.Itoa(os.Getgid() + 1) },
		"pending job":            func(f *systemdFixture) { f.props["Job"] = "123" },
		"reload pending":         func(f *systemdFixture) { f.props["NeedDaemonReload"] = "yes" },
		"changed effective unit": func(f *systemdFixture) { f.config = []byte("different unit") },
		"foreign binary":         func(f *systemdFixture) { f.execPath = "/foreign/nodrix" },
		"ignore failure":         func(f *systemdFixture) { f.ignore = true },
		"multiple ExecStart":     func(f *systemdFixture) { f.extra = true },
		"transitional":           func(f *systemdFixture) { f.props["ActiveState"] = "activating" },
		"unavailable main PID":   func(f *systemdFixture) { f.props["ActiveState"] = "active"; f.props["SubState"] = "running" },
		"changed state":          func(f *systemdFixture) { f.changeOnSecondShow = true },
	}
	for name, alter := range cases {
		t.Run(name, func(t *testing.T) {
			f := newSystemdFixture(t)
			alter(f)
			if err := f.unit.restart(context.Background(), nil); err == nil || f.restarts != 0 {
				t.Fatal("unqualified effect attempted", err, f.restarts)
			}
		})
	}
}

func TestSystemdLiveInvocationEvidence(t *testing.T) {
	f := newSystemdFixture(t)
	// The manager seam reports this real test process; procfs verification
	// is not mocked. No service-manager mutation occurs.
	f.unit.argv = append([]string(nil), os.Args...)
	f.argv = append([]string(nil), os.Args...)
	f.execPath = os.Args[0]
	f.props["ActiveState"] = "active"
	f.props["SubState"] = "running"
	f.props["MainPID"] = strconv.Itoa(os.Getpid())
	if pid, err := f.unit.mainPID(context.Background()); err != nil || pid != os.Getpid() {
		t.Fatal(pid, err)
	}
	if err := f.unit.restart(context.Background(), &ProcessEvidence{PID: os.Getpid(), StartTicks: "invalid-predecessor"}); err == nil || f.restarts != 0 {
		t.Fatal("changed process incarnation admitted", err, f.restarts)
	}
	f.unit.argv = append(f.unit.argv, "different")
	f.argv = append(f.argv, "different")
	if _, err := f.unit.mainPID(context.Background()); err == nil {
		t.Fatal("foreign live invocation accepted")
	}
}

func TestBindSystemdRoleAndAcceptedUnitIdentity(t *testing.T) {
	f := newActivationFixture(t)
	b := SystemdBinding{Role: AgentRole, Unit: "custom-node.service", Config: "/configured location/agent.json", EffectiveUnit: artifact.Identity{Bytes: 1, SHA256: f.old.SHA256}, UID: uint32(os.Getuid()), GID: uint32(os.Getgid()), Systemctl: "/selected/systemctl", Busctl: "/selected/busctl"}
	r, err := f.store.BindSystemdRuntime(b, nil, f.agent.ready)
	if err != nil || r.Role != AgentRole || r.Executable != f.runtime.Executable || r.Service == "" {
		t.Fatal(r.Role, r.Executable, err)
	}
	b.Unit = "another-custom.service"
	other, err := f.store.BindSystemdRuntime(b, nil, f.agent.ready)
	if err != nil || other.Service == r.Service {
		t.Fatal("distinct selected unit identity lost", err)
	}
	for _, bad := range []string{"*.service", "other.service?", "/path/unit.service", "unit\n.service"} {
		b.Unit = bad
		if _, err = f.store.BindSystemdRuntime(b, nil, f.agent.ready); err == nil {
			t.Fatal("ambiguous unit accepted", bad)
		}
	}
}

func TestSystemdPreservesExistingControllerPanelInvocation(t *testing.T) {
	f := newActivationFixture(t)
	b := SystemdBinding{Role: ControllerRole, Unit: "selected-controller.service", Config: "/selected/controller config.json", EffectiveUnit: f.old, UID: uint32(os.Getuid()), GID: uint32(os.Getgid()), Systemctl: "/selected/systemctl", Busctl: "/selected/busctl", Arguments: []string{"controller", "--panel-config=/selected/panel config.json", "--config", "/selected/controller config.json"}}
	r, err := f.store.BindSystemdRuntime(b, nil, nil)
	if err != nil || r.Config != b.Config || r.Role != ControllerRole {
		t.Fatal(r, err)
	}
	b.Arguments = []string{"controller", "--config", "/different"}
	if _, err = f.store.BindSystemdRuntime(b, nil, nil); err == nil {
		t.Fatal("different selected config admitted")
	}
}
