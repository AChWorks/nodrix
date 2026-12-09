package engine

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/protocol"
)

func selectionFixture() NativeArtifactSelection {
	return NativeArtifactSelection{
		Binary: "/opt/versions/selected/native", Digest: protocol.Digest([]byte("selected version")),
		Template: "/etc/systemd/system/selected@.service", TemplateDigest: protocol.Digest([]byte("selected template")),
	}
}

func TestNativeInstanceArtifactSelection(t *testing.T) {
	old := protocol.Digest([]byte("default version"))
	oldTemplate := protocol.Digest([]byte("default template"))
	sel := selectionFixture()
	b := Backhaul{Binary: "/opt/versions/default/native", Digest: old, Template: "/etc/systemd/system/nodrix-backhaul@.service",
		TemplateDigest: oldTemplate, Root: "/var/lib/nodrix/backhaul", Credentials: "/private/backhaul",
		Systemctl: "/usr/bin/systemctl", EngineUID: 501, EngineGID: 502, ObserveInterval: time.Second,
		Instances: map[string]NativeArtifactSelection{"chosen": sel, "bad": {Binary: "relative"}}}
	v := protocol.Resource{Engine: "backhaul", Instance: "chosen", Backhaul: &protocol.Backhaul{Transport: "tcp", Role: "client", Tunnel: "127.0.0.1:1234", Credential: "test"}}
	picked, err := b.selected(v)
	if err != nil || picked.Binary != sel.Binary || picked.Digest != sel.Digest || picked.Template != sel.Template ||
		picked.TemplateDigest != sel.TemplateDigest || picked.Root != b.Root || picked.Credentials != b.Credentials ||
		picked.EngineUID != b.EngineUID || picked.EngineGID != b.EngineGID || picked.Instances != nil {
		t.Fatal("selected Backhaul projection differs", picked, err)
	}
	originalDir, originalUnit := b.instance(v)
	chosenDir, chosenUnit := picked.instance(v)
	if originalDir != chosenDir || originalUnit == chosenUnit || b.identity(v).matches(picked.identity(v).marker([]byte("config"), nil)) {
		t.Fatal("selection must preserve state location without silently adopting another marker")
	}
	sibling := v
	sibling.Instance = "sibling"
	siblingRuntime, err := b.selected(sibling)
	if err != nil || siblingRuntime.Binary != b.Binary || siblingRuntime.Template != b.Template || siblingRuntime.Digest != old {
		t.Fatal("default sibling changed", siblingRuntime, err)
	}
	bad := v
	bad.Instance = "bad"
	ctx := context.Background()
	if _, err = b.Inspect(ctx, bad); err == nil {
		t.Fatal("bad Inspect fell back")
	}
	if _, err = b.ObserveBackhaulRuntime(ctx, bad); err == nil {
		t.Fatal("bad runtime read fell back")
	}
	for _, action := range []func(context.Context, protocol.Resource) error{b.Ensure, b.Repair, b.Remove} {
		if e := action(ctx, bad); e == nil || !IsNoEffect(e) {
			t.Fatal("bad mutation did not report no effect", e)
		}
	}

	runtime := &FRPRoleRuntime{Binary: "/opt/versions/default/frps", Digest: old, Template: "/etc/systemd/system/nodrix-frp-server@.service",
		TemplateDigest: oldTemplate, Root: "/var/lib/nodrix/frp", Credentials: "/private/frp", Systemctl: "/usr/bin/systemctl",
		SS: "/usr/bin/ss", EngineUID: 501, EngineGID: 502, ObserveInterval: time.Second,
		Instances: map[string]NativeArtifactSelection{"chosen": sel, "bad": {Binary: "relative"}}}
	f := FRP{Server: runtime}
	fResource := protocol.Resource{Engine: "frp", Instance: "chosen", FRP: &protocol.FRP{Credential: "test", Server: &protocol.FRPServer{Control: "127.0.0.1:1234"}}}
	selected, err := f.instance(fResource)
	if err != nil || selected.service.Binary != sel.Binary || selected.service.Template != sel.Template || selected.identity.Binary != sel.Digest ||
		selected.credentials != runtime.Credentials || selected.service.EngineUID != runtime.EngineUID {
		t.Fatal("selected FRP projection differs", err)
	}
	baseline := *runtime
	baseline.Instances = nil
	before, err := (FRP{Server: &baseline}).instance(fResource)
	if err != nil || before.dir != selected.dir || before.unit == selected.unit || before.identity.matches(selected.identity.marker(selected.config, nil)) {
		t.Fatal("FRP selection must not hide or implicitly adopt the old state", err)
	}
	sibling = fResource
	sibling.Instance = "sibling"
	siblingFRP, err := f.instance(sibling)
	if err != nil || siblingFRP.service.Binary != runtime.Binary || siblingFRP.service.Digest != old {
		t.Fatal("FRP default sibling changed", err)
	}
	bad = fResource
	bad.Instance = "bad"
	if _, err = f.Inspect(ctx, bad); err == nil {
		t.Fatal("bad FRP Inspect fell back")
	}
	if _, err = f.ObserveFRPRuntime(ctx, bad); err == nil {
		t.Fatal("bad FRP runtime read fell back")
	}
	for _, action := range []func(context.Context, protocol.Resource) error{f.Ensure, f.Repair, f.Remove} {
		if e := action(ctx, bad); e == nil || !IsNoEffect(e) {
			t.Fatal("bad FRP mutation did not report no effect", e)
		}
	}
}

func TestNativeInstanceSelectionPreservesProtectedSnapshot(t *testing.T) {
	f := makeFRPFileFixture(t)
	changed := f.identity
	changed.Binary = selectionFixture().Digest
	changed.Unit = "new@fixture.service"
	if _, err := inspectFRPFiles(changed, f.config, f.dir, f.uid, f.layout); !errors.Is(err, ErrForeign) {
		t.Fatal("incompatible selection admitted previous state", err)
	}
	if m, err := inspectFRPFiles(f.identity, f.config, f.dir, f.uid, f.layout); err != nil || m == nil || m.Binary != f.identity.Binary {
		t.Fatal("previous selection lost original protected state", err)
	}
}

func TestNativeInstanceCapabilityChecks(t *testing.T) {
	ctx := context.Background()
	sel := selectionFixture()
	sel.Binary = filepath.Join(t.TempDir(), "missing")
	sel.Template = filepath.Join(t.TempDir(), "missing@.service")
	selections := map[string]NativeArtifactSelection{"z": sel, "a": sel, "bad": {Binary: "relative"}}
	checks := observeConfiguredNativeSelections(ctx, "server_", selections, nil, nativeUnit{}, "frp_version_flag", []string{"--version"})
	if len(checks) != 7 || checks[0].Name != "server_instance_a_artifact_identity" ||
		checks[3].Name != "server_instance_bad_selection" || checks[4].Name != "server_instance_z_artifact_identity" {
		t.Fatal("instance checks not scoped and deterministic", checks)
	}
	for _, check := range checks {
		if check.State != "unknown" {
			t.Fatal("missing selection claimed verified", check)
		}
	}
	ctx, cancel := context.WithCancel(ctx)
	cancel()
	if got := observeConfiguredNativeSelections(ctx, "", selections, nil, nativeUnit{}, "frp_version_flag", []string{"--version"}); len(got) != 0 {
		t.Fatal("canceled traversal continued", got)
	}
}

func TestNativeMigrationTargetCapabilityChecks(t *testing.T) {
	ctx := context.Background()
	sel := selectionFixture()
	sel.Binary = filepath.Join(t.TempDir(), "missing")
	sel.Template = filepath.Join(t.TempDir(), "missing@.service")
	checks := observeConfiguredNativeSelections(ctx, "client_", nil, []NativeArtifactSelection{sel, sel, {}}, nativeUnit{}, "frp_version_flag", []string{"--version"})
	if len(checks) != 4 || checks[0].Name != "client_migration_"+sel.ID()+"_artifact_identity" ||
		checks[3].Name != "client_migration_selection" {
		t.Fatal("migration target observations not exact and deduplicated", checks)
	}
	for _, check := range checks {
		if check.State != "unknown" {
			t.Fatal("unverified migration target claimed ready", check)
		}
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if got := observeConfiguredNativeSelections(canceled, "", nil, []NativeArtifactSelection{sel, {}}, nativeUnit{}, "backhaul_version_flag", []string{"-v"}); len(got) != 0 {
		t.Fatal("canceled target observation continued", got)
	}
}
