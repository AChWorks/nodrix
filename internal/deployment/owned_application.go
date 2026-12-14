package deployment

import (
	"bytes"
	"context"
	"os"
	"path/filepath"

	"github.com/AChWorks/nodrix/internal/artifact"
	"github.com/AChWorks/nodrix/internal/diagnostic"
)

// ObserveOwnedApplicationBinding resolves the exact currently owned
// native fragment, its effective unit/account, and the selected installed
// executable for an explicitly selected application/configuration.
// This is read-only selection, not adoption or authority to execute;
// activation independently revalidates each identity under its locks.
func (s VersionStore) ObserveOwnedApplicationBinding(ctx context.Context, fragment string, b SystemdBinding) (p NativeUnitPlan, binding SystemdBinding, selected artifact.Identity, err error) {
	if !filepath.IsAbs(fragment) || filepath.Clean(fragment) != fragment ||
		filepath.Base(fragment) != b.Unit || (b.Role != AgentRole && b.Role != ControllerRole) ||
		!exactServiceName(b.Unit) || !filepath.IsAbs(b.Config) {
		return p, binding, selected, unitError("binding", "validation", "select an existing application fragment, role and configuration")
	}
	if err = TrustedInstallDirectory(filepath.Dir(fragment)); err != nil {
		return
	}
	dir, err := os.OpenRoot(filepath.Dir(fragment))
	if err != nil {
		return p, binding, selected, err
	}
	defer dir.Close()
	raw, _, err := readUnitFile(ctx, dir, filepath.Base(fragment), false)
	if err != nil {
		return p, binding, selected, diagnostic.Wrap("deployment.application_fragment", err)
	}
	id, err := artifact.Hash(ctx, bytes.NewReader(raw))
	if err != nil {
		return p, binding, selected, err
	}
	p = NativeUnitPlan{Fragment: UnitFragment{Role: b.Role, Path: fragment, Identity: id}, Systemctl: b.Systemctl}
	status, err := s.InspectSystemdUnit(ctx, p)
	if err != nil {
		return p, binding, selected, err
	}
	b.Systemctl, err = selectedNativeClient(b.Systemctl, "systemctl")
	if err != nil {
		return p, binding, selected, err
	}
	p.Systemctl = b.Systemctl
	b.Busctl, err = selectedNativeClient(b.Busctl, "busctl")
	if err != nil {
		return p, binding, selected, err
	}
	native := systemdService{binding: b, run: nativeSystemdCommand}
	props, err := native.properties(ctx)
	if err != nil {
		return p, binding, selected, err
	}
	b.UID, b.GID, err = selectedServiceIDs(props["User"], props["Group"])
	if err != nil {
		return p, binding, selected, diagnostic.Wrap("deployment.application_account", err)
	}
	b.EffectiveUnit, err = native.effectiveUnit(ctx)
	if err != nil {
		return p, binding, selected, err
	}
	runtime, err := s.BindSystemdRuntime(b, nil, nil)
	if err != nil {
		return p, binding, selected, err
	}
	pid, err := runtime.MainPID(ctx)
	if err != nil {
		return p, binding, selected, err
	}
	if pid != status.MainPID {
		return p, binding, selected, unitError("binding", "conflict", "native process changed during owned application selection")
	}
	observed, err := Observe(ctx, runtime.Executable, nil)
	if err != nil {
		return p, binding, selected, err
	}
	if observed.Disk.File == nil {
		return p, binding, selected, unitError("binding", "observation", "selected installed executable unavailable")
	}
	selected = observed.Disk.File.Identity
	current, err := s.Selected(ctx, b.Role)
	if err != nil {
		return p, binding, selected, err
	}
	if current != selected.SHA256 {
		return p, binding, selected, unitError("binding", "conflict", "installed executable differs from the retained role selector")
	}
	if _, err = s.VerifiedExecutable(ctx, selected); err != nil {
		return
	}
	return p, b, selected, nil
}
