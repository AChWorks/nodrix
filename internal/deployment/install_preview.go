package deployment

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"

	"github.com/AChWorks/nodrix/internal/artifact"
	"github.com/AChWorks/nodrix/internal/diagnostic"
)

// InstallationInspection describes only the explicitly selected host, store,
// role and unit. It is not ownership, a lease, or proof of application
// compatibility. Preview does not create a store, lock, unit or selector.
type InstallationInspection struct {
	OS            string            `json:"os"`
	Arch          string            `json:"arch"`
	Store         string            `json:"store"`
	StoreState    string            `json:"store_state"`
	Selected      string            `json:"selected,omitempty"`
	Target        artifact.Identity `json:"target,omitzero"`
	ArtifactState string            `json:"artifact_state"`
	Configuration artifact.Identity `json:"configuration_identity,omitzero"`
	Systemctl     string            `json:"systemctl,omitempty"`
	Busctl        string            `json:"busctl,omitempty"`
	UnitState     string            `json:"unit_state"`
	Native        NativeUnitStatus  `json:"native"`
	EffectiveUnit artifact.Identity `json:"effective_unit,omitzero"`
}

func installationError(stage, class, detail string) error {
	return diagnostic.Known("deployment.install_"+stage, class, errors.New(detail))
}

// InspectInstallation reuses the actual protected store, fragment admission,
// and selected native runtime checks. Only the exact selected artifact is
// examined; a nonmatching installed binary is not a reason to upgrade it.
// An unresolved target (metadata not yet selected) is an observation, not
// permission to skip verification. The existing apply/activation paths
// independently recheck all their required facts.
func InspectInstallation(ctx context.Context, directory string, p NativeUnitPlan, b SystemdBinding, preparation ApplicationPreparation, target artifact.Identity, source []byte, adopt bool) (InstallationInspection, error) {
	out := InstallationInspection{OS: runtime.GOOS, Arch: runtime.GOARCH, Store: directory, StoreState: "unknown", ArtifactState: "unresolved", Target: target, UnitState: "unknown"}
	if !filepath.IsAbs(directory) || filepath.Clean(directory) != directory || directory == "/" ||
		(p.Fragment.Role != AgentRole && p.Fragment.Role != ControllerRole) ||
		p.Fragment.Role != b.Role || filepath.Base(p.Fragment.Path) != b.Unit ||
		(p.Systemctl != "" && b.Systemctl != "" && p.Systemctl != b.Systemctl) ||
		(target != (artifact.Identity{}) && !validVersion(target)) ||
		(b.EffectiveUnit != (artifact.Identity{}) && !validVersion(b.EffectiveUnit)) {
		return out, installationError("selection", "validation", "select exact local store, role, native unit and artifact identity")
	}
	if b.Systemctl == "" {
		b.Systemctl = p.Systemctl
	}
	client, err := selectedNativeClient(b.Systemctl, "systemctl")
	if err != nil {
		return out, diagnostic.Wrap("deployment.install_systemctl", err)
	}
	out.Systemctl, err = exec.LookPath(client)
	if err != nil {
		return out, diagnostic.Wrap("deployment.install_systemctl", err)
	}
	client, err = selectedNativeClient(b.Busctl, "busctl")
	if err != nil {
		return out, diagnostic.Wrap("deployment.install_busctl", err)
	}
	out.Busctl, err = exec.LookPath(client)
	if err != nil {
		return out, diagnostic.Wrap("deployment.install_busctl", err)
	}
	p.Systemctl, b.Systemctl, b.Busctl = out.Systemctl, out.Systemctl, out.Busctl
	m, err := newUnitLifecycle(p)
	if err != nil {
		return out, err
	}
	return inspectInstallation(ctx, out, m, b, preparation, source, adopt)
}

// The native manager seam is shared with lifecycle tests. No new public
// executor or alternative manager is introduced.
func inspectInstallation(ctx context.Context, out InstallationInspection, m unitLifecycle, b SystemdBinding, preparation ApplicationPreparation, source []byte, adopt bool) (InstallationInspection, error) {
	if err := ctx.Err(); err != nil {
		return out, err
	}
	store := VersionStore{directory: out.Store}
	var root *os.Root
	_, err := os.Lstat(out.Store)
	if errors.Is(err, os.ErrNotExist) {
		if err = trustedInstallDirectory(filepath.Dir(out.Store)); err != nil {
			return out, err
		}
		out.StoreState = "absent"
	} else if err != nil {
		return out, diagnostic.Wrap("deployment.install_store", err)
	} else {
		root, err = store.open(ctx)
		if err != nil {
			out.StoreState = "unqualified"
			return out, err
		}
		defer root.Close()
		out.StoreState = "owned"
		out.Selected, err = readSelection(root, b.Role)
		if err != nil {
			return out, err
		}
	}
	if out.Target != (artifact.Identity{}) {
		out.ArtifactState = "not_retained"
		if root != nil {
			name := filepath.Join(versionsDirectory, out.Target.SHA256)
			if _, err = root.Lstat(name); err == nil {
				if err = inspectVersion(ctx, root, out.Target); err != nil {
					out.ArtifactState = "unqualified"
					return out, err
				}
				out.ArtifactState = "verified_retained"
			} else if !errors.Is(err, os.ErrNotExist) {
				return out, err
			}
		}
	}

	// Check the existing selected configuration/recovery contract without
	// opening its journal or database. No configuration bytes are returned.
	a, err := store.BindApplicationPreparation(ctx, ActivationRuntime{
		Role: b.Role, Config: b.Config, UID: b.UID, GID: b.GID,
	}, preparation)
	if err != nil {
		return out, err
	}
	out.Configuration = a.ConfigurationIdentity
	if _, err = b.invocation(); err != nil {
		return out, err
	}

	out.Native, err = m.inspect(ctx)
	if err != nil {
		return out, err
	}
	if err = m.checkInstallOccupancy(out.Native, adopt); err != nil {
		out.UnitState = "conflict"
		return out, err
	}
	u := m.plan.Fragment
	if err = trustedInstallDirectory(filepath.Dir(u.Path)); err != nil {
		return out, err
	}
	parent, err := os.OpenRoot(filepath.Dir(u.Path))
	if err != nil {
		return out, err
	}
	defer parent.Close()
	raw, _, fileErr := readUnitFile(ctx, parent, filepath.Base(u.Path), false)
	if fileErr != nil && !errors.Is(fileErr, os.ErrNotExist) {
		return out, fileErr
	}
	var retained bool
	if root != nil {
		if _, err = root.Lstat(unitOwnerName(u)); err == nil {
			owner, _, e := readUnitOwner(ctx, root, u)
			if e != nil {
				return out, e
			}
			out.Native.Ownership = &owner
			pending, e := pendingUnitRemoval(ctx, root, u)
			if e != nil {
				return out, e
			}
			if pending || (owner.Origin == "adopted") != adopt {
				out.UnitState = "conflict"
				return out, installationError("unit", "conflict", "retained unit admission or removal differs from selected installation")
			}
			retained = true
		} else if !errors.Is(err, os.ErrNotExist) {
			return out, err
		}
	}
	switch {
	case fileErr == nil:
		if err = verifyUnitBytes(ctx, raw, u.Identity); err != nil {
			return out, err
		}
		if !retained && !adopt {
			out.UnitState = "unmanaged"
			return out, installationError("unit", "conflict", "existing exact native fragment requires explicit adoption")
		}
		out.UnitState = "adoption_candidate"
		if retained {
			out.UnitState = "retained"
		}
	case adopt:
		return out, installationError("unit", "conflict", "selected adoption fragment is absent")
	case retained:
		out.UnitState = "recoverable_publication"
	default:
		if err = verifyUnitBytes(ctx, source, u.Identity); err != nil {
			return out, err
		}
		out.UnitState = "available"
	}
	// A loaded exact native service can be qualified before any acquisition
	// or adoption. A partially published unit is left to the existing
	// native admission/reload path. Never silently accept unknown drop-ins.
	if m.matches(out.Native) {
		service := systemdService{binding: b, run: m.run}
		out.EffectiveUnit, err = service.effectiveUnit(ctx)
		if err != nil {
			return out, err
		}
		if b.EffectiveUnit != (artifact.Identity{}) && b.EffectiveUnit != out.EffectiveUnit ||
			b.EffectiveUnit == (artifact.Identity{}) && out.Native.DropIns {
			return out, installationError("unit", "conflict", "select the exact effective unit including its drop-ins")
		}
		b.EffectiveUnit = out.EffectiveUnit
		r, e := store.BindSystemdRuntime(b, nil, nil)
		if e != nil {
			return out, e
		}
		// Use the same native verifier and its exact invocation/account
		// contract, without creating ownership or activating anything.
		args, e := b.invocation()
		if e != nil {
			return out, e
		}
		service.binding = b
		service.argv = append([]string{r.Executable}, args...)
		pid, e := service.mainPID(ctx)
		if e != nil {
			return out, e
		}
		if pid != out.Native.MainPID {
			return out, installationError("unit", "conflict", "native main process changed during installation inspection")
		}
	}
	return out, ctx.Err()
}
