package deployment

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"syscall"

	"github.com/AChWorks/nodrix/internal/artifact"
	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/privatefs"
)

// The ordinary shared store, native unit names and PATH entrypoint are
// part of the host installer layout. Custom installations stay explicit.
const (
	OrdinaryStore         = "/usr/local/libexec/nodrix"
	OrdinaryCommand       = "/usr/local/bin/nodrix"
	ordinaryUnitDirectory = "/etc/systemd/system"
	commandAlias          = "operator-command"
)

type OperatorCommandStatus struct {
	Path   string `json:"path"`
	Role   Role   `json:"role,omitempty"`
	State  string `json:"state"`
	Detail string `json:"detail,omitempty"`
}

func IsOrdinaryApplication(store string, u UnitFragment) bool {
	return store == OrdinaryStore && (u.Role == ControllerRole || u.Role == AgentRole) &&
		u.Path == filepath.Join(ordinaryUnitDirectory, "nodrix-"+string(u.Role)+".service")
}

func ReconcileOrdinaryCommand(ctx context.Context) OperatorCommandStatus {
	out := OperatorCommandStatus{Path: OrdinaryCommand, State: "unconfirmed"}
	s, err := OpenVersionStore(ctx, OrdinaryStore)
	if err == nil {
		out, err = s.reconcileOperatorCommand(ctx, OrdinaryCommand, ordinaryUnitDirectory)
	}
	if err != nil {
		out.State = "unconfirmed"
		out.Detail = diagnostic.Describe(err).String()
	}
	return out
}

func commandError(detail string) error {
	return diagnostic.Known("deployment.operator_command", "conflict", errors.New(detail))
}

// A retained immutable selector alone is not an installed role. Confirm
// the actual owned native fragment too. Detaching a unit relinquishes
// this ownership; stopped but still owned services remain selectable.
func (s VersionStore) commandRole(ctx context.Context, root, units *os.Root, unitDir string, role Role) (bool, error) {
	name := "nodrix-" + string(role) + ".service"
	u := UnitFragment{Role: role, Path: filepath.Join(unitDir, name)}
	if _, err := root.Lstat(unitOwnerName(u)); errors.Is(err, os.ErrNotExist) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	raw, _, err := readUnitFile(ctx, units, name, false)
	if err != nil {
		return false, diagnostic.Wrap("deployment.operator_command.unit", err)
	}
	u.Identity, err = artifact.Hash(ctx, bytes.NewReader(raw))
	if err != nil {
		return false, err
	}
	if _, _, err = readUnitOwner(ctx, root, u); err != nil {
		return false, err
	}
	if pending, err := pendingUnitRemoval(ctx, root, u); err != nil || pending {
		if err == nil {
			err = commandError("native unit removal remains unresolved; reconcile native lifecycle first")
		}
		return false, err
	}
	digest, err := readSelection(root, role)
	if err != nil {
		return false, err
	}
	if digest == "" {
		// A prepared unit without a selected executable is not an
		// installed command; a later successful activation reconciles it.
		return false, nil
	}
	st, err := root.Lstat(filepath.Join(versionsDirectory, digest, executableMember))
	if err != nil {
		return false, err
	}
	if err = inspectVersion(ctx, root, artifact.Identity{SHA256: digest, Bytes: st.Size()}); err != nil {
		return false, err
	}
	return true, nil
}

// An unrelated file or symlink is never replaced. The public link targets
// only our reserved store alias (not a manually selected role executable).
// The alias follows the preferred role's atomic version selection, so
// upgrade/rollback never rewrites or copies a separate CLI binary.
func ownedCommandLink(root *os.Root, name string, allowed ...string) (string, error) {
	st, err := root.Lstat(name)
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	owner, ok := st.Sys().(*syscall.Stat_t)
	if !ok || owner.Uid != uint32(os.Geteuid()) || st.Mode()&os.ModeSymlink == 0 {
		return "", commandError("command path is occupied by an unrelated entry; retain it and use the explicit installed executable")
	}
	target, err := root.Readlink(name)
	if err != nil {
		return "", err
	}
	for _, want := range allowed {
		if target == want {
			return target, nil
		}
	}
	return "", commandError("command path is occupied by an unrelated link; retain it and use the explicit installed executable")
}

func setCommandLink(root *os.Root, name, current, target string, allowed ...string) error {
	again, err := ownedCommandLink(root, name, allowed...)
	if err != nil {
		return err
	}
	if again != current {
		return commandError("command entry changed; observe before retry")
	}
	if current == target {
		return privatefs.SyncDirectory(root, ".")
	}
	if target == "" {
		if err = root.Remove(name); err != nil {
			return err
		}
	} else if current == "" {
		// Symlink itself is no-replace, including dangling entries.
		if err = root.Symlink(target, name); err != nil {
			return err
		}
	} else {
		tmp := ".nodrix-command-" + diagnostic.NewRequestID() + ".partial"
		if err = root.Symlink(target, tmp); err != nil {
			return err
		}
		defer root.Remove(tmp)
		if err = root.Rename(tmp, name); err != nil {
			return err
		}
	}
	return privatefs.SyncDirectory(root, ".")
}

func (s VersionStore) reconcileOperatorCommand(ctx context.Context, commandPath, unitDir string) (out OperatorCommandStatus, err error) {
	out = OperatorCommandStatus{Path: commandPath, State: "unconfirmed"}
	root, err := s.open(ctx)
	if err != nil {
		return out, err
	}
	defer root.Close()
	// Serialize only command reconciliation. The existing role locks
	// serialize selection/unit ownership; take them in fixed order while
	// examining both roles, after the caller has released activation locks.
	for _, role := range []Role{CLIRole, ControllerRole, AgentRole} {
		lock, e := lockRole(root, role)
		if e != nil {
			return out, e
		}
		defer lock.Close()
	}
	if err = TrustedInstallDirectory(unitDir); err != nil {
		return out, err
	}
	units, err := os.OpenRoot(unitDir)
	if err != nil {
		return out, err
	}
	defer units.Close()
	binDir := filepath.Dir(commandPath)
	if err = TrustedInstallDirectory(binDir); err != nil {
		return out, err
	}
	bin, err := os.OpenRoot(binDir)
	if err != nil {
		return out, err
	}
	defer bin.Close()
	name := filepath.Base(commandPath)
	publicTarget := filepath.Join(s.directory, commandAlias)
	public, err := ownedCommandLink(bin, name, publicTarget)
	if err != nil {
		return out, err
	}
	targets := []string{"controller/nodrix", "agent/nodrix"}
	alias, err := ownedCommandLink(root, commandAlias, targets...)
	if err != nil {
		return out, err
	}
	var selected string
	for _, role := range []Role{ControllerRole, AgentRole} {
		installed, e := s.commandRole(ctx, root, units, unitDir, role)
		if e != nil {
			return out, e
		}
		if installed {
			out.Role = role
			selected = filepath.Join(string(role), executableMember)
			break
		}
	}
	if err = ctx.Err(); err != nil {
		return out, err
	}
	if selected == "" {
		if err = setCommandLink(bin, name, public, "", publicTarget); err != nil {
			return out, err
		}
		if err = setCommandLink(root, commandAlias, alias, "", targets...); err != nil {
			return out, err
		}
		if _, err = bin.Lstat(name); !errors.Is(err, os.ErrNotExist) {
			return out, commandError("command removal readback is unconfirmed; reconcile before retry")
		}
		if _, err = root.Lstat(commandAlias); !errors.Is(err, os.ErrNotExist) {
			return out, commandError("command alias removal readback is unconfirmed; reconcile before retry")
		}
		out.State = "absent"
		return out, nil
	}
	if err = setCommandLink(root, commandAlias, alias, selected, targets...); err != nil {
		return out, err
	}
	if err = setCommandLink(bin, name, public, publicTarget, publicTarget); err != nil {
		return out, err
	}
	got, err := filepath.EvalSymlinks(commandPath)
	digest, e := readSelection(root, out.Role)
	if err != nil || e != nil || got != s.versionPath(digest) {
		return out, commandError("command published but exact target readback is unconfirmed; reconcile before retry")
	}
	out.State = "available"
	return out, nil
}
