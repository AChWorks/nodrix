package deployment

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/AChWorks/nodrix/internal/artifact"
	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/nativeproc"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// SystemdBinding is an explicitly selected existing system service, not a
// claim that arbitrary discovered units are owned or safe to adopt. The
// accepted effective unit bytes include its selected fragment and drop-ins.
// Paths to native clients are optional: reuse the actual available clients,
// not a preferred package name or version.
type SystemdBinding struct {
	Role          Role
	Unit          string
	Config        string
	EffectiveUnit artifact.Identity
	UID           uint32
	GID           uint32
	Systemctl     string
	Busctl        string
	// Optional exact native invocation arguments (without argv[0]).
	// Preserve existing supported controller panel configuration and flag
	// ordering; no rewriting a compatible installed service.
	Arguments []string
}

type systemdService struct {
	binding SystemdBinding
	argv    []string
	// Narrow seam for parser/manager tests. Production uses native argv.
	run func(context.Context, string, ...string) ([]byte, error)
}

func selectedNativeClient(path, name string) (string, error) {
	if path == "" {
		return exec.LookPath(name)
	}
	if !filepath.IsAbs(path) {
		return "", errors.New("explicit native client path must be absolute")
	}
	return path, nil
}

func exactServiceName(name string) bool {
	// systemctl accepts glob patterns; this is one explicitly selected
	// canonical unit ID, never a pattern, filename or option.
	return name != ".service" && strings.HasSuffix(name, ".service") &&
		filepath.Base(name) == name && !strings.ContainsAny(name, "*?[\x00\r\n\t ")
}

func nativeSystemdCommand(ctx context.Context, path string, args ...string) ([]byte, error) {
	c := exec.CommandContext(ctx, path, args...)
	// Machine properties and cat identity must not depend on an interactive
	// pager or terminal color settings.
	c.Env = append(os.Environ(), "SYSTEMD_COLORS=0", "SYSTEMD_PAGER=cat", "LC_ALL=C")
	return c.Output()
}

func (s systemdService) control(ctx context.Context, args ...string) ([]byte, error) {
	return s.run(ctx, s.binding.Systemctl, append([]string{"--system", "--no-pager", "--full"}, args...)...)
}

func (s systemdService) effectiveUnit(ctx context.Context) (artifact.Identity, error) {
	raw, err := s.control(ctx, "cat", "--", s.binding.Unit)
	if err != nil {
		return artifact.Identity{}, diagnostic.Wrap("deployment.systemd_effective_unit", err)
	}
	return artifact.Hash(ctx, bytes.NewReader(raw))
}

// ObserveSystemdUnitIdentity is read-only evidence for explicit installation
// or adoption review. It does not authorize operation on the selected unit,
// return its contents, or treat a digest from discovery as trusted intent.
func ObserveSystemdUnitIdentity(ctx context.Context, systemctl, unit string) (artifact.Identity, error) {
	if !exactServiceName(unit) {
		return artifact.Identity{}, errors.New("one exact service unit ID required")
	}
	path, err := selectedNativeClient(systemctl, "systemctl")
	if err != nil {
		return artifact.Identity{}, diagnostic.Wrap("deployment.systemctl", err)
	}
	return (systemdService{binding: SystemdBinding{Systemctl: path, Unit: unit}, run: nativeSystemdCommand}).effectiveUnit(ctx)
}

// BindSystemdRuntime creates the concrete native runtime for an existing,
// independently admitted service. No install, reload, start or restart is
// performed here. Application-specific preflight/readiness retain their own
// authority, state compatibility, backup and reconnect semantics.
func (s VersionStore) BindSystemdRuntime(b SystemdBinding, preflight func(context.Context, ActivationRequest, Observation) error, ready func(context.Context, int) error) (ActivationRuntime, error) {
	if (b.Role != AgentRole && b.Role != ControllerRole) || !exactServiceName(b.Unit) ||
		!filepath.IsAbs(b.Config) || !validVersion(b.EffectiveUnit) {
		return ActivationRuntime{}, errors.New("exact selected role, unit, configuration and effective unit identity required")
	}
	path, err := s.Executable(b.Role)
	if err != nil {
		return ActivationRuntime{}, err
	}
	b.Systemctl, err = selectedNativeClient(b.Systemctl, "systemctl")
	if err != nil {
		return ActivationRuntime{}, diagnostic.Wrap("deployment.systemctl", err)
	}
	// Structured native ExecStart evidence avoids the ambiguous argv[]
	// rendering in systemctl show. No new Go dependency or package install.
	b.Busctl, err = selectedNativeClient(b.Busctl, "busctl")
	if err != nil {
		return ActivationRuntime{}, diagnostic.Wrap("deployment.systemd_bus_client", err)
	}
	args, err := b.invocation()
	if err != nil {
		return ActivationRuntime{}, err
	}
	unit := systemdService{binding: b, argv: append([]string{path}, args...), run: nativeSystemdCommand}
	identity, _ := json.Marshal(struct {
		Role                     Role
		Unit, Config, Executable string
		EffectiveUnit            artifact.Identity
		UID, GID                 uint32
		Arguments                []string
	}{b.Role, b.Unit, b.Config, path, b.EffectiveUnit, b.UID, b.GID, args})
	return ActivationRuntime{Service: protocol.Digest(identity), Role: b.Role, Executable: path, Config: b.Config, UID: b.UID, GID: b.GID,
		MainPID: unit.mainPID, Preflight: preflight, Restart: unit.restart, Stop: unit.stop, Ready: ready}, nil
}

func (b SystemdBinding) invocation() ([]string, error) {
	if len(b.Arguments) == 0 {
		return []string{string(b.Role), "-config", b.Config}, nil
	}
	args := slices.Clone(b.Arguments)
	if args[0] != string(b.Role) {
		return nil, errors.New("native invocation role differs from selected role")
	}
	f := flag.NewFlagSet("selected service", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	config := f.String("config", "", "")
	panel := f.String("panel-config", "", "")
	if err := f.Parse(args[1:]); err != nil || f.NArg() != 0 || *config != b.Config ||
		(*panel != "" && (b.Role != ControllerRole || !filepath.IsAbs(*panel))) {
		return nil, errors.New("native invocation differs from selected application configuration")
	}
	return args, nil
}

const managerService = "org.freedesktop.systemd1"

type busValue struct {
	Type string            `json:"type"`
	Data []json.RawMessage `json:"data"`
}

func decodeBusValue(raw []byte) (busValue, error) {
	var v busValue
	if err := json.Unmarshal(raw, &v); err != nil {
		return v, diagnostic.Wrap("deployment.systemd_bus_decode", err)
	}
	return v, nil
}

func (s systemdService) verifyExecStart(ctx context.Context) error {
	raw, err := s.run(ctx, s.binding.Busctl, "--system", "--json=short", "call", managerService,
		"/org/freedesktop/systemd1", managerService+".Manager", "GetUnit", "s", s.binding.Unit)
	if err != nil {
		return diagnostic.Wrap("deployment.systemd_unit_object", err)
	}
	v, err := decodeBusValue(raw)
	if err != nil {
		return err
	}
	var object string
	if v.Type != "o" || len(v.Data) != 1 || json.Unmarshal(v.Data[0], &object) != nil ||
		!strings.HasPrefix(object, "/org/freedesktop/systemd1/unit/") {
		return activationError("systemd_exec", "unknown", "native unit object identity unavailable")
	}
	raw, err = s.run(ctx, s.binding.Busctl, "--system", "--json=short", "get-property", managerService,
		object, managerService+".Service", "ExecStart")
	if err != nil {
		return diagnostic.Wrap("deployment.systemd_exec_start", err)
	}
	v, err = decodeBusValue(raw)
	if err != nil {
		return err
	}
	var fields []json.RawMessage
	var path string
	var argv []string
	var ignored bool
	// The first fields are the executable path, complete argv and
	// ignore-failure flag. Remaining manager statistics are not identity.
	if !strings.HasPrefix(v.Type, "a(sasb") || len(v.Data) != 1 ||
		json.Unmarshal(v.Data[0], &fields) != nil || len(fields) < 3 ||
		json.Unmarshal(fields[0], &path) != nil || json.Unmarshal(fields[1], &argv) != nil ||
		string(fields[2]) != "false" || json.Unmarshal(fields[2], &ignored) != nil ||
		ignored || path != s.argv[0] || !slices.Equal(argv, s.argv) {
		return activationError("systemd_exec", "conflict", "effective native service invocation differs from selected role")
	}
	return nil
}

const serviceProperties = "Id,LoadState,ActiveState,SubState,MainPID,Job,NeedDaemonReload,User,Group"

func (s systemdService) properties(ctx context.Context) (map[string]string, error) {
	raw, err := s.control(ctx, "show", "--property="+serviceProperties, "--", s.binding.Unit)
	if err != nil {
		return nil, diagnostic.Wrap("deployment.systemd_show", err)
	}
	out := map[string]string{}
	for _, line := range strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n") {
		k, v, ok := strings.Cut(line, "=")
		if !ok || k == "" {
			return nil, activationError("systemd_show", "unknown", "native service property response incomplete")
		}
		if _, duplicate := out[k]; duplicate {
			return nil, activationError("systemd_show", "unknown", "ambiguous native service property response")
		}
		out[k] = v
	}
	for _, k := range strings.Split(serviceProperties, ",") {
		if _, ok := out[k]; !ok {
			return nil, activationError("systemd_show", "unknown", "required native service property unavailable")
		}
	}
	return out, nil
}

func numericID(s string) (uint32, error) {
	v, err := strconv.ParseUint(s, 10, 32)
	return uint32(v), err
}

func selectedServiceIDs(name, group string) (uint32, uint32, error) {
	if name == "" {
		name = "0"
	}
	uid, err := numericID(name)
	var account *user.User
	if err != nil {
		account, err = user.Lookup(name)
		if err != nil {
			return 0, 0, err
		}
		uid, err = numericID(account.Uid)
		if err != nil {
			return 0, 0, err
		}
	}
	if group == "" {
		if account == nil {
			account, err = user.LookupId(strconv.FormatUint(uint64(uid), 10))
			if err != nil {
				return 0, 0, err
			}
		}
		gid, err := numericID(account.Gid)
		return uid, gid, err
	}
	gid, err := numericID(group)
	if err != nil {
		g, lookupErr := user.LookupGroup(group)
		if lookupErr != nil {
			return 0, 0, lookupErr
		}
		gid, err = numericID(g.Gid)
	}
	return uid, gid, err
}

func (s systemdService) qualifiedPID(p map[string]string) (int, error) {
	if p["Id"] != s.binding.Unit || p["LoadState"] != "loaded" ||
		p["NeedDaemonReload"] != "no" || p["Job"] != "" {
		return 0, activationError("systemd_identity", "conflict", "selected loaded service identity or manager state not qualified")
	}
	uid, gid, err := selectedServiceIDs(p["User"], p["Group"])
	if err != nil {
		return 0, diagnostic.Wrap("deployment.systemd_service_account", err)
	}
	if uid != s.binding.UID || gid != s.binding.GID {
		return 0, activationError("systemd_identity", "conflict", "effective service account differs from selected identity")
	}
	pid, err := strconv.Atoi(p["MainPID"])
	if err != nil || pid < 0 {
		return 0, activationError("systemd_state", "unknown", "native main process identity unavailable")
	}
	switch p["ActiveState"] {
	case "active":
		if pid > 0 && p["SubState"] == "running" {
			return pid, nil
		}
	case "inactive", "failed":
		if pid == 0 {
			return 0, nil
		}
	}
	return 0, activationError("systemd_state", "unknown", "service state transitional or main process unavailable")
}

func (s systemdService) mainPID(ctx context.Context) (int, error) {
	first, err := s.properties(ctx)
	if err != nil {
		return 0, err
	}
	pid, err := s.qualifiedPID(first)
	if err != nil {
		return 0, err
	}
	identity, err := s.effectiveUnit(ctx)
	if err != nil {
		return 0, err
	}
	if identity != s.binding.EffectiveUnit {
		return 0, activationError("systemd_identity", "conflict", "effective unit bytes changed")
	}
	if err = s.verifyExecStart(ctx); err != nil {
		return 0, err
	}
	if pid > 0 {
		if err = nativeproc.VerifyInvocation(pid, s.argv, s.binding.UID, s.binding.GID); err != nil {
			return 0, diagnostic.Wrap("deployment.systemd_process_invocation", err)
		}
	}
	again, err := s.properties(ctx)
	if err != nil {
		return 0, err
	}
	againPID, err := s.qualifiedPID(again)
	if err != nil {
		return 0, err
	}
	if againPID != pid || first["ActiveState"] != again["ActiveState"] || first["SubState"] != again["SubState"] {
		return 0, activationError("systemd_state", "conflict", "service state changed during native inspection")
	}
	return pid, ctx.Err()
}

func (s systemdService) restart(ctx context.Context, expected *ProcessEvidence) error {
	return s.effect(ctx, "restart", expected)
}

func (s systemdService) stop(ctx context.Context, expected *ProcessEvidence) error {
	if expected == nil {
		return activationError("systemd_stop", "validation", "observed running service required")
	}
	return s.effect(ctx, "stop", expected)
}

func (s systemdService) effect(ctx context.Context, action string, expected *ProcessEvidence) error {
	// Recheck both the selected unit and the expected process incarnation
	// immediately before the native effect. The systemd call itself is not
	// an atomic compare-and-restart; external service managers must coordinate.
	pid, err := s.mainPID(ctx)
	if err != nil {
		return err
	}
	if expected == nil {
		if pid != 0 {
			return activationError("systemd_restart", "conflict", "service started after restart preparation")
		}
	} else {
		if pid != expected.PID {
			return activationError("systemd_restart", "conflict", "main process changed after restart preparation")
		}
		start, err := nativeproc.Start(pid)
		if err != nil {
			return diagnostic.Wrap("deployment.systemd_restart_process", err)
		}
		boot, err := nativeproc.BootID()
		if err != nil {
			return diagnostic.Wrap("deployment.systemd_restart_boot", err)
		}
		if start != expected.StartTicks || boot != expected.BootID {
			return activationError("systemd_restart", "conflict", "process incarnation changed after restart preparation")
		}
	}
	_, err = s.control(ctx, action, "--", s.binding.Unit)
	return diagnostic.Wrap("deployment.systemd_"+action, err)
}
