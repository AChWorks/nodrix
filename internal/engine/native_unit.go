package engine

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/AChWorks/nodrix/internal/nativeproc"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// Native service identity is shared by independently supervised engines.
// The caller supplies its pinned template and exact role-specific executable;
// this helper does not grant ownership or choose a service to operate.
type nativeUnit struct {
	Binary, Digest, Systemctl, Busctl, Template, TemplateDigest, ConfigName string
	EngineUID, EngineGID                                                    int
}

func (b nativeUnit) control(ctx context.Context, args ...string) (string, error) {
	out, e := nativeproc.SystemdCommand(ctx, b.Systemctl, args...)
	if e != nil {
		return "", fmt.Errorf("systemctl %s: %w", args[0], e)
	}
	return string(out), nil
}

// Verify the configured template without reading an instance or credential.
func (b nativeUnit) verifyTemplate() error {
	template, e := regularOwned(b.Template, false)
	if e != nil {
		return e
	}
	if protocol.Digest(template) != b.TemplateDigest {
		return errors.New("native unit template changed")
	}
	return nil
}

func (b nativeUnit) unit(ctx context.Context, unit, dir string) (map[string]string, error) {
	if e := verifyBinary(ctx, b.Binary, b.Digest); e != nil {
		return nil, e
	}
	if e := b.verifyTemplate(); e != nil {
		return nil, e
	}
	props, e := b.properties(ctx, unit)
	if e != nil {
		return nil, e
	}
	if props["Id"] != unit || props["LoadState"] != "loaded" || props["FragmentPath"] != b.Template || props["DropInPaths"] != "" {
		return nil, errors.New("effective native unit identity not qualified")
	}
	if props["Job"] != "" || props["NeedDaemonReload"] != "no" {
		return nil, errors.New("native manager transition or reload unresolved")
	}
	// Compare actual structured argv, not a substring of systemctl's
	// ambiguous human rendering. Reuse the native client already used by
	// application deployment (part of the selected systemd installation).
	var err error
	bus := b.Busctl
	if bus == "" {
		bus, err = exec.LookPath("busctl")
		if err != nil {
			return nil, err
		}
	} else if !filepath.IsAbs(bus) {
		return nil, errors.New("explicit native bus client path must be absolute")
	}

	if err = nativeproc.VerifySystemdExecStart(ctx, nativeproc.SystemdCommand, bus, unit, []string{b.Binary, "-c", filepath.Join(dir, b.ConfigName)}); err != nil {
		return nil, err
	}

	if b.EngineUID <= 0 || b.EngineGID <= 0 {
		return nil, errors.New("separate unprivileged engine user/group required")
	}
	u, e := user.LookupId(strconv.Itoa(b.EngineUID))
	if e != nil {
		return nil, e
	}
	g, e := user.LookupGroupId(strconv.Itoa(b.EngineGID))
	if e != nil {
		return nil, e
	}
	if (props["User"] != u.Username && props["User"] != u.Uid) || (props["Group"] != g.Name && props["Group"] != g.Gid) {
		return nil, errors.New("effective native service user/group changed")
	}
	// Recheck manager identity after obtaining the structured invocation,
	// before treating it as effect/readback evidence.
	again, err := b.properties(ctx, unit)
	if err != nil {
		return nil, err
	}
	return verifyUnitReadback(props, again)
}

// Byte counters can advance between the two reads. They are never
// lifecycle predicates. Retain the original unit identity checks.
func verifyUnitReadback(props, again map[string]string) (map[string]string, error) {
	for key, value := range props {
		switch key {
		case "IPAccounting", "InvocationID", "IPIngressBytes", "IPEgressBytes":
			continue
		}
		if again[key] != value {
			return nil, errors.New("native unit state changed during observation")
		}
	}
	if props["InvocationID"] != again["InvocationID"] || props["IPAccounting"] != "yes" ||
		counterRegressed(props["IPIngressBytes"], again["IPIngressBytes"]) ||
		counterRegressed(props["IPEgressBytes"], again["IPEgressBytes"]) {
		delete(again, "IPAccounting")
	}
	return again, nil
}
func (b nativeUnit) pidOwns(pid int, dir string) error {
	return verifyNativeProcess(pid, b.Binary, filepath.Join(dir, b.ConfigName), b.EngineUID, b.EngineGID)
}

func nativeUnitStopped(p map[string]string) bool {
	if p["MainPID"] != "0" || (p["ActiveState"] != "inactive" && p["ActiveState"] != "failed") {
		return false
	}
	// Only observed non-enabled unit states establish absence. Unknown,
	// missing or transitional state is not evidence that removal is safe.
	switch p["UnitFileState"] {
	case "disabled", "static", "indirect", "linked", "linked-runtime":
		return true
	default:
		return false
	}
}

func (b nativeUnit) start(ctx context.Context, unit string, interval time.Duration, inspect func(context.Context) (Observation, error)) error {
	if interval <= 0 {
		return NoEffect(errors.New("positive observation interval required"))
	}
	if _, err := b.control(ctx, "enable", "--now", unit); err != nil {
		return err
	}
	var last error
	for {
		o, err := inspect(ctx)
		if err == nil && o.Present && o.Exact && o.Owned {
			return nil
		}
		if err != nil {
			last = err
		} else if o.Detail != "" {
			last = errors.New(o.Detail)
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("native service start verification: %w", errors.Join(ctx.Err(), last))
		case <-time.After(interval):
		}
	}
}
func (b nativeUnit) stop(ctx context.Context, unit, dir string) error {
	if _, err := b.control(ctx, "disable", "--now", unit); err != nil {
		return err
	}
	p, err := b.unit(ctx, unit, dir)
	if err != nil {
		return err
	}
	if !nativeUnitStopped(p) {
		return errors.New("native service still present or stopping")
	}
	return nil
}

const nativeUnitProperties = "Id,LoadState,ActiveState,UnitFileState,FragmentPath,DropInPaths,MainPID,User,Group,Job,NeedDaemonReload"

func (b nativeUnit) properties(ctx context.Context, unit string) (map[string]string, error) {
	out, err := b.control(ctx, "--system", "--no-pager", "--full", "show", "--property="+nativeUnitProperties+",InvocationID,IPAccounting,IPIngressBytes,IPEgressBytes", "--", unit)
	if err != nil {
		return nil, err
	}
	return nativeproc.SystemdProperties([]byte(out), nativeUnitProperties)
}

// Instance names follow the explicitly selected template. Canonical
// historical template names still resolve to exactly the same unit names.
// Pure filesystem-only callers without a template retain the old derived
// name; actual unit operations still require a verified configured template.
func templateInstance(template, fallback, id string) string {
	name := filepath.Base(template)
	if prefix, ok := strings.CutSuffix(name, "@.service"); ok && prefix != "" {
		return prefix + "@" + id + ".service"
	}
	return fallback + "@" + id + ".service"
}

// Persist a noncanonical template instance as part of its local ownership.
// Moving an existing resource to a different unit is not implicit adoption.
func noncanonicalUnit(unit, canonical string) string {
	if unit == canonical {
		return ""
	}
	return unit
}
