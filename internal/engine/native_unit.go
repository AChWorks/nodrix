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

	"github.com/AChWorks/nodrix/internal/protocol"
)

// Native service identity is shared by independently supervised engines.
// The caller supplies its pinned template and exact role-specific executable;
// this helper does not grant ownership or choose a service to operate.
type nativeUnit struct {
	Binary, Digest, Systemctl, Template, TemplateDigest, ConfigName string
	EngineUID, EngineGID                                            int
}

func (b nativeUnit) control(ctx context.Context, args ...string) (string, error) {
	out, e := exec.CommandContext(ctx, b.Systemctl, args...).Output()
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
	if props["LoadState"] != "loaded" || props["FragmentPath"] != b.Template || props["DropInPaths"] != "" || !strings.Contains(props["ExecStart"], "path="+b.Binary+" ; argv[]="+b.Binary+" -c "+filepath.Join(dir, b.ConfigName)+" ;") {
		return nil, errors.New("effective native unit identity not qualified")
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
	return props, nil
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

func (b nativeUnit) properties(ctx context.Context, unit string) (map[string]string, error) {
	out, e := b.control(ctx, "show", unit, "--no-pager", "--property=LoadState,ActiveState,UnitFileState,FragmentPath,DropInPaths,MainPID,ExecStart,User,Group")
	if e != nil {
		return nil, e
	}
	props := map[string]string{}
	for _, line := range strings.Split(out, "\n") {
		k, v, ok := strings.Cut(line, "=")
		if ok {
			props[k] = v
		}
	}
	return props, nil
}
