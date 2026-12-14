package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"syscall"

	"github.com/AChWorks/nodrix/internal/deployment"
	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/privatefs"
	"github.com/AChWorks/nodrix/internal/protocol"
	native "github.com/AChWorks/nodrix/packaging/systemd"
)

// The original Agent configuration is also installation/CSR evidence.
// Retain only explicitly edited transport locators in a protected local
// deployment setting; do not rewrite that configuration, the identity,
// registration, journal, service unit or trust material. The original
// configuration supplies the default when no override is selected.
type localManagementPathsResult struct {
	protocol.ManagementPathSelection
	Source string `json:"source"`
	State  string `json:"state"`
}

func managementPathsFilename(configPath string) string {
	return configPath + ".management-paths.json"
}

func configuredManagementPaths(c agentConfig) protocol.ManagementPathSelection {
	return protocol.ManagementPathSelection{Node: c.Node, Epoch: c.Epoch, ControllerURL: c.ControllerURL, ServerName: c.TLS.ServerName,
		Primary: c.ControllerDialAddress, Alternates: slices.Clone(c.ControllerAlternateAddresses)}
}

// The override changes only dial targets; the canonical TLS, writer and
// session verification remain in the existing Syncer. Missing override
// means inherit, not a second mandatory configuration or a direct probe.
func readLocalManagementPaths(path string, c agentConfig) (localManagementPathsResult, error) {
	base := configuredManagementPaths(c)
	result := localManagementPathsResult{ManagementPathSelection: base, Source: "configuration", State: "selected_for_startup"}
	path = managementPathsFilename(path)
	var p protocol.ManagementPathSelection
	if err := config(path, &p); errors.Is(err, os.ErrNotExist) {
		return result, diagnostic.Wrap("management.paths.validate", base.Validate())
	} else if err != nil {
		return result, diagnostic.Wrap("management.paths.read", err)
	}
	if !p.SameAuthority(base) {
		return result, operatorError("management_paths", "retained route selection belongs to a different Node or Controller authority; select routes again or inherit the current configuration")
	}
	if err := p.Validate(); err != nil {
		return result, diagnostic.Wrap("management.paths.validate", err)
	}
	result.ManagementPathSelection, result.Source = p, "local_override"
	return result, nil
}

type managementPathsLock struct {
	root *os.Root
	dir  *os.File
}

// A single protected directory lock coordinates the settings writer and
// native activation. Startup reads the atomic file without taking a lock.
func lockManagementPaths(ctx context.Context, path string, mode int) (*managementPathsLock, error) {
	if !identityDirectory(path) {
		return nil, operatorError("management_paths", "select an absolute resolved Agent configuration path")
	}
	if err := deployment.TrustedInstallDirectory(filepath.Dir(path)); err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	dir, err := root.Open(".")
	if err != nil {
		root.Close()
		return nil, err
	}
	l := &managementPathsLock{root: root, dir: dir}
	if err = syscall.Flock(int(dir.Fd()), mode); err != nil {
		l.Close()
		return nil, err
	}
	if err = ctx.Err(); err != nil {
		l.Close()
		return nil, err
	}
	return l, nil
}

func (l *managementPathsLock) Close() {
	_ = syscall.Flock(int(l.dir.Fd()), syscall.LOCK_UN)
	_ = l.dir.Close()
	_ = l.root.Close()
}

// The ordinary local configuration owner selects routes independently of
// network availability. No service effect is performed by a save.
func saveLocalManagementPaths(ctx context.Context, path string, c agentConfig, p *protocol.ManagementPathSelection) (localManagementPathsResult, error) {
	lock, err := lockManagementPaths(ctx, path, syscall.LOCK_EX)
	if err != nil {
		return localManagementPathsResult{}, err
	}
	defer lock.Close()
	return saveLocalManagementPathsLocked(ctx, path, c, p, "", lock)
}

func saveLocalManagementPathsLocked(ctx context.Context, path string, c agentConfig, p *protocol.ManagementPathSelection, expected string, lock *managementPathsLock) (localManagementPathsResult, error) {
	var result localManagementPathsResult
	if p != nil {
		if !p.SameAuthority(configuredManagementPaths(c)) {
			return result, operatorError("management_paths", "route selection differs from the selected Agent authority")
		}
		if err := p.Validate(); err != nil {
			return result, err
		}
	} else if err := configuredManagementPaths(c).Validate(); err != nil {
		return result, err
	}
	root, dir := lock.root, lock.dir
	var err error
	if err = ctx.Err(); err != nil {
		return result, err
	}
	var current agentConfig
	if err = config(path, &current); err != nil {
		return result, err
	}
	if !reflect.DeepEqual(current, c) {
		return result, operatorError("management_paths", "Agent configuration changed; inspect the current selection and retry")
	}
	// The remote worker may only publish against the reviewed selection.
	// An already matching desired selection is harmless, and is synced
	// without replacing it. This check is under the same local writer lock.
	if expected != "" {
		observed, e := readLocalManagementPaths(path, current)
		if e != nil {
			return result, e
		}
		if p != nil && observed.Fingerprint() == p.Fingerprint() {
			if e = dir.Sync(); e != nil {
				return result, e
			}
			observed.State = "saved_for_next_start"
			return observed, nil
		}
		if observed.Fingerprint() != expected {
			return result, operatorError("management_paths", "saved management routes changed; review the current selection")
		}
	}
	name := filepath.Base(managementPathsFilename(path))
	if st, e := root.Lstat(name); e == nil {
		if !st.Mode().IsRegular() || st.Mode().Perm()&0022 != 0 || st.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
			return result, operatorError("management_paths", "select the existing protected route file owned by the local configuration account")
		}
	} else if !errors.Is(e, os.ErrNotExist) {
		return result, e
	}
	if p == nil {
		if err = root.Remove(name); err != nil && !errors.Is(err, os.ErrNotExist) {
			return result, err
		}
	} else {
		raw, e := json.MarshalIndent(p, "", "  ")
		if e != nil {
			return result, e
		}
		tmp := ".nodrix-management-paths-" + diagnostic.NewRequestID()
		defer root.Remove(tmp)
		if err = privatefs.WriteFile(root, tmp, 0600, func(w io.Writer) error {
			_, e := io.Copy(w, bytes.NewReader(append(raw, '\n')))
			return e
		}); err != nil {
			return result, err
		}
		if err = ctx.Err(); err != nil {
			return result, err
		}
		if err = root.Rename(tmp, name); err != nil {
			return result, err
		}
	}
	if err = dir.Sync(); err != nil {
		return result, diagnostic.WithDetail("management.paths.publish", "publication_uncertain", "inspect the retained route selection before retrying", err)
	}
	result, err = readLocalManagementPaths(path, c)
	if err == nil {
		result.State = "saved_for_next_start"
	}
	return result, err
}

func runLocalManagementPaths(ctx context.Context, args []string, out, help io.Writer) error {
	if len(args) == 0 || args[0] == "help" || args[0] == "-help" || args[0] == "--help" {
		_, err := io.WriteString(help, "management-paths show | set -primary HOST:PORT [-alternate HOST:PORT ...] | inherit | activate; optional -config PATH (set -primary '' for direct)\\n")
		return err
	}
	action := args[0]
	if action == "activate" {
		return runManagementPathsActivation(ctx, args[1:], out, help)
	}
	f := flag.NewFlagSet("management-paths "+action, flag.ContinueOnError)
	f.SetOutput(help)
	path := f.String("config", filepath.Join(native.DefaultAgentIdentityDirectory, nodeIdentityConfig), "selected existing Agent configuration")
	primary := f.String("primary", "", "selected primary TCP host:port; empty selects canonical direct route")
	var alternates []string
	f.Func("alternate", "ordered alternate TCP host:port (repeat; omitted means no alternate for set)", func(v string) error {
		alternates = append(alternates, v)
		return nil
	})
	if err := f.Parse(args[1:]); errors.Is(err, flag.ErrHelp) {
		return nil
	} else if err != nil {
		return err
	}
	selected := false
	f.Visit(func(v *flag.Flag) { selected = selected || v.Name == "primary" })
	if f.NArg() != 0 || !identityDirectory(*path) || (action != "set" && (selected || len(alternates) != 0)) || (action == "set" && !selected) {
		return operatorError("management_paths", "select show, set with explicit primary, or inherit; see management-paths -help")
	}
	var c agentConfig
	if err := config(*path, &c); err != nil {
		return err
	}
	var result localManagementPathsResult
	var err error
	switch action {
	case "show":
		result, err = readLocalManagementPaths(*path, c)
	case "set":
		p := configuredManagementPaths(c)
		p.Primary, p.Alternates = *primary, alternates
		result, err = saveLocalManagementPaths(ctx, *path, c, &p)
	case "inherit":
		result, err = saveLocalManagementPaths(ctx, *path, c, nil)
	default:
		return operatorError("management_paths", "select show, set or inherit")
	}
	if err != nil {
		return err
	}
	return emitRecovery(out, result)
}
