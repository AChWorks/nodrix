package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"syscall"

	"github.com/AChWorks/nodrix/internal/agent"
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
type localManagementPaths struct {
	Node          string   `json:"node"`
	Epoch         string   `json:"epoch"`
	ControllerURL string   `json:"controller_url"`
	ServerName    string   `json:"server_name,omitempty"`
	Primary       string   `json:"primary"`
	Alternates    []string `json:"alternates"`
}

type localManagementPathsResult struct {
	localManagementPaths
	Source string `json:"source"`
	State  string `json:"state"`
}

func managementPathsFilename(configPath string) string {
	return configPath + ".management-paths.json"
}

func configuredManagementPaths(c agentConfig) localManagementPaths {
	return localManagementPaths{Node: c.Node, Epoch: c.Epoch, ControllerURL: c.ControllerURL, ServerName: c.TLS.ServerName,
		Primary: c.ControllerDialAddress, Alternates: slices.Clone(c.ControllerAlternateAddresses)}
}

func validateLocalManagementPaths(p localManagementPaths) error {
	u, err := url.Parse(p.ControllerURL)
	if err != nil || u == nil || u.Scheme != "https" || u.Hostname() == "" ||
		u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") ||
		!protocol.ValidID(p.Node) || !protocol.ValidID(p.Epoch) {
		return operatorError("management_paths", "select an existing managed Agent and canonical HTTPS Controller")
	}
	if p.Primary != "" {
		if err := agent.ValidateManagementAlternateAddresses([]string{p.Primary}); err != nil {
			return err
		}
	}
	return agent.ValidateManagementAlternateAddresses(p.Alternates)
}

func sameManagementAuthority(a, b localManagementPaths) bool {
	return a.Node == b.Node && a.Epoch == b.Epoch && a.ControllerURL == b.ControllerURL && a.ServerName == b.ServerName
}

// The override changes only dial targets; the canonical TLS, writer and
// session verification remain in the existing Syncer. Missing override
// means inherit, not a second mandatory configuration or a direct probe.
func readLocalManagementPaths(path string, c agentConfig) (localManagementPathsResult, error) {
	base := configuredManagementPaths(c)
	result := localManagementPathsResult{localManagementPaths: base, Source: "configuration", State: "selected_for_startup"}
	path = managementPathsFilename(path)
	var p localManagementPaths
	if err := config(path, &p); errors.Is(err, os.ErrNotExist) {
		return result, validateLocalManagementPaths(base)
	} else if err != nil {
		return result, diagnostic.Wrap("management.paths.read", err)
	}
	if !sameManagementAuthority(p, base) {
		return result, operatorError("management_paths", "retained route selection belongs to a different Node or Controller authority; select routes again or inherit the current configuration")
	}
	if err := validateLocalManagementPaths(p); err != nil {
		return result, diagnostic.Wrap("management.paths.validate", err)
	}
	result.localManagementPaths, result.Source = p, "local_override"
	return result, nil
}

// The ordinary local configuration owner selects routes independently of
// network availability. An atomic replacement is readable during Agent
// operation; selection takes effect on the next ordinary Agent start.
// No service action or network call is performed by this command.
func saveLocalManagementPaths(ctx context.Context, path string, c agentConfig, p *localManagementPaths) (localManagementPathsResult, error) {
	var result localManagementPathsResult
	if !identityDirectory(path) {
		return result, operatorError("management_paths", "select an absolute resolved Agent configuration path")
	}
	if err := deployment.TrustedInstallDirectory(filepath.Dir(path)); err != nil {
		return result, err
	}
	if p != nil {
		if !sameManagementAuthority(*p, configuredManagementPaths(c)) {
			return result, operatorError("management_paths", "route selection differs from the selected Agent authority")
		}
		if err := validateLocalManagementPaths(*p); err != nil {
			return result, err
		}
	} else if err := validateLocalManagementPaths(configuredManagementPaths(c)); err != nil {
		return result, err
	}
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return result, err
	}
	defer root.Close()
	dir, err := root.Open(".")
	if err != nil {
		return result, err
	}
	defer dir.Close()
	// Serialize the short local selection/publication interval. Readers
	// need no lock: only complete synced files are published.
	if err = syscall.Flock(int(dir.Fd()), syscall.LOCK_EX); err != nil {
		return result, err
	}
	defer syscall.Flock(int(dir.Fd()), syscall.LOCK_UN)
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
		_, err := io.WriteString(help, "management-paths show | set -primary HOST:PORT [-alternate HOST:PORT ...] | inherit; optional -config PATH (set -primary '' for direct)\\n")
		return err
	}
	action := args[0]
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
