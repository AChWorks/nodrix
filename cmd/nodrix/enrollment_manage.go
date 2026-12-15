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
	"syscall"
	"time"

	"github.com/AChWorks/nodrix/internal/agent"
	"github.com/AChWorks/nodrix/internal/artifact"
	"github.com/AChWorks/nodrix/internal/deployment"
	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/privatefs"
	"github.com/AChWorks/nodrix/internal/protocol"
	native "github.com/AChWorks/nodrix/packaging/systemd"
)

const previousLocalAgent = "previous-local"

type localAgentManagementSelection struct {
	Config, Directory, Epoch, ControllerURL, ServerCA, ClientCA, ServerName, Primary string
	Alternates                                                                       []string
}

type localAgentManagementResult struct {
	State         string            `json:"state"`
	Node          string            `json:"node"`
	Epoch         string            `json:"epoch"`
	Configuration artifact.Identity `json:"configuration"`
	Contact       string            `json:"contact"`
}

// Preserve the selected source path, independent native configuration,
// journal, grants and telemetry. Prepare only the ordinary management
// credentials and dial settings, using the existing identity publisher.
func managedLocalAgentTemplate(raw []byte, directory string, selected agentConfig) ([]byte, agentConfig, error) {
	var c agentConfig
	if err := decodeConfig(bytes.NewReader(raw), &c); err != nil {
		return nil, c, err
	}
	if c.ControllerURL != "" || c.TLS.Key != "" || c.TLS.Cert != "" || c.JoinFile != "" {
		return nil, c, identityFailure("manage", "conflict", "existing management identity selected; use its registration or recovery instead of generating replacement credentials", nil)
	}
	if c.Node != selected.Node || c.Epoch != selected.Epoch || !protocol.ValidID(c.Node) || !protocol.ValidID(c.Epoch) || !filepath.IsAbs(c.Journal) || !filepath.IsAbs(c.Socket) {
		return nil, c, identityFailure("manage", "conflict", "select the same actual Node and Controller epoch, journal and local socket", nil)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return nil, c, err
	}
	// Local-only configurations need not have synchronization settings.
	// Use the same ordinary defaults only for previously unused zero values.
	defaults := ordinaryAgentRuntimeDefaults(ordinaryRequestBytes, ordinaryRequestTimeout, false)
	set := func(name string, value any) {
		fields[name], _ = json.Marshal(value)
	}
	if c.RequestTimeout == 0 {
		set("request_timeout", defaults["request_timeout"])
	}
	if c.PollInterval == 0 {
		set("poll_interval", defaults["poll_interval"])
	}
	if c.Parallelism == 0 {
		set("parallelism", defaults["parallelism"])
	}
	set("controller_url", selected.ControllerURL)
	set("controller_dial_address", selected.ControllerDialAddress)
	set("controller_alternate_addresses", selected.ControllerAlternateAddresses)
	set("tls", selected.TLS)
	template, err := json.Marshal(fields)
	if err != nil {
		return nil, c, err
	}
	return renderNodeIdentityConfig(template, directory)
}

func localAgentManagementPaths(config, directory string) error {
	if !identityDirectory(config) || !identityDirectory(directory) || pathsOverlap(config, directory) {
		return identityFailure("manage", "validation", "select the existing Agent configuration and a separate protected identity directory", nil)
	}
	return deployment.TrustedInstallDirectory(filepath.Dir(config))
}

func prepareLocalAgentManagement(ctx context.Context, s localAgentManagementSelection) (localNodeIdentityResult, error) {
	var out localNodeIdentityResult
	if err := localAgentManagementPaths(s.Config, s.Directory); err != nil {
		return out, err
	}
	if !protocol.ValidID(s.Epoch) || !filepath.IsAbs(s.ServerCA) || !filepath.IsAbs(s.ClientCA) {
		return out, identityFailure("manage", "validation", "select the actual Controller epoch and independently trusted public server/client CA files", nil)
	}
	raw, err := readConfigBytes(s.Config)
	if err != nil {
		return out, err
	}
	var local agentConfig
	if err := decodeConfig(bytes.NewReader(raw), &local); err != nil {
		return out, err
	}
	selected := agentConfig{Node: local.Node, Epoch: s.Epoch, ControllerURL: s.ControllerURL,
		ControllerDialAddress: s.Primary, ControllerAlternateAddresses: s.Alternates,
		TLS: tlsFiles{ServerName: s.ServerName, CA: s.ServerCA}}
	cfg, c, err := managedLocalAgentTemplate(raw, s.Directory, selected)
	if err != nil {
		return out, err
	}
	if _, err := agentRegistry(c); err != nil {
		return out, err
	}
	readTrust := func(path string) ([]byte, error) {
		data, e := readConfigBytes(path)
		if e != nil {
			return nil, e
		}
		return identityPublicTrust(data)
	}
	server, err := readTrust(s.ServerCA)
	if err != nil {
		return out, err
	}
	client, err := readTrust(s.ClientCA)
	if err != nil {
		return out, err
	}
	return prepareSelectedNodeIdentity(ctx, s.Directory, cfg, server, client, c)
}

// Use the retained identity and exact existing local configuration,
// without reinstalling, changing the selected native unit, touching the
// Journal/spool or inferring Controller admission from a local certificate.
func applyLocalAgentManagement(ctx context.Context, configPath, directory string) (out localAgentManagementResult, err error) {
	if err = localAgentManagementPaths(configPath, directory); err != nil {
		return
	}
	if err = checkIdentityDirectory(directory); err != nil {
		return
	}
	prepared, err := readIdentityPrivate(filepath.Join(directory, nodeIdentityConfig))
	if err != nil {
		return out, err
	}
	var selected agentConfig
	if err = decodeConfig(bytes.NewReader(prepared), &selected); err != nil {
		return
	}
	out = localAgentManagementResult{State: "not_saved", Node: selected.Node, Epoch: selected.Epoch,
		Configuration: bundleIdentity(prepared), Contact: "unverified"}
	root, err := os.OpenRoot(filepath.Dir(configPath))
	if err != nil {
		return out, err
	}
	defer root.Close()
	dir, err := root.Open(".")
	if err != nil {
		return out, err
	}
	defer dir.Close()
	if err = syscall.Flock(int(dir.Fd()), syscall.LOCK_EX); err != nil {
		return out, err
	}
	defer syscall.Flock(int(dir.Fd()), syscall.LOCK_UN)
	if err = ctx.Err(); err != nil {
		return out, err
	}
	current, err := readConfigBytes(configPath)
	if err != nil {
		return out, err
	}
	previous := filepath.Join(directory, previousLocalAgent)
	// Exact replay after successful publication needs neither the consumed
	// Join secret nor a second stop. This is config evidence, not liveness.
	if bytes.Equal(current, prepared) {
		original, e := readIdentityPrivate(filepath.Join(previous, nodeIdentityConfig))
		if e != nil {
			return out, e
		}
		expected, _, e := managedLocalAgentTemplate(original, directory, selected)
		if e != nil || !bytes.Equal(expected, prepared) {
			return out, identityFailure("manage", "conflict", "retained local configuration does not match the prepared management transition", e)
		}
		if e = dir.Sync(); e != nil {
			return out, diagnostic.WithDetail("enrollment.manage.publish", "publication_uncertain", "inspect the selected configuration before retrying", e)
		}
		out.State = "saved_for_next_start"
		return out, nil
	}
	expected, _, err := managedLocalAgentTemplate(current, directory, selected)
	if err != nil {
		return out, err
	}
	if !bytes.Equal(expected, prepared) {
		return out, identityFailure("manage", "conflict", "existing local settings changed; reconcile the prepared selection without replacing native configuration", nil)
	}
	node, err := readLocalNodeIdentity(directory)
	if err != nil {
		return out, err
	}
	if !bytes.Equal(node.configuration, prepared) {
		return out, identityFailure("manage", "conflict", "retained identity configuration changed", nil)
	}
	// Same current trusted certificate and key that ordinary finalization
	// and registration use. Do not rely on a certificate path existing.
	cert, err := readIdentityPrivate(selected.TLS.Cert)
	if err != nil {
		return out, err
	}
	chain, leaf, _, err := identityCertificateChain(cert)
	if err != nil {
		return out, err
	}
	roots, err := identityRoots(node.clientCA)
	if err != nil {
		return out, err
	}
	if err = validateIdentityClient(chain, leaf, node.csr, roots, time.Now()); err != nil {
		return out, err
	}
	if _, err = prepareAgentRegistration(prepared, "", selected.Epoch); err != nil {
		return out, err
	}
	name := filepath.Base(configPath)
	st, err := root.Lstat(name)
	if err != nil {
		return out, err
	}
	if !st.Mode().IsRegular() || st.Mode().Perm()&0022 != 0 || st.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		return out, identityFailure("manage", "conflict", "use the existing local configuration account to select management", nil)
	}
	err = agent.WithLocalEnrollmentJournal(ctx, selected.Journal, selected.Node, selected.Epoch, func() error {
		// Retain exact original bytes beside the existing prepared identity.
		// This is recovery evidence, not a second enrollment/activation ledger.
		_, e := privatefs.Publish(ctx, previous, "enrollment.manage.previous", ".nodrix-local-", func(root *os.Root, _ string) error {
			return identityWrite(root, nodeIdentityConfig, current)
		})
		if e != nil && !errors.Is(e, os.ErrExist) {
			return e
		}
		if e = checkIdentityDirectory(previous); e != nil {
			return e
		}
		saved, e := readIdentityPrivate(filepath.Join(previous, nodeIdentityConfig))
		if e != nil {
			return e
		}
		if !bytes.Equal(saved, current) {
			return identityFailure("manage", "conflict", "retained previous local configuration differs; reconcile the original selection", nil)
		}
		tmp := ".nodrix-management-config-" + diagnostic.NewRequestID()
		defer root.Remove(tmp)
		f, e := root.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if e != nil {
			return e
		}
		if e = f.Chown(-1, int(st.Sys().(*syscall.Stat_t).Gid)); e == nil {
			e = f.Chmod(st.Mode().Perm())
		}
		if e == nil {
			_, e = f.Write(prepared)
		}
		if e == nil {
			e = f.Sync()
		}
		if e = errors.Join(e, f.Close()); e != nil {
			return e
		}
		if e = ctx.Err(); e != nil {
			return e
		}
		now, e := root.Lstat(name)
		if e != nil {
			return e
		}
		observed, e := readConfigBytes(configPath)
		if e != nil {
			return e
		}
		if !os.SameFile(st, now) || !bytes.Equal(observed, current) {
			return identityFailure("manage", "conflict", "local configuration changed during selection", nil)
		}
		if e = root.Rename(tmp, name); e != nil {
			return e
		}
		if e = dir.Sync(); e != nil {
			return diagnostic.WithDetail("enrollment.manage.publish", "publication_uncertain", "inspect the selected configuration before retrying", e)
		}
		out.State = "saved_for_next_start"
		return nil
	})
	return
}

func runLocalAgentManagement(ctx context.Context, action string, args []string, out, help io.Writer) error {
	f := flag.NewFlagSet("enrollment "+action, flag.ContinueOnError)
	f.SetOutput(help)
	var s localAgentManagementSelection
	f.StringVar(&s.Config, "config", filepath.Join(native.DefaultAgentIdentityDirectory, nodeIdentityConfig), "existing local-only Agent configuration")
	f.StringVar(&s.Directory, "directory", "", "protected management identity directory (default: CONFIG.managed-identity)")
	if action == "manage-prepare" {
		f.StringVar(&s.Epoch, "epoch", "", "exact existing Controller epoch (must match local Node)")
		f.StringVar(&s.ControllerURL, "controller-url", "", "canonical Controller HTTPS authority")
		f.StringVar(&s.ServerCA, "server-ca", "", "independently accepted public server CA")
		f.StringVar(&s.ClientCA, "client-ca", "", "independently accepted public client CA")
		f.StringVar(&s.ServerName, "server-name", "", "optional canonical TLS name")
		f.StringVar(&s.Primary, "primary", "", "optional authorized primary TCP host:port")
		f.Func("alternate", "ordered alternate TCP host:port (repeat)", func(v string) error {
			s.Alternates = append(s.Alternates, v)
			return nil
		})
	}
	if err := f.Parse(args); errors.Is(err, flag.ErrHelp) {
		return nil
	} else if err != nil {
		return err
	}
	if f.NArg() != 0 {
		return lifecycleArgument("select the existing local-only Agent and management preparation")
	}
	if s.Directory == "" {
		s.Directory = s.Config + ".managed-identity"
	}
	if action == "manage-prepare" {
		r, err := prepareLocalAgentManagement(ctx, s)
		if err != nil {
			return err
		}
		return emitRecovery(out, r)
	}
	r, err := applyLocalAgentManagement(ctx, s.Config, s.Directory)
	if err != nil {
		return err
	}
	return emitRecovery(out, r)
}
