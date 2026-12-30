package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"

	"github.com/AChWorks/nodrix/internal/agent"
	"github.com/AChWorks/nodrix/internal/artifact"
	"github.com/AChWorks/nodrix/internal/deployment"
	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/protocol"
	units "github.com/AChWorks/nodrix/packaging/systemd"
)

func ensureManagedDirectory(path string, mode os.FileMode) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return errors.New("select an absolute managed directory")
	}
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		if err = ensureManagedDirectory(filepath.Dir(path), mode); err != nil {
			return err
		}
		if err = os.Mkdir(path, mode); err != nil {
			if !errors.Is(err, os.ErrExist) {
				return err
			}
			return deployment.TrustedInstallDirectory(path)
		}
		// The Agent intentionally runs with umask 0077. Publish the
		// selected mode explicitly only for a directory we just created.
		if err = deployment.TrustedInstallDirectory(path); err != nil {
			return err
		}
		if err = os.Chmod(path, mode); err != nil {
			return err
		}
		dir, e := os.Open(path)
		if e != nil {
			return e
		}
		if e = errors.Join(dir.Sync(), dir.Close()); e != nil {
			return e
		}
		parent, e := os.Open(filepath.Dir(path))
		if e != nil {
			return e
		}
		e = errors.Join(parent.Sync(), parent.Close())
		if e != nil {
			return e
		}
	} else if err != nil {
		return err
	}
	return deployment.TrustedInstallDirectory(path)
}

func managedExecutable(ctx context.Context, name string) (string, artifact.Identity, error) {
	path, err := exec.LookPath(name)
	if err != nil {
		return "", artifact.Identity{}, err
	}
	path, err = filepath.EvalSymlinks(path)
	if err != nil {
		return "", artifact.Identity{}, err
	}
	id, err := observeNativeSTLCore(ctx, path)
	if err != nil {
		return "", id, err
	}
	if err = engine.VerifyExecutable(ctx, path, id.SHA256); err != nil {
		return "", id, err
	}
	return path, id, nil
}

// Only missing iproute2 utilities justify this prerequisite. Reuse the
// same native simulation/no-upgrade/no-remove policy as first setup.
func managedIPTools(ctx context.Context, names ...string) (map[string]string, error) {
	result := map[string]string{}
	missing := false
	for _, name := range names {
		path, _, err := managedExecutable(ctx, name)
		if errors.Is(err, exec.ErrNotFound) {
			missing = true
			continue
		}
		if err != nil {
			return nil, err
		}
		result[name] = path
	}
	if !missing {
		return result, nil
	}
	manager, _, err := managedExecutable(ctx, "apt-get")
	if err != nil {
		return nil, fmt.Errorf("native iproute2 prerequisite unavailable: %w", err)
	}
	if err = hostNative(ctx, "engine_packages", manager, "update"); err != nil {
		return nil, err
	}
	effects, _, err := nativeAPTSimulation(ctx, manager, []string{"iproute2"})
	if err != nil {
		return nil, err
	}
	for _, e := range effects {
		if e.Action == "Remv" || e.Action == "Purg" || (e.Action == "Inst" && e.Previous != "" && e.Previous != e.Selected) {
			return nil, errors.New("native prerequisite plan would change existing packages; reconcile host package state")
		}
	}
	if err = ctx.Err(); err != nil {
		return nil, err
	}
	// Do not kill a native package transaction midway through application.
	cmd := exec.Command(manager, "install", "-y", "--no-remove", "--no-upgrade", "iproute2")
	cmd.Env = append(os.Environ(), "DEBIAN_FRONTEND=noninteractive")
	if err = cmd.Run(); err != nil {
		return nil, fmt.Errorf("native iproute2 installation outcome unconfirmed: %w", err)
	}
	for _, name := range names {
		path, _, err := managedExecutable(ctx, name)
		if err != nil {
			return nil, err
		}
		result[name] = path
	}
	return result, nil
}

func managedSTLBackends(mode string, preparation engine.STLPreparation) string {
	switch mode {
	case protocol.STLModeWireGuard:
		return "wireguard"
	case protocol.STLModeWSS, protocol.STLModeQUIC:
		if preparation == engine.STLPreparationLegacy {
			// Pre-planner STL uses its shared QUIC prerequisite group
			// (WireGuard tools and nftables) for managed carriers. Older
			// installers may not yet accept a separate WSS selector.
			// This selects packages, not a QUIC helper or Link.
			return "quic"
		}
		return "native"
	case protocol.STLModeIPsecESP, protocol.STLModeIPsecNATT:
		return "native"
	case protocol.STLModeSpoof:
		return "spoof"
	case protocol.STLModeMASQUE:
		return "masque"
	default:
		return "native"
	}
}

// Inspect the exact private staged executable, not the configured version
// label or a different installed Core. Static discovery does not prepare a
// host. An unavailable optional advertisement retains legacy admission.
func stagedSTLPreparation(ctx context.Context, mode string, bundle deployment.Staged) (engine.STLPreparation, error) {
	if err := inspectNativeSTLBundle(ctx, bundle.Directory, bundle.Selection); err != nil {
		return engine.STLPreparationLegacy, err
	}
	name := "stl_" + bundle.Selection.Version + "_" + runtime.GOOS + "_" + runtime.GOARCH
	raw, readErr := exec.CommandContext(ctx, filepath.Join(bundle.Directory, name), "link", "capabilities", "--json").Output()
	if err := inspectNativeSTLBundle(ctx, bundle.Directory, bundle.Selection); err != nil {
		return engine.STLPreparationLegacy, err
	}
	if readErr != nil {
		return engine.STLPreparationLegacy, nil
	}
	preparation, err := engine.DecodeSTLPreparation(raw, mode)
	if err != nil {
		return engine.STLPreparationLegacy, nil
	}
	return preparation, nil
}

// The same verified bundle owns both fresh legacy Core installation and
// its selected helper. Unified providers handle that helper later through
// their installed machine contract. Package-only providers can prepare
// their independent helper here; selected packages remain machine-owned.
func (m *managedEngineRuntime) prepareFreshSTLBundle(ctx context.Context, mode, prefix string, bundle deployment.Staged, nativeLog io.Writer) (localSTLNativeResult, error) {
	preparation := engine.STLPreparationLegacy
	_, companion := selectedSTLCompanion(mode)
	if companion {
		var err error
		preparation, err = stagedSTLPreparation(ctx, mode, bundle)
		if err != nil {
			return localSTLNativeResult{}, err
		}
	}
	if err := ctx.Err(); err != nil {
		return localSTLNativeResult{}, err
	}
	out, err := applyLocalSTLNative(context.WithoutCancel(ctx), localSTLNativePlan{
		Directory: bundle.Directory, Selection: bundle.Selection,
		Operation: "install", Prefix: prefix, Backends: managedSTLBackends(mode, preparation),
	}, nativeLog)
	if err != nil || !companion || preparation == engine.STLPreparationRuntime {
		return out, err
	}
	return out, m.prepareSTLCompanionFromBundle(ctx, mode, prefix, bundle)
}

func (m *managedEngineRuntime) prepareNative(ctx context.Context, req agent.EngineRequirement, c agentConfig) (managedEngineProfile, error) {
	if os.Geteuid() != 0 {
		return managedEngineProfile{}, errors.New("native engine preparation requires the selected local installation authority")
	}
	if req.ReuseOnly {
		// Adoption can bind a previously installed STL only. Do not
		// install a missing executable, acquire packages or prepare modes.
		if req.Component != "stl" {
			return managedEngineProfile{}, errors.New("selected role requires an explicit existing native profile")
		}
		path, id, err := managedExecutable(ctx, "stl")
		if err != nil {
			return managedEngineProfile{}, fmt.Errorf("observe existing STL for adoption: %w", err)
		}
		ip, _, err := managedExecutable(ctx, "ip")
		if err != nil {
			return managedEngineProfile{}, fmt.Errorf("observe existing IP utility for adoption: %w", err)
		}
		return managedSTLProfile(path, id, ip), nil
	}
	if req.Component == "address" || req.Component == "route" {
		tools, err := managedIPTools(ctx, "ip")
		if err != nil {
			return managedEngineProfile{}, err
		}
		return managedEngineProfile{Component: "network", IP: tools["ip"]}, nil
	}
	if req.Component == "stl" {
		path, id, err := managedExecutable(ctx, "stl")
		if errors.Is(err, exec.ErrNotFound) {
			err = m.withNativeSTLBundle(ctx, "", func(bundle deployment.Staged) error {
				out, e := m.prepareFreshSTLBundle(ctx, req.Mode, "/usr/local", bundle, io.Discard)
				if e != nil {
					return e
				}
				path, id = out.Binary, out.Identity
				return nil
			})
			if err != nil {
				return managedEngineProfile{}, err
			}
		} else if err != nil {
			return managedEngineProfile{}, err
		}
		if err = engine.VerifyExecutable(ctx, path, id.SHA256); err != nil {
			return managedEngineProfile{}, err
		}
		tools, err := managedIPTools(ctx, "ip")
		if err != nil {
			return managedEngineProfile{}, err
		}
		return managedSTLProfile(path, id, tools["ip"]), nil
	}
	return m.prepareNativeService(ctx, req.Component, c)
}

func managedSTLProfile(path string, id artifact.Identity, ip string) managedEngineProfile {
	raw, _ := json.Marshal(map[string]string{"IP": ip})
	return managedEngineProfile{Component: "stl", Selection: &localEngineSelection{Component: "stl", Selection: engine.NativeArtifactSelection{Binary: path, Digest: id.SHA256}, InitialProfile: raw}}
}

func managedServiceAccount(ctx context.Context, name, root, component string) (uint32, uint32, error) {
	marker := "NODRIX managed engine " + component
	account, err := user.Lookup(name)
	if err != nil {
		var missing user.UnknownUserError
		if !errors.As(err, &missing) {
			return 0, 0, err
		}
		if err = hostNative(ctx, "engine_account", "useradd", "--system", "--user-group", "--home-dir", root, "--no-create-home", "--shell", "/usr/sbin/nologin", "--comment", marker, "--", name); err != nil {
			return 0, 0, err
		}
		account, err = user.Lookup(name)
		if err != nil {
			return 0, 0, err
		}
	}
	return verifyManagedServiceAccount(account, root, component)
}

func verifyManagedServiceAccount(account *user.User, root, component string) (uint32, uint32, error) {
	if account.Name != "NODRIX managed engine "+component || account.HomeDir != root {
		return 0, 0, errors.New("existing engine service account is not owned by this managed profile; select an explicit local profile")
	}
	return setupIDs(account)
}

func (m *managedEngineRuntime) prepareNativeService(ctx context.Context, component string, c agentConfig) (managedEngineProfile, error) {
	name := managedNativeAccount(component)
	if name == "" {
		return managedEngineProfile{}, errors.New("unknown native service role")
	}
	path, id, err := managedExecutable(ctx, component)
	missing := errors.Is(err, exec.ErrNotFound)
	if err != nil && !missing {
		return managedEngineProfile{}, err
	}
	// Check actual manager tools before publishing a new profile. A
	// missing systemd installation is not authority to replace host init.
	systemctl, _, err := managedExecutable(ctx, "systemctl")
	if err != nil {
		return managedEngineProfile{}, err
	}
	busctl, _, err := managedExecutable(ctx, "busctl")
	if err != nil {
		return managedEngineProfile{}, err
	}
	tools, err := managedIPTools(ctx, "ss")
	if err != nil {
		return managedEngineProfile{}, err
	}
	if err = ensureManagedDirectory("/usr/local/libexec", 0755); err != nil {
		return managedEngineProfile{}, err
	}
	store, _, err := openOrCreateLocalStore(ctx, "/usr/local/libexec/nodrix-engines")
	if err != nil {
		return managedEngineProfile{}, err
	}
	if missing {
		src, e := m.source(component)
		if e != nil {
			return managedEngineProfile{}, e
		}
		if src.Member == "" {
			r, e := store.InstallRelease(ctx, src.Release, src.Sources, nil)
			if e != nil {
				return managedEngineProfile{}, e
			}
			path, id = r.Installed.Path, r.Installed.Identity
		} else {
			r, e := store.AcquireReleaseArchive(ctx, deployment.ReleaseArchivePlan{Release: &src.Release, Sources: src.Sources, Members: []deployment.ArchiveMemberSelection{{Name: src.Member}}}, nil)
			if e != nil {
				return managedEngineProfile{}, e
			}
			if len(r.Members) != 1 || r.Members[0].Installed == nil || !r.Members[0].Installed.Durable {
				return managedEngineProfile{}, errors.New("selected native artifact publication unconfirmed")
			}
			path, id = r.Members[0].Installed.Path, r.Members[0].Installed.Identity
		}
	}
	if err = engine.VerifyExecutable(ctx, path, id.SHA256); err != nil {
		return managedEngineProfile{}, err
	}
	root := filepath.Join(managedNativeStateRoot, component)
	credentials := filepath.Join(filepath.Dir(c.Journal), "credentials")
	uid, gid, err := managedServiceAccount(ctx, name, root, component)
	if err != nil {
		return managedEngineProfile{}, err
	}
	if err = ensureManagedNativeAccess(managedNativeStateRoot, component, gid, true); err != nil {
		return managedEngineProfile{}, err
	}
	if err = ensureManagedDirectory(credentials, 0700); err != nil {
		return managedEngineProfile{}, err
	}
	data, err := units.NativeEngineTemplate(component, path, root, int(uid), int(gid))
	if err != nil {
		return managedEngineProfile{}, err
	}
	unitID, err := artifact.Hash(ctx, bytes.NewReader(data))
	if err != nil {
		return managedEngineProfile{}, err
	}
	template := filepath.Join("/etc/systemd/system", name+"@.service")
	selection := engine.NativeArtifactSelection{Binary: path, Digest: id.SHA256, Template: template, TemplateDigest: unitID.SHA256}
	profile, err := json.Marshal(map[string]any{"root": root, "credentials": credentials, "systemctl": systemctl, "busctl": busctl, "ss": tools["ss"], "engine_uid": uid, "engine_gid": gid, "observe_interval": "250ms"})
	if err != nil {
		return managedEngineProfile{}, err
	}
	// The same compiler and unit installer as explicit local preparation.
	local := localEngineSelection{Component: component, Selection: selection, InitialProfile: profile}
	if _, _, _, err = renderEngineConfiguration(m.raw, []localEngineSelection{local}); err != nil {
		return managedEngineProfile{}, err
	}
	plan := deployment.NativeUnitPlan{Fragment: deployment.UnitFragment{Path: template, Identity: unitID}, Systemctl: systemctl}
	if _, _, err = store.InspectSystemdUnitInstallation(ctx, plan, data, false); err != nil {
		return managedEngineProfile{}, err
	}
	if _, err = store.InstallSystemdUnit(ctx, plan, data, false); err != nil {
		return managedEngineProfile{}, err
	}
	if err = selection.Verify(ctx); err != nil {
		return managedEngineProfile{}, err
	}
	return managedEngineProfile{Component: component, Selection: &local}, nil
}
