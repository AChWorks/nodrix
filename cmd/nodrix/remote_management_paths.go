package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"github.com/AChWorks/nodrix/internal/deployment"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// The standard installed service is already locally owned. A custom
// installation may select its actual service/store using the existing
// local maintenance companion, never a Controller-provided locator.
func prepareRemoteConfigurationChange(ctx context.Context, configPath string, req protocol.AgentUpdateRequest, current protocol.AgentRuntimeIdentity) (store deployment.VersionStore, p localDeploymentPlan, err error) {
	change := req.ManagementChange
	if (change == nil && req.TelemetryChange == nil) || req.Validate() != nil || current.Validate() != nil ||
		current.PID != os.Getpid() || current.Artifact != req.Artifact || current.OS != req.OS || current.Arch != req.Arch ||
		req.OS != runtime.GOOS || req.Arch != runtime.GOARCH {
		return store, p, remoteUpdateError("configuration", "select this Agent's current executable and typed settings")
	}
	var cfg agentConfig
	if err = config(configPath, &cfg); err != nil {
		return
	}
	if change != nil {
		saved, e := readLocalManagementPaths(configPath, cfg)
		if e != nil {
			return store, p, e
		}
		if !saved.ManagementPathSelection.SameAuthority(change.Desired) || saved.Fingerprint() != change.ExpectedSHA256() {
			return store, p, remoteUpdateError("management_paths", "saved route selection differs from the reviewed authenticated selection")
		}
	} else {
		c := req.TelemetryChange
		saved, e := readTelemetryConfiguration(configPath, cfg)
		if e != nil {
			return store, p, e
		}
		if saved.Fingerprint() != c.Previous.Fingerprint() {
			return store, p, remoteUpdateError("telemetry_configuration", "saved collection selection differs from the reviewed authenticated selection")
		}
		if e = checkTelemetrySelection(cfg, c.Desired); e != nil {
			return store, p, e
		}
	}
	local, localDigest, err := readRemoteUpdateLocal(configPath)
	if errors.Is(err, os.ErrNotExist) {
		local, err = ordinaryAgentBinding(ctx, configPath, current)
	}
	if err != nil {
		return store, p, err
	}
	if local.Binding.Role != deployment.AgentRole || local.Binding.Config != configPath ||
		local.Binding.UID != uint32(os.Geteuid()) || local.Binding.GID != uint32(os.Getegid()) {
		return store, p, remoteUpdateError("management_paths", "selected native binding is not this Agent")
	}
	preparation := local.Preparation
	preparation.BackupDirectory = ""
	if preparation.ReadinessTimeout == 0 {
		preparation.ReadinessTimeout = time.Duration(cfg.EffectTimeout)
	}
	p = localDeploymentPlan{Store: local.Store, Operation: req.NativeOperation(), Binding: local.Binding, OwnedUnit: local.OwnedUnit,
		Previous: current.Artifact, Target: current.Artifact, ExpectedRunning: current.Artifact, Restart: true, Preparation: preparation,
		RemoteRequestSHA256: req.Fingerprint()}
	if change != nil {
		p.ManagementChange = change
		p.ManagementPathsSHA256 = change.Desired.Fingerprint()
	} else {
		p.TelemetryChange = req.TelemetryChange
		p.TelemetryConfigurationSHA256 = req.TelemetryChange.Desired.Fingerprint()
	}
	store, native, request, err := bindLocalDeployment(ctx, p)
	if err != nil {
		return store, p, err
	}
	preview, err := store.PreviewActivation(ctx, request, native)
	if err != nil {
		return store, p, err
	}
	if preview.State != "preflight_passed" || preview.Observation == nil {
		return store, p, remoteUpdateError("management_paths", "fresh own-service preflight unavailable")
	}
	process := preview.Observation.Running
	if process == nil || process.File == nil || process.PID != current.PID || process.BootID != current.BootID ||
		process.StartTicks != current.StartTicks || process.File.Identity != current.Artifact {
		return store, p, remoteUpdateError("management_paths", "running service incarnation changed")
	}
	// The native worker independently revalidates the binding and saved
	// route at execution. Do not select a changed custom authority here.
	_, latest, err := readRemoteUpdateLocal(configPath)
	if (localDigest == "" && !errors.Is(err, os.ErrNotExist)) || (localDigest != "" && (err != nil || latest != localDigest)) {
		return store, p, remoteUpdateError("management_paths", "local service selection changed during preparation")
	}
	p.ExpectedRequest = &request
	return store, p, nil
}

func ordinaryAgentBinding(ctx context.Context, configPath string, current protocol.AgentRuntimeIdentity) (local remoteUpdateLocal, err error) {
	local.Store = deployment.OrdinaryStore
	store, err := deployment.OpenVersionStore(ctx, local.Store)
	if err != nil {
		return local, err
	}
	fragment := "/etc/systemd/system/nodrix-agent.service"
	unit, binding, selected, e := store.ObserveOwnedApplicationBinding(ctx, fragment, deployment.SystemdBinding{Role: deployment.AgentRole, Unit: filepath.Base(fragment), Config: configPath})
	if e != nil {
		return local, e
	}
	if selected != current.Artifact {
		return local, remoteUpdateError("management_paths", "selected installed executable differs from the running Agent")
	}
	local.Binding, local.OwnedUnit = binding, &unit
	return local, nil
}
