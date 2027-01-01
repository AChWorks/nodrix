package main

import (
	"context"
	"errors"
	"io"
	"os/user"

	"github.com/AChWorks/nodrix/internal/artifact"
	"github.com/AChWorks/nodrix/internal/deployment"
	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// The privileged guided worker only operates the ordinary owned service.
// No request supplies native paths, accounts, credentials or command lines.
// Nonstandard installations retain their explicit local deployment plans.
const (
	guidedControllerState     = "/var/lib/nodrix-controller"
	guidedControllerBackupDir = guidedControllerState + "/backups"
	guidedPanelConfig         = guidedControllerState + "/panel.json"
)

type guidedActivationResult struct {
	State, Backup, RecoveryOperation, Panel string
}

func guidedControllerBinding(ctx context.Context) (deployment.VersionStore, localDeploymentPlan, artifact.Identity, error) {
	store, err := deployment.OpenVersionStore(ctx, deployment.OrdinaryStore)
	if err != nil {
		return store, localDeploymentPlan{}, artifact.Identity{}, err
	}
	config := guidedControllerState + "/configuration/controller.json"
	unit, binding, selected, err := store.ObserveOwnedApplicationBinding(ctx, "/etc/systemd/system/nodrix-controller.service", deployment.SystemdBinding{
		Role: deployment.ControllerRole, Unit: "nodrix-controller.service", Config: config,
		Arguments: []string{"controller", "-config", config, "-panel-config", guidedPanelConfig},
	})
	return store, localDeploymentPlan{Store: deployment.OrdinaryStore, Binding: binding, OwnedUnit: &unit}, selected, err
}

func guidedControllerIdentity(ctx context.Context) (artifact.Identity, error) {
	store, plan, selected, err := guidedControllerBinding(ctx)
	if err != nil {
		return artifact.Identity{}, err
	}
	runtime, err := store.BindSystemdRuntime(plan.Binding, nil, nil)
	if err != nil {
		return artifact.Identity{}, err
	}
	pid, err := runtime.MainPID(ctx)
	if err != nil {
		return artifact.Identity{}, err
	}
	observed, err := deployment.Observe(ctx, runtime.Executable, &pid)
	if err != nil {
		return artifact.Identity{}, err
	}
	again, err := runtime.MainPID(ctx)
	if err != nil {
		return artifact.Identity{}, err
	}
	if again != pid || observed.Relation != "same_file" || observed.Running.File.Identity != selected {
		return artifact.Identity{}, diagnostic.Known("deployment.guided_controller", "conflict", errors.New("selected and running Controller builds differ; inspect the current operation"))
	}
	return selected, nil
}

// Bind the panel configuration alongside the native Controller request.
// The only process parsing it and probing its listener runs under the
// existing unprivileged service account, including on a failed update.
func bindGuidedPanel(ctx context.Context, panel string, req *deployment.ActivationRequest, runtime *deployment.ActivationRuntime, probe func(context.Context) error) error {
	identity := func(ctx context.Context) (artifact.Identity, error) {
		raw, id, err := deployment.ReadApplicationConfiguration(ctx, panel, runtime.UID)
		clear(raw)
		return id, err
	}
	id, err := identity(ctx)
	if err != nil {
		return err
	}
	check := func(ctx context.Context) error {
		now, err := identity(ctx)
		if err != nil {
			return err
		}
		if now != id {
			return diagnostic.Known("deployment.guided_panel", "conflict", errors.New("panel configuration changed during activation"))
		}
		return nil
	}
	runtime.Service = protocol.Digest([]byte(runtime.Service + ":" + id.SHA256))
	req.Service = runtime.Service
	preflight, ready := runtime.Preflight, runtime.Ready
	runtime.Preflight = func(ctx context.Context, p deployment.ActivationRequest, o deployment.Observation) error {
		if err := check(ctx); err != nil {
			return err
		}
		return preflight(ctx, p, o)
	}
	runtime.Ready = func(ctx context.Context, pid int) error {
		// The existing readiness check reads a database-backed overview
		// from the exact Controller PID, UID, GID and epoch over Unix.
		if err := ready(ctx, pid); err != nil {
			return err
		}
		if err := check(ctx); err != nil {
			return err
		}
		if err := probe(ctx); err != nil {
			return diagnostic.Wrap("deployment.guided_panel", err)
		}
		return check(ctx)
	}
	return nil
}

func activateGuidedController(ctx context.Context, operation string, previous, target artifact.Identity, progress func(string)) (guidedActivationResult, error) {
	unknown := guidedActivationResult{State: "recovery_required"}
	store, plan, _, err := guidedControllerBinding(ctx)
	if err != nil {
		return unknown, err
	}
	account, err := user.Lookup("nodrix-controller")
	if err != nil {
		return unknown, err
	}
	uid, gid, err := setupIDs(account)
	if err != nil || uid != plan.Binding.UID || gid != plan.Binding.GID {
		return unknown, diagnostic.Known("deployment.guided_account", "conflict", errors.New("ordinary Controller account differs from the selected native unit"))
	}
	helper, err := store.VerifiedExecutable(ctx, previous)
	if err != nil {
		return unknown, err
	}
	readiness, err := setupReadinessTimeout()
	if err != nil {
		return unknown, err
	}
	plan.Operation, plan.Previous, plan.ExpectedRunning, plan.Target = operation, previous, previous, target
	plan.Preparation = deployment.ApplicationPreparation{BackupDirectory: guidedControllerBackupDir, ReadinessTimeout: readiness}
	store, runtime, req, err := bindLocalDeployment(ctx, plan)
	if err != nil {
		return unknown, err
	}
	var panel struct {
		State string `json:"state"`
	}
	probe := func(ctx context.Context) error {
		panel.State = ""
		if err := hostSetupChild(ctx, helper, "-controller-setup-panel-probe", account, guidedPanelConfig, &panel, io.Discard); err != nil {
			return err
		}
		if panel.State != "local_https_verified" && panel.State != "local_backend_verified_public_ingress_unverified" {
			return diagnostic.Known("deployment.guided_panel", "unavailable", errors.New("dashboard sign-in endpoint not verified"))
		}
		return nil
	}
	if err = bindGuidedPanel(ctx, guidedPanelConfig, &req, &runtime, probe); err != nil {
		return unknown, err
	}
	result, err := activateGuidedDeployment(ctx, store, req, runtime, progress)
	if result.State == "verified" || result.State == "rolled_back" {
		result.Panel = panel.State
	}
	return result, err
}

func guidedRollbackOperation(operation string) string {
	return deployment.GuidedRollbackOperation(operation)
}

func activateGuidedDeployment(ctx context.Context, store deployment.VersionStore, request deployment.ActivationRequest, runtime deployment.ActivationRuntime, progress func(string)) (guidedActivationResult, error) {
	result, err := store.ActivateWithRecovery(ctx, request, runtime, progress)
	out := guidedActivationResult{State: result.State, RecoveryOperation: result.Recovery.Request.ID}
	if result.Update.Backup != nil {
		out.Backup = result.Update.Backup.Path
	}
	return out, err
}
