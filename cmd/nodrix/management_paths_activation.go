package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"path/filepath"
	"syscall"
	"time"

	"github.com/AChWorks/nodrix/internal/deployment"
	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
	native "github.com/AChWorks/nodrix/packaging/systemd"
)

type managementPathsActivationSelection struct {
	Config, Store, UnitPath, Systemctl, Busctl, Operation string
	ReadinessTimeout                                      time.Duration
}

type managementPathsActivationResult struct {
	Operation       string                       `json:"operation"`
	Selection       localManagementPathsResult   `json:"selection"`
	SelectionSHA256 string                       `json:"selection_sha256"`
	State           string                       `json:"state"`
	Contact         string                       `json:"contact"`
	Activation      *deployment.ActivationRecord `json:"activation,omitempty"`
	Process         *deployment.ProcessEvidence  `json:"process,omitempty"`
}

func bindManagementPathsActivation(ctx context.Context, p localDeploymentPlan, runtime deployment.ActivationRuntime) (deployment.ActivationRuntime, error) {
	if p.Binding.Role != deployment.AgentRole || !protocol.ValidDigest(p.ManagementPathsSHA256) {
		return runtime, lifecycleArgument("select the existing Agent's exact management route settings")
	}
	if change := p.ManagementChange; change != nil {
		if change.Validate() != nil || change.Desired.Fingerprint() != p.ManagementPathsSHA256 || !p.Restart ||
			p.Previous != p.Target || p.ExpectedRunning != p.Target || !protocol.ValidDigest(p.RemoteRequestSHA256) {
			return runtime, lifecycleArgument("select the exact same-version management route activation")
		}
	}
	check := func(ctx context.Context, before bool) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		var c agentConfig
		if err := config(p.Binding.Config, &c); err != nil {
			return err
		}
		observed, err := readLocalManagementPaths(p.Binding.Config, c)
		if err != nil {
			return err
		}
		if change := p.ManagementChange; change != nil && !observed.ManagementPathSelection.SameAuthority(change.Desired) {
			return operatorError("management_paths", "management route authority changed")
		}
		if observed.Fingerprint() != p.ManagementPathsSHA256 &&
			(!before || p.ManagementChange == nil || observed.Fingerprint() != p.ManagementChange.ExpectedSHA256()) {
			return operatorError("management_paths", "management route selection changed; inspect the retained operation and current settings")
		}
		return nil
	}
	if err := check(ctx, true); err != nil {
		return runtime, err
	}
	// Preserve the established native/configuration binding. Replays must
	// concern the same route settings, not merely the same executable.
	runtime.Service = protocol.Digest([]byte(runtime.Service + ":" + p.ManagementPathsSHA256))
	if p.ManagementChange != nil {
		runtime.Service = protocol.Digest([]byte(runtime.Service + ":" + p.RemoteRequestSHA256))
	}
	prior := runtime.Preflight
	runtime.Preflight = func(ctx context.Context, request deployment.ActivationRequest, observed deployment.Observation) error {
		if err := check(ctx, true); err != nil {
			return err
		}
		return prior(ctx, request, observed)
	}
	ready := runtime.Ready
	runtime.Ready = func(ctx context.Context, pid int) error {
		if err := check(ctx, false); err != nil {
			return err
		}
		if err := ready(ctx, pid); err != nil {
			return err
		}
		return check(ctx, false)
	}
	return runtime, nil
}

// The explicit local activation command uses the same owned native
// activation record and role lock as installation/update. No download,
// reinstall, permission change, or dependence on Controller reachability.
func activateLocalManagementPaths(ctx context.Context, s managementPathsActivationSelection) (out managementPathsActivationResult, err error) {
	out.Operation, out.State, out.Contact = s.Operation, "not_activated", "unverified"
	if !identityDirectory(s.Config) || !protocol.ValidID(s.Operation) || s.ReadinessTimeout < 0 {
		return out, lifecycleArgument("select the existing Agent configuration, operation and readiness budget")
	}
	lock, err := lockManagementPaths(ctx, s.Config, syscall.LOCK_SH)
	if err != nil {
		return out, err
	}
	defer lock.Close()
	var cfg agentConfig
	if err = config(s.Config, &cfg); err != nil {
		return
	}
	out.Selection, err = readLocalManagementPaths(s.Config, cfg)
	if err != nil {
		return
	}
	out.SelectionSHA256 = out.Selection.Fingerprint()
	if s.ReadinessTimeout == 0 {
		s.ReadinessTimeout = time.Duration(cfg.EffectTimeout)
	}
	out.Activation, out.Process, out.State, err = activateLocalAgentSettings(ctx, s, localDeploymentPlan{ManagementPathsSHA256: out.SelectionSHA256})
	return out, err
}

// Caller holds the common protected Agent configuration directory lock.
func activateLocalAgentSettings(ctx context.Context, s managementPathsActivationSelection, p localDeploymentPlan) (record *deployment.ActivationRecord, process *deployment.ProcessEvidence, state string, err error) {
	state = "not_activated"
	store, err := deployment.OpenVersionStore(ctx, s.Store)
	if err != nil {
		return
	}
	unit, binding, selected, err := store.ObserveOwnedApplicationBinding(ctx, s.UnitPath, deployment.SystemdBinding{
		Role: deployment.AgentRole, Unit: filepath.Base(s.UnitPath), Config: s.Config, Systemctl: s.Systemctl, Busctl: s.Busctl,
	})
	if err != nil {
		return
	}
	p.Store, p.Operation, p.Binding = s.Store, s.Operation, binding
	p.Previous, p.Target, p.OwnedUnit, p.Restart = selected, selected, &unit, true
	p.Preparation = deployment.ApplicationPreparation{ReadinessTimeout: s.ReadinessTimeout}
	store, runtime, request, err := bindLocalDeployment(ctx, p)
	if err != nil {
		return
	}
	r, e := store.Activate(ctx, request, runtime)
	if r.Request.ID != "" {
		record, state = &r, r.Phase
	}
	if e != nil {
		err = e
		return
	}
	observed, e := store.VerifyActivationReadiness(ctx, request, runtime)
	if e != nil {
		state, err = "readiness_unconfirmed", e
		return
	}
	process, state = &observed, "local_ready"
	return
}

func runManagementPathsActivation(ctx context.Context, args []string, out, prompts io.Writer) error {
	return runLocalAgentSettingsActivation(ctx, args, out, prompts, false)
}
func runLocalAgentSettingsActivation(ctx context.Context, args []string, out, prompts io.Writer, telemetry bool) error {
	kind := "management-paths"
	if telemetry {
		kind = "telemetry"
	}
	f := flag.NewFlagSet(kind+" activate", flag.ContinueOnError)
	f.SetOutput(prompts)
	var s managementPathsActivationSelection
	f.StringVar(&s.Config, "config", filepath.Join(native.DefaultAgentIdentityDirectory, nodeIdentityConfig), "existing Agent configuration")
	f.StringVar(&s.Store, "store", deployment.OrdinaryStore, "existing owned application store")
	f.StringVar(&s.UnitPath, "unit-path", "/etc/systemd/system/nodrix-agent.service", "selected existing native Agent service fragment")
	f.StringVar(&s.Systemctl, "systemctl", "", "optional selected native manager")
	f.StringVar(&s.Busctl, "busctl", "", "optional selected native bus client")
	f.StringVar(&s.Operation, "operation", "", "reuse exact operation ID to reconcile an interrupted activation")
	f.DurationVar(&s.ReadinessTimeout, "readiness-timeout", 0, "optional observation budget; default uses existing Agent effect timeout")
	if err := f.Parse(args); errors.Is(err, flag.ErrHelp) {
		return nil
	} else if err != nil {
		return err
	}
	if f.NArg() != 0 {
		return lifecycleArgument("select one existing Agent activation")
	}
	if s.Operation == "" {
		s.Operation = kind + "-" + diagnostic.NewRequestID()
	}
	fmt.Fprintln(prompts, "Activation operation:", s.Operation)
	if telemetry {
		result, err := activateLocalTelemetryConfiguration(ctx, s)
		return errors.Join(err, emitRecovery(out, result))
	}
	result, err := activateLocalManagementPaths(ctx, s)
	return errors.Join(err, emitRecovery(out, result))
}
