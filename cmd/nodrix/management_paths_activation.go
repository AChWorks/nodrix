package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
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
	check := func(ctx context.Context) error {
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
		if observed.Fingerprint() != p.ManagementPathsSHA256 {
			return operatorError("management_paths", "management route selection changed; inspect the retained operation and current settings")
		}
		return nil
	}
	if err := check(ctx); err != nil {
		return runtime, err
	}
	// Preserve the established native/configuration binding. Replays must
	// concern the same route settings, not merely the same executable.
	runtime.Service = protocol.Digest([]byte(runtime.Service + ":" + p.ManagementPathsSHA256))
	prior := runtime.Preflight
	runtime.Preflight = func(ctx context.Context, request deployment.ActivationRequest, observed deployment.Observation) error {
		if err := check(ctx); err != nil {
			return err
		}
		return prior(ctx, request, observed)
	}
	ready := runtime.Ready
	runtime.Ready = func(ctx context.Context, pid int) error {
		if err := check(ctx); err != nil {
			return err
		}
		if err := ready(ctx, pid); err != nil {
			return err
		}
		return check(ctx)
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
	if err = deployment.TrustedInstallDirectory(filepath.Dir(s.Config)); err != nil {
		return
	}
	dir, err := os.Open(filepath.Dir(s.Config))
	if err != nil {
		return out, err
	}
	defer dir.Close()
	// Cooperate with the ordinary settings writer for this short
	// activation. The new runtime can read the complete retained file.
	if err = syscall.Flock(int(dir.Fd()), syscall.LOCK_SH); err != nil {
		return
	}
	defer syscall.Flock(int(dir.Fd()), syscall.LOCK_UN)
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
	store, err := deployment.OpenVersionStore(ctx, s.Store)
	if err != nil {
		return out, err
	}
	unit, binding, selected, err := store.ObserveOwnedApplicationBinding(ctx, s.UnitPath, deployment.SystemdBinding{
		Role: deployment.AgentRole, Unit: filepath.Base(s.UnitPath), Config: s.Config, Systemctl: s.Systemctl, Busctl: s.Busctl,
	})
	if err != nil {
		return out, err
	}
	p := localDeploymentPlan{Store: s.Store, Operation: s.Operation, Binding: binding,
		Previous: selected, Target: selected, OwnedUnit: &unit, Restart: true,
		ManagementPathsSHA256: out.SelectionSHA256, Preparation: deployment.ApplicationPreparation{ReadinessTimeout: s.ReadinessTimeout}}
	store, runtime, request, err := bindLocalDeployment(ctx, p)
	if err != nil {
		return out, err
	}
	record, err := store.Activate(ctx, request, runtime)
	if record.Request.ID != "" {
		out.Activation, out.State = &record, record.Phase
	}
	if err != nil {
		return out, err
	}
	process, err := store.VerifyActivationReadiness(ctx, request, runtime)
	if err != nil {
		out.State = "readiness_unconfirmed"
		return out, err
	}
	out.Process, out.State = &process, "local_ready"
	// Only an authenticated Controller poll can establish contact with
	// this selected route fingerprint and process incarnation.
	return out, nil
}

func runManagementPathsActivation(ctx context.Context, args []string, out, prompts io.Writer) error {
	f := flag.NewFlagSet("management-paths activate", flag.ContinueOnError)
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
		s.Operation = "management-paths-" + diagnostic.NewRequestID()
	}
	fmt.Fprintln(prompts, "Activation operation:", s.Operation)
	result, err := activateLocalManagementPaths(ctx, s)
	return errors.Join(err, emitRecovery(out, result))
}
