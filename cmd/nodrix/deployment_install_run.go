package main

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"reflect"

	"github.com/AChWorks/nodrix/internal/artifact"
	"github.com/AChWorks/nodrix/internal/deployment"
)

// Compose the same local installation, activation and native enablement
// contracts for an ordinary foreground administrator. A retained plan
// and the existing activation record are the recovery boundary; this is
// not another installer ledger or a remote execution API.
type localInstallationRun struct {
	State       string                            `json:"state"`
	Preparation *localInstallationPreparation     `json:"preparation,omitempty"`
	Retained    *deployment.WorkerSubmission      `json:"retained,omitempty"`
	Activation  *deployment.ActivationRecord      `json:"activation,omitempty"`
	Process     *deployment.ProcessEvidence       `json:"process,omitempty"`
	Unit        *deployment.NativeUnitStatus      `json:"unit,omitempty"`
	Command     *deployment.OperatorCommandStatus `json:"operator_command,omitempty"`
}

// The install-run entry uses an independently selected exact target.
// Metadata-only discovery can still use the native preview/prepare path.
func runPreparedLocalInstallation(ctx context.Context, input localLifecyclePlan, client *http.Client) (out localInstallationRun, err error) {
	out.State = "not_prepared"
	if input.Unit == nil || input.Activation == nil || !filepath.IsAbs(input.Store) {
		return out, lifecycleArgument("select the ordinary local installation and activation plan")
	}
	target, err := installationSelection(input, *input.Activation)
	if err != nil {
		return out, err
	}
	if !exactArtifact(target) {
		return out, lifecycleArgument("select exact artifact bytes before composing installation and activation")
	}
	if input.Activation.Store != "" && input.Activation.Store != input.Store {
		return out, lifecycleArgument("activation store differs from selected installation")
	}
	input.RetainWorkerPlan = true
	activation := *input.Activation
	activation.Target = target
	input.Activation = &activation
	var store deployment.VersionStore
	var plan localDeploymentPlan
	// Inspect the existing store first. A retained plan survives an
	// interrupted command or a verified activation with a lost reply.
	if _, err = os.Lstat(input.Store); err == nil {
		store, err = deployment.OpenVersionStore(ctx, input.Store)
		if err != nil {
			return out, err
		}
		worker, raw, e := store.WorkerPlan(ctx, input.Activation.Operation)
		if e == nil {
			if worker != target || decodeConfig(bytes.NewReader(raw), &plan) != nil {
				return out, lifecycleArgument("retained installation plan differs from selected artifact or cannot be decoded")
			}
			if e = matchInstallRunPlan(input, plan); e != nil {
				return out, e
			}
			retained, e := store.ObserveWorkerPlan(ctx, input.Activation.Operation)
			if e != nil {
				return out, e
			}
			out.Retained = &retained
		} else if !errors.Is(e, os.ErrNotExist) {
			return out, e
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return out, err
	}
	if out.Retained == nil {
		prepared, e := prepareLocalInstallation(ctx, input, client, false)
		out.Preparation = &prepared
		if e != nil {
			return out, e
		}
		if prepared.Worker == nil || prepared.Update.Plan == nil {
			return out, lifecycleArgument("exact retained installation plan was not established")
		}
		plan = *prepared.Update.Plan
		out.Retained = prepared.Worker
	}
	out.State = "prepared"
	store, runtime, request, err := bindLocalDeployment(ctx, plan)
	if err != nil {
		return out, err
	}
	// Also bind the independently selected config identity on replays.
	if exactArtifact(input.ExpectedConfiguration) && runtime.ConfigurationIdentity != input.ExpectedConfiguration {
		return out, lifecycleArgument("selected configuration differs from retained installation")
	}
	record, err := store.Activate(ctx, request, runtime)
	if record.Request.ID != "" {
		out.Activation = &record
		out.State = record.Phase
	}
	if err != nil {
		return out, err
	}
	if record.Phase != "verified" {
		return out, lifecycleArgument("selected activation has not been verified")
	}
	// Existing verified records are historical. Recheck live readiness
	// even on an exact replay; never start another instance from a stale
	// receipt. The native same-version start/recovery path remains usable.
	process, err := store.VerifyActivationReadiness(ctx, request, runtime)
	if err != nil {
		out.State = "readiness_unconfirmed"
		return out, err
	}
	out.Process = &process
	if plan.OwnedUnit == nil {
		return out, lifecycleArgument("retained activation lacks its native ownership")
	}
	status, err := store.InspectSystemdUnit(ctx, *plan.OwnedUnit)
	out.Unit = &status
	if err != nil {
		out.State = "native_readback_unconfirmed"
		return out, err
	}
	if status.MainPID != process.PID {
		out.State = "native_readback_unconfirmed"
		return out, lifecycleArgument("selected service incarnation changed after readiness")
	}
	if input.EnableOnBoot && status.UnitFileState != "enabled" {
		status, err = store.ManageSystemdApplication(ctx, *plan.OwnedUnit, plan.Binding, "enable")
		out.Unit = &status
		if err != nil {
			out.State = "enablement_unconfirmed"
			return out, err
		}
		// Readiness and enablement must concern the same current process.
		process, err = store.VerifyActivationReadiness(ctx, request, runtime)
		if err != nil || process.PID != status.MainPID {
			out.State = "readiness_unconfirmed"
			if err != nil {
				return out, err
			}
			return out, lifecycleArgument("selected service changed during boot enablement")
		}
		out.Process = &process
	}
	out.State = "ready"
	if deployment.IsOrdinaryApplication(input.Store, input.Unit.Fragment) {
		command := deployment.ReconcileOrdinaryCommand(ctx)
		out.Command = &command
	}
	return out, nil
}

func matchInstallRunPlan(input localLifecyclePlan, retained localDeploymentPlan) error {
	p := *input.Activation
	p.Store = input.Store
	// The original preparation selects discovered native clients and
	// observed effective unit identity. Only fill omitted observations.
	if p.Binding.Systemctl == "" {
		p.Binding.Systemctl = input.Unit.Systemctl
	}
	if p.Binding.Systemctl == "" && p.OwnedUnit != nil {
		p.Binding.Systemctl = p.OwnedUnit.Systemctl
	}
	if p.Binding.Systemctl == "" {
		p.Binding.Systemctl = retained.Binding.Systemctl
	}
	if p.Binding.Busctl == "" {
		p.Binding.Busctl = retained.Binding.Busctl
	}
	if p.Binding.EffectiveUnit == (artifact.Identity{}) {
		p.Binding.EffectiveUnit = retained.Binding.EffectiveUnit
	}
	u := *input.Unit
	if u.Systemctl == "" {
		u.Systemctl = p.Binding.Systemctl
	}
	if p.OwnedUnit != nil {
		owned := *p.OwnedUnit
		if owned.Systemctl == "" {
			owned.Systemctl = u.Systemctl
		}
		if !reflect.DeepEqual(owned, u) {
			return lifecycleArgument("selected owned unit differs from retained installation")
		}
	}
	p.OwnedUnit = &u
	if p.ExpectedRequest == nil {
		p.ExpectedRequest = retained.ExpectedRequest
	}
	if !reflect.DeepEqual(p, retained) || retained.ExpectedRequest == nil {
		return lifecycleArgument("retained installation operation differs from current selection; inspect the existing operation")
	}
	return nil
}
