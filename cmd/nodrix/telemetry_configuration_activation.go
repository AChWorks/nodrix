package main

import (
	"context"

	"github.com/AChWorks/nodrix/internal/deployment"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// Bind the precise selected configuration to the existing same-version
// activation record, not just the executable or saved file name.
func bindTelemetryConfigurationActivation(ctx context.Context, p localDeploymentPlan, runtime deployment.ActivationRuntime) (deployment.ActivationRuntime, error) {
	if p.Binding.Role != deployment.AgentRole || !protocol.ValidDigest(p.TelemetryConfigurationSHA256) {
		return runtime, lifecycleArgument("select exact Agent collection settings")
	}
	if c := p.TelemetryChange; c != nil {
		if c.Validate() != nil || c.Desired.Fingerprint() != p.TelemetryConfigurationSHA256 || !p.Restart || p.Previous != p.Target || p.ExpectedRunning != p.Target || !protocol.ValidDigest(p.RemoteRequestSHA256) {
			return runtime, lifecycleArgument("select exact same-version telemetry activation")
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
		observed, err := readTelemetryConfiguration(p.Binding.Config, c)
		if err != nil {
			return err
		}
		if observed.Fingerprint() != p.TelemetryConfigurationSHA256 && (!before || p.TelemetryChange == nil || observed.Fingerprint() != p.TelemetryChange.Previous.Fingerprint()) {
			return operatorError("telemetry.configuration", "collection selection changed; inspect retained operation and current settings")
		}
		selected := observed
		if p.TelemetryChange != nil {
			selected = p.TelemetryChange.Desired
		}
		return checkTelemetrySelection(c, selected)
	}
	if err := check(ctx, true); err != nil {
		return runtime, err
	}
	runtime.Service = protocol.Digest([]byte(runtime.Service + ":telemetry:" + p.TelemetryConfigurationSHA256 + ":" + p.RemoteRequestSHA256))
	prior := runtime.Preflight
	runtime.Preflight = func(ctx context.Context, r deployment.ActivationRequest, o deployment.Observation) error {
		if err := check(ctx, true); err != nil {
			return err
		}
		return prior(ctx, r, o)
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
