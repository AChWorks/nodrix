package main

import (
	"context"
	"errors"
	"flag"
	"io"
	"path/filepath"
	"syscall"
	"time"

	"github.com/AChWorks/nodrix/internal/deployment"
	"github.com/AChWorks/nodrix/internal/protocol"
	native "github.com/AChWorks/nodrix/packaging/systemd"
)

type localTelemetryConfigurationResult struct {
	Selection  protocol.TelemetryConfiguration `json:"selection"`
	State      string                          `json:"state"`
	Contact    string                          `json:"contact,omitempty"`
	Operation  string                          `json:"operation,omitempty"`
	Activation *deployment.ActivationRecord    `json:"activation,omitempty"`
	Process    *deployment.ProcessEvidence     `json:"process,omitempty"`
}

func activateLocalTelemetryConfiguration(ctx context.Context, s managementPathsActivationSelection) (out localTelemetryConfigurationResult, err error) {
	out.Operation, out.State, out.Contact = s.Operation, "not_activated", "unverified"
	if !identityDirectory(s.Config) || !protocol.ValidID(s.Operation) || s.ReadinessTimeout < 0 {
		return out, lifecycleArgument("select existing Agent configuration, operation and readiness budget")
	}
	lock, err := lockManagementPaths(ctx, s.Config, syscall.LOCK_SH)
	if err != nil {
		return out, err
	}
	defer lock.Close()
	var c agentConfig
	if err = config(s.Config, &c); err != nil {
		return
	}
	out.Selection, err = readTelemetryConfiguration(s.Config, c)
	if err != nil {
		return
	}
	if s.ReadinessTimeout == 0 {
		s.ReadinessTimeout = time.Duration(c.EffectTimeout)
	}
	out.Activation, out.Process, out.State, err = activateLocalAgentSettings(ctx, s, localDeploymentPlan{TelemetryConfigurationSHA256: out.Selection.Fingerprint()})
	return
}

func runLocalTelemetryConfiguration(ctx context.Context, args []string, out, prompts io.Writer) error {
	if len(args) == 0 || args[0] == "help" || args[0] == "-h" || args[0] == "--help" {
		_, err := io.WriteString(prompts, "telemetry show | set -selection FILE | inherit | activate; optional -config PATH\n")
		return err
	}
	if args[0] == "activate" {
		return runLocalAgentSettingsActivation(ctx, args[1:], out, prompts, true)
	}
	f := flag.NewFlagSet("telemetry "+args[0], flag.ContinueOnError)
	f.SetOutput(prompts)
	path := f.String("config", filepath.Join(native.DefaultAgentIdentityDirectory, nodeIdentityConfig), "selected existing Agent configuration")
	file := f.String("selection", "", "protected local file containing an exact typed selection")
	if err := f.Parse(args[1:]); errors.Is(err, flag.ErrHelp) {
		return nil
	} else if err != nil {
		return err
	}
	if f.NArg() != 0 || !identityDirectory(*path) || (args[0] == "set") != (*file != "") {
		return operatorError("telemetry.configuration", "select show, set with selection file, inherit or activate")
	}
	var c agentConfig
	if err := config(*path, &c); err != nil {
		return err
	}
	if args[0] == "show" {
		s, err := readTelemetryConfiguration(*path, c)
		if err != nil {
			return err
		}
		return emitRecovery(out, localTelemetryConfigurationResult{Selection: s, State: "selected_for_startup"})
	}
	if args[0] != "inherit" && args[0] != "set" {
		return operatorError("telemetry.configuration", "select show, set, inherit or activate")
	}
	desired := baseTelemetryConfiguration(c)
	if args[0] == "set" {
		if err := readSelectedConfig(*file, &desired); err != nil {
			return err
		}
	}
	lock, err := lockManagementPaths(ctx, *path, syscall.LOCK_EX)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err = saveTelemetryConfigurationLocked(ctx, *path, desired, "", lock); err != nil {
		return err
	}
	return emitRecovery(out, localTelemetryConfigurationResult{Selection: desired, State: "saved_for_next_start"})
}
