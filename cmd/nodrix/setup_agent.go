package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/AChWorks/nodrix/internal/artifact"
	"github.com/AChWorks/nodrix/internal/deployment"
	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
	native "github.com/AChWorks/nodrix/packaging/systemd"
)

// This is the local final-install stage for an already selected Agent
// configuration. Identity preparation, admission and authenticated contact
// retain their existing independent contracts. In particular, a local-only
// Agent does not require an invented registration or a reachable Controller.
type agentHostResult struct {
	State        string                `json:"state"`
	Node         string                `json:"node,omitempty"`
	Management   string                `json:"management"`
	Installation *localInstallationRun `json:"installation,omitempty"`
}

func agentSetupError(stage, detail string) error {
	return diagnostic.Known("deployment.agent_setup."+stage, "configuration", errors.New(detail))
}

// The release launcher requests this private, stderr-only observation
// protocol for SSH progress. Native results and the ordinary CLI output
// remain authoritative; no configuration or credential is included.
func agentInstallProgress(w io.Writer, stage string) {
	if os.Getenv("NODRIX_INSTALL_PROGRESS") == "1" {
		fmt.Fprintf(w, "NODRIX_INSTALL_PROGRESS_V1 %s -\n", stage)
	}
}

func setupAgentCommand(ctx context.Context, args []string, out, prompts io.Writer) error {
	f := flag.NewFlagSet("setup agent", flag.ContinueOnError)
	f.SetOutput(prompts)
	config := f.String("config", filepath.Join(native.DefaultAgentIdentityDirectory, nodeIdentityConfig), "selected existing Agent configuration (ordinary default: finalized node identity)")
	digest := f.String("sha256", "", "independently accepted SHA-256 of this executable")
	version := f.String("version", "", "selected release version")
	join := f.String("join", "", "owner-issued independent enrollment invitation")
	prepareProfile := f.String("prepare-profile", "", "prepare Node-local identity from an independently accepted Agent profile JSON")
	finishProfile := f.String("finish-profile", "", "install from the selected admitted public Node response JSON")
	asJSON := f.Bool("json", false, "emit the complete structured local installation receipt")
	if err := f.Parse(args); errors.Is(err, flag.ErrHelp) {
		return nil
	} else if err != nil {
		return err
	}
	if f.NArg() != 0 || os.Geteuid() != 0 || !protocol.ValidDigest(*digest) || *version == "" || !filepath.IsAbs(*config) {
		return agentSetupError("arguments", "select a protected local Agent configuration and verified release; native installation requires a local administrator")
	}
	running := deployment.ObserveRunningProcess(ctx, os.Getpid())
	if running.State != "observed" || running.File == nil || running.File.SHA256 != *digest {
		return agentSetupError("artifact", "running executable differs from independently accepted release digest")
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	modes := 0
	for _, value := range []string{*join, *prepareProfile, *finishProfile} {
		if value != "" {
			modes++
		}
	}
	if modes > 1 {
		return agentSetupError("arguments", "select one independent enrollment or offline preparation/finalization action")
	}
	configSelected := false
	f.Visit(func(flag *flag.Flag) { configSelected = configSelected || flag.Name == "config" })
	if *join != "" {
		selected := ""
		if configSelected {
			selected = filepath.Clean(*config)
		}
		agentInstallProgress(prompts, "identity_prepare")
		fmt.Fprintln(prompts, "Preparing the selected Node identity and enrollment...")
		*config, err = prepareIndependentJoin(ctx, *join, *version, running.File.Identity, selected)
		if err != nil {
			return err
		}
	}
	if *prepareProfile != "" {
		var profile independentNodeProfile
		if err = readIndependentDocument(*prepareProfile, &profile); err != nil {
			return err
		}
		if configSelected && filepath.Clean(*config) != filepath.Join(profile.Directory, nodeIdentityConfig) {
			return agentSetupError("configuration", "selected config differs from the independent profile")
		}
		fmt.Fprintln(prompts, "Preparing the local identity and public enrollment request...")
		request, e := profile.prepare(ctx, profile.Directory, *version, running.File.Identity)
		if e != nil {
			return e
		}
		return emitRecovery(out, request)
	}
	if *finishProfile != "" {
		var response independentNodeResponse
		if err = readIndependentDocument(*finishProfile, &response); err != nil {
			return err
		}
		if response.Version != *version || response.Artifact != running.File.Identity {
			return agentSetupError("artifact", "selected response requires the exact verified Agent artifact")
		}
		selected := filepath.Join(response.Directory, nodeIdentityConfig)
		if configSelected && filepath.Clean(*config) != selected {
			return agentSetupError("configuration", "selected config differs from the retained response")
		}
		fmt.Fprintln(prompts, "Finalizing the selected local Node identity...")
		if _, err = response.finish(ctx, response.Directory); err != nil {
			return err
		}
		*config = selected
	}
	agentInstallProgress(prompts, "service_install")
	fmt.Fprintln(prompts, "Installing and checking the native Agent service...")
	result, err := setupAgentHost(ctx, filepath.Clean(*config), exe, running.File.Identity)
	if *asJSON {
		return errors.Join(err, emitRecovery(out, result))
	}
	fmt.Fprintln(out, "Agent local installation:", result.State)
	if result.Installation != nil {
		writeOperatorCommand(out, result.Installation.Command)
	}
	if result.Node != "" {
		fmt.Fprintln(out, "Node:", result.Node)
	}
	if result.Management != "" {
		fmt.Fprintln(out, "Management:", result.Management)
	}
	return err
}

// Derive an exact plan from the existing runtime config and shipped native
// unit. The retained installation plan is the only activation receipt.
// Changing the selected configuration or artifact is not an implicit update.
func agentHostPlan(config, executable, unitSource string, raw []byte, id artifact.Identity) (localLifecyclePlan, agentHostResult, []byte, error) {
	result := agentHostResult{State: "not_prepared"}
	var c agentConfig
	if err := decodeConfig(bytes.NewReader(raw), &c); err != nil {
		return localLifecyclePlan{}, result, nil, diagnostic.Wrap("deployment.agent_setup.configuration", err)
	}
	if !protocol.ValidID(c.Node) || !protocol.ValidID(c.Epoch) || !filepath.IsAbs(c.Socket) || !filepath.IsAbs(c.Journal) || c.RequestBytes <= 0 || c.EffectTimeout <= 0 {
		return localLifecyclePlan{}, result, nil, agentSetupError("configuration", "select the existing Agent identity, journal, socket and native request settings")
	}
	if _, err := agentRegistry(c); err != nil {
		return localLifecyclePlan{}, result, nil, diagnostic.Wrap("deployment.agent_setup.adapters", err)
	}
	result.Node = c.Node
	result.Management = "local_only"
	if c.ControllerURL != "" {
		result.Management = "controller_contact_unverified"
	}
	unit, err := native.AgentBootstrapTemplate(config)
	if err != nil {
		return localLifecyclePlan{}, result, nil, err
	}
	configIdentity := bundleIdentity(raw)
	fragment := deployment.UnitFragment{Role: deployment.AgentRole, Path: "/etc/systemd/system/nodrix-agent.service", Identity: bundleIdentity(unit)}
	// The content-bound operation is stable across launcher scratch paths
	// and retries. The native store independently validates its ownership,
	// exact config, executable and activation record on every invocation.
	operation := "agent-install-" + protocol.Digest([]byte(configIdentity.SHA256+id.SHA256+fragment.Identity.SHA256))
	return localLifecyclePlan{
		Store:      "/usr/local/libexec/nodrix",
		Unit:       &deployment.NativeUnitPlan{Fragment: fragment},
		UnitSource: unitSource,
		Artifact:   id, Source: executable,
		ExpectedConfiguration: configIdentity, EnableOnBoot: true,
		Activation: &localDeploymentPlan{
			Operation:   operation,
			Binding:     deployment.SystemdBinding{Role: deployment.AgentRole, Unit: filepath.Base(fragment.Path), Config: config, UID: 0, GID: 0},
			Preparation: deployment.ApplicationPreparation{ReadinessTimeout: 30 * time.Second},
		},
	}, result, unit, nil
}

func setupAgentHost(ctx context.Context, config, executable string, id artifact.Identity) (out agentHostResult, err error) {
	out.State = "not_prepared"
	if !exactArtifact(id) {
		return out, agentSetupError("artifact", "select independently verified release bytes")
	}
	raw, observed, err := deployment.ReadApplicationConfiguration(ctx, config, 0)
	if err != nil {
		return out, err
	}
	// Only the generated unit source is scratch data; existing Agent
	// configuration, identity, journal and independent services remain.
	stage, err := os.MkdirTemp("", "nodrix-agent-setup-")
	if err != nil {
		return out, err
	}
	defer func() { err = errors.Join(err, os.RemoveAll(stage)) }()
	source := filepath.Join(stage, "unit.source")
	plan, out, unit, err := agentHostPlan(config, executable, source, raw, id)
	if err != nil {
		return out, err
	}
	if plan.ExpectedConfiguration != observed {
		return out, agentSetupError("configuration", "selected configuration differs from observed bytes")
	}
	if err = os.WriteFile(source, unit, 0600); err != nil {
		return out, err
	}
	if err = os.MkdirAll(filepath.Dir(plan.Store), 0755); err != nil {
		return out, err
	}
	installed, err := runPreparedLocalInstallation(ctx, plan, nil)
	out.Installation = &installed
	out.State = installed.State
	return out, err
}
