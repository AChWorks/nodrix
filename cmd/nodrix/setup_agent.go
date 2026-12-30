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
	State             string                     `json:"state"`
	Node              string                     `json:"node,omitempty"`
	Management        string                     `json:"management"`
	Installation      *localInstallationRun      `json:"installation,omitempty"`
	Registration      *protocol.NodeRegistration `json:"registration,omitempty"`
	RegistrationState string                     `json:"registration_state,omitempty"`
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

// Reuse the typed native diagnostic. Only fixed codes reach the SSH
// observation protocol; arbitrary errors remain local protected logs.
func agentInstallIdentityFailure(w io.Writer, err error) {
	if os.Getenv("NODRIX_INSTALL_PROGRESS") != "1" {
		return
	}
	d := diagnostic.Describe(err)
	for _, code := range []string{deployment.SSHInstallCertificateNotYetValid, deployment.SSHInstallCertificateExpired} {
		if d.Stage == "deployment.identity."+code && d.Class == "validation" {
			fmt.Fprintf(w, "NODRIX_INSTALL_PROGRESS_V1 identity_failure %s\n", code)
			return
		}
	}
}

func setupAgentCommand(ctx context.Context, args []string, out, prompts io.Writer) error {
	f := flag.NewFlagSet("setup agent", flag.ContinueOnError)
	f.SetOutput(prompts)
	var selected agentSetupSelection
	f.StringVar(&selected.Config, "config", filepath.Join(native.DefaultAgentIdentityDirectory, nodeIdentityConfig), "existing Agent config (new standalone modes use its protected agent.json path)")
	digest := f.String("sha256", "", "independently accepted SHA-256 of this executable")
	version := f.String("version", "", "selected release version")
	f.StringVar(&selected.Join, "join", "", "owner-issued independent enrollment invitation")
	f.StringVar(&selected.PrepareProfile, "prepare-profile", "", "prepare Node-local identity from an independently accepted Agent profile JSON")
	f.StringVar(&selected.FinishProfile, "finish-profile", "", "install from the selected admitted public Node response JSON")
	f.StringVar(&selected.Mode, "mode", "", "fresh standalone setup: local-only or external-issuer")
	f.StringVar(&selected.Node, "node", "", "new standalone Node ID")
	f.StringVar(&selected.Epoch, "epoch", "", "existing Controller epoch, or optional planned local-only epoch")
	f.StringVar(&selected.ControllerURL, "controller-url", "", "selected canonical Controller machine HTTPS authority (external-issuer)")
	f.StringVar(&selected.ServerCA, "server-ca", "", "independently trusted public Controller server CA file")
	f.StringVar(&selected.ClientCA, "client-ca", "", "independently trusted public Controller client CA file")
	f.StringVar(&selected.ServerName, "server-name", "", "optional canonical TLS name")
	f.StringVar(&selected.ManagementDialAddress, "management-dial-address", "", "optional authorized management TCP destination host:port")
	f.StringVar(&selected.FinishCertificate, "finish-certificate", "", "complete prepared identity with a selected issued public client certificate and install")
	f.StringVar(&selected.ExpiresAt, "expires-at", "", "optional RFC3339 registration deadline for external certificate finalization")
	asJSON := f.Bool("json", false, "emit the complete structured local installation receipt")
	nonInteractive := f.Bool("non-interactive", false, "do not prompt for setup choices")
	lang := f.String("lang", "en", "setup guide language: en or fa")
	if err := f.Parse(args); errors.Is(err, flag.ErrHelp) {
		return nil
	} else if err != nil {
		return err
	}
	if f.NArg() != 0 || os.Geteuid() != 0 || !protocol.ValidDigest(*digest) || *version == "" || !filepath.IsAbs(selected.Config) || (*lang != "en" && *lang != "fa") {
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
	f.Visit(func(flag *flag.Flag) { selected.ConfigSelected = selected.ConfigSelected || flag.Name == "config" })
	selected.Config = filepath.Clean(selected.Config)
	selected, err = selectAgentSetup(ctx, selected, prompts, *lang, !*asJSON && !*nonInteractive && operatorTerminal())
	if errors.Is(err, errConsoleBack) {
		return nil
	}
	if err != nil {
		return err
	}
	return runSelectedAgentSetup(ctx, selected, *version, exe, running.File.Identity, *asJSON, *lang, out, prompts, setupAgentHost)
}

// All guide, CLI, offline and SSH choices invoke the same native
// installation consumer once. An injectable consumer is useful for
// isolated preparation tests without changing a real systemd host.
func runSelectedAgentSetup(ctx context.Context, s agentSetupSelection, version, exe string, identity artifact.Identity, asJSON bool, lang string, out, prompts io.Writer, install func(context.Context, string, string, artifact.Identity) (agentHostResult, error)) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := s.validate(); err != nil {
		return err
	}
	// Validate before writing identity material or contacting a Controller.
	// Request-only flows do not install or wait for a service.
	if s.PrepareProfile == "" && s.Mode != "external-issuer" {
		if _, err := setupReadinessTimeout(); err != nil {
			return err
		}
	}
	configPath := s.Config
	tr := agentSetupText(lang)
	var err error
	var registration *protocol.NodeRegistration
	if s.Join != "" {
		path := ""
		if s.ConfigSelected {
			path = configPath
		}
		agentInstallProgress(prompts, "identity_prepare")
		fmt.Fprintln(prompts, tr("Preparing the selected Node identity and enrollment...", "در حال آماده‌سازی هویت و عضویت نود..."))
		configPath, err = prepareIndependentJoin(ctx, s.Join, version, identity, path)
		if err != nil {
			agentInstallIdentityFailure(prompts, err)
			return err
		}
	}
	if s.PrepareProfile != "" {
		var profile independentNodeProfile
		if err = readIndependentDocument(s.PrepareProfile, &profile); err != nil {
			return err
		}
		if s.ConfigSelected && configPath != filepath.Join(profile.Directory, nodeIdentityConfig) {
			return agentSetupError("configuration", "selected config differs from the independent profile")
		}
		fmt.Fprintln(prompts, tr("Preparing the local identity and public enrollment request...", "در حال آماده‌سازی هویت و درخواست عمومی عضویت..."))
		request, e := profile.prepare(ctx, profile.Directory, version, identity)
		if e != nil {
			return e
		}
		return emitRecovery(out, request)
	}
	if s.FinishProfile != "" {
		var response independentNodeResponse
		if err = readIndependentDocument(s.FinishProfile, &response); err != nil {
			return err
		}
		if response.Version != version || response.Artifact != identity {
			return agentSetupError("artifact", "selected response requires the exact verified Agent artifact")
		}
		selected := filepath.Join(response.Directory, nodeIdentityConfig)
		if s.ConfigSelected && configPath != selected {
			return agentSetupError("configuration", "selected config differs from the retained response")
		}
		fmt.Fprintln(prompts, tr("Finalizing the selected local Node identity...", "در حال تکمیل هویت محلی نود..."))
		if _, err = response.finish(ctx, response.Directory); err != nil {
			return err
		}
		configPath = selected
	}
	if s.Mode == "local-only" {
		configPath, err = prepareStandaloneLocalAgent(ctx, s)
		if err != nil {
			return err
		}
	}
	if s.Mode == "external-issuer" {
		request, e := prepareStandaloneExternalAgent(ctx, s)
		if e != nil {
			return e
		}
		return reportStandaloneRequest(out, prompts, s, request, asJSON, lang)
	}
	if s.FinishCertificate != "" {
		finalized, e := finishStandaloneAgentCertificate(ctx, s)
		if e != nil {
			return e
		}
		registration = &finalized.Registration
	}
	agentInstallProgress(prompts, "service_install")
	fmt.Fprintln(prompts, tr("Installing and checking the native Agent service...", "در حال نصب و بررسی سرویس Agent..."))
	result, err := install(ctx, configPath, exe, identity)
	result.Registration = registration
	if registration != nil {
		result.RegistrationState = "admission_unverified"
	}
	if asJSON {
		return errors.Join(err, emitRecovery(out, result))
	}
	fmt.Fprintln(out, tr("Agent local installation:", "نصب محلی Agent:"), result.State)
	if result.Installation != nil {
		writeOperatorCommand(out, result.Installation.Command)
	}
	if result.Node != "" {
		fmt.Fprintln(out, tr("Node:", "نود:"), result.Node)
	}
	if result.Management != "" {
		fmt.Fprintln(out, tr("Management:", "مدیریت:"), result.Management)
	}
	if registration != nil {
		fmt.Fprintln(out, tr("Public registration document (prepared locally; admission not checked):", "سند عمومی عضویت (آماده‌شده محلی؛ پذیرش بررسی نشده):"))
		err = errors.Join(err, emitRecovery(out, registration))
		fmt.Fprintln(out, tr("Paste the document into Add node / Connect existing Agent on the authorized Controller. Check authenticated contact separately.", "سند را در Add node / Connect existing Agent کنترلر مجاز وارد کنید. تماس احرازشده را جداگانه بررسی کنید."))
	} else if err == nil && !s.hasAction() && result.Management == "controller_contact_unverified" {
		fmt.Fprintln(out, tr("If this Agent is not already admitted, use nodrix enrollment export -config PATH and Connect existing Agent; do not replace an admitted identity.", "اگر Agent هنوز پذیرفته نشده است، از nodrix enrollment export -config PATH و Connect existing Agent استفاده کنید؛ هویت پذیرفته‌شده را جایگزین نکنید."))
		fmt.Fprintln(out, tr("Selected configuration:", "پیکربندی انتخاب‌شده:"), configPath)
	}
	return err
}

// Derive an exact plan from the existing runtime config and shipped native
// unit. The retained installation plan is the only activation receipt.
// Changing the selected configuration or artifact is not an implicit update.
func agentHostPlan(config, executable, unitSource string, raw []byte, id artifact.Identity) (localLifecyclePlan, agentHostResult, []byte, error) {
	result := agentHostResult{State: "not_prepared"}
	readiness, err := setupReadinessTimeout()
	if err != nil {
		return localLifecyclePlan{}, result, nil, err
	}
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
			Preparation: deployment.ApplicationPreparation{ReadinessTimeout: readiness},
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
