package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"

	"github.com/AChWorks/nodrix/internal/artifact"
	"github.com/AChWorks/nodrix/internal/deployment"
	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// Convenience input for the same local no-replace catalog publication.
// The trusted administrator selects the already acquired executable and
// the actual prepared config/unit. No network, issuer, account creation,
// new remote path authority, or replacement install policy is introduced.
type localOnboardingBundle struct {
	LocalStage            string                    `json:"local_stage"`
	RemoteDirectory       string                    `json:"remote_directory"`
	Version               string                    `json:"version"`
	BinarySource          string                    `json:"binary_source"`
	BinaryIdentity        artifact.Identity         `json:"binary_identity"`
	ConfigurationSource   string                    `json:"configuration_source"`
	StageConfiguration    bool                      `json:"stage_configuration,omitempty"`
	EnableOnBoot          bool                      `json:"enable_on_boot,omitempty"`
	UnitSource            string                    `json:"unit_source"`
	UnitPath              string                    `json:"unit_path"`
	Store                 string                    `json:"store"`
	Operation             string                    `json:"operation"`
	Binding               deployment.SystemdBinding `json:"binding"`
	RegistrationExpiresAt string                    `json:"registration_expires_at"`
	IdentityReceipt       string                    `json:"identity_receipt,omitempty"`
	TargetPeer            deployment.SSHPeer        `json:"target_peer"`
	JumpPeer              *deployment.SSHPeer       `json:"jump_peer,omitempty"`
}

func bundleIdentity(raw []byte) artifact.Identity {
	return artifact.Identity{Bytes: int64(len(raw)), SHA256: protocol.Digest(raw)}
}

func compileLocalOnboardingBundle(ctx context.Context, p localOnboardingBundle) (selection sshOnboardingSelection, sources map[string]string, cleanup func() error, err error) {
	if err = ctx.Err(); err != nil {
		return
	}
	if !exactArtifact(p.BinaryIdentity) || !protocol.ValidID(p.Operation) || p.Version == "" {
		err = onboardingError("bundle", "select an independently verified executable identity, version and native operation")
		return
	}
	for _, path := range []string{p.LocalStage, p.RemoteDirectory, p.BinarySource, p.ConfigurationSource, p.UnitSource, p.UnitPath, p.Store} {
		if !filepath.IsAbs(path) {
			err = onboardingError("bundle", "select absolute local source and native destination paths")
			return
		}
	}
	b := p.Binding
	if b.Role != "" && b.Role != deployment.AgentRole || b.Unit != "" && b.Unit != filepath.Base(p.UnitPath) {
		err = onboardingError("bundle", "selected binding must describe this Agent and unit")
		return
	}
	b.Role, b.Unit = deployment.AgentRole, filepath.Base(p.UnitPath)
	if p.StageConfiguration {
		path := filepath.Join(p.RemoteDirectory, "agent.json")
		if b.Config != "" && b.Config != path {
			err = onboardingError("bundle", "selected binding differs from staged Agent configuration")
			return
		}
		b.Config = path
	}
	if !filepath.IsAbs(b.Config) {
		err = onboardingError("bundle", "select existing remote configuration or explicitly stage it")
		return
	}
	rawConfig, e := readConfigBytes(p.ConfigurationSource)
	if e != nil {
		err = diagnostic.Wrap("deployment.onboarding.bundle_config", e)
		return
	}
	var cfg agentConfig
	if e = decodeConfig(bytes.NewReader(rawConfig), &cfg); e != nil {
		err = diagnostic.Wrap("deployment.onboarding.bundle_config", e)
		return
	}
	if !protocol.ValidID(cfg.Node) || !protocol.ValidID(cfg.Epoch) {
		err = onboardingError("bundle", "selected configuration must identify the Agent and Controller epoch")
		return
	}
	rawUnit, e := readConfigBytes(p.UnitSource)
	if e != nil {
		err = diagnostic.Wrap("deployment.onboarding.bundle_unit", e)
		return
	}
	if len(rawUnit) == 0 {
		err = onboardingError("bundle", "select an existing native unit fragment")
		return
	}
	configIdentity := bundleIdentity(rawConfig)
	var registration *protocol.NodeRegistration
	if p.IdentityReceipt != "" {
		if !filepath.IsAbs(p.IdentityReceipt) {
			err = onboardingError("bundle", "select an absolute finalized Node identity receipt")
			return
		}
		var receipt localNodeFinalizeResult
		if e := readSelectedConfig(p.IdentityReceipt, &receipt); e != nil {
			err = e
			return
		}
		r := receipt.Registration
		if !protocol.ValidDigest(receipt.RequestSHA256) || receipt.Configuration != configIdentity ||
			r.Node != cfg.Node || !protocol.ValidDigest(r.CertificateSHA256) || !protocol.ValidDigest(r.JoinSHA256) ||
			(p.RegistrationExpiresAt != "" && p.RegistrationExpiresAt != r.ExpiresAt) {
			err = onboardingError("bundle", "finalized Node identity receipt differs from selected configuration or admission")
			return
		}
		registration = &r
		p.RegistrationExpiresAt = r.ExpiresAt
	}
	if _, e := time.Parse(time.RFC3339, p.RegistrationExpiresAt); e != nil {
		err = onboardingError("bundle", "select the ordinary registration expiry")
		return
	}
	install := localLifecyclePlan{
		Store: p.Store, Artifact: p.BinaryIdentity, Source: filepath.Join(p.RemoteDirectory, "nodrix"),
		Unit:             &deployment.NativeUnitPlan{Fragment: deployment.UnitFragment{Role: deployment.AgentRole, Path: p.UnitPath, Identity: bundleIdentity(rawUnit)}, Systemctl: b.Systemctl},
		UnitSource:       filepath.Join(p.RemoteDirectory, "unit.source"),
		Activation:       &localDeploymentPlan{Operation: p.Operation, Binding: b, EnableOnBoot: p.EnableOnBoot},
		RetainWorkerPlan: true, ExpectedConfiguration: configIdentity,
	}
	enroll := localLifecyclePlan{Binding: &b, ExpectedConfiguration: configIdentity, RegistrationEpoch: cfg.Epoch, RegistrationExpiresAt: p.RegistrationExpiresAt}
	installRaw, e := json.Marshal(install)
	if e != nil {
		err = e
		return
	}
	enrollRaw, e := json.Marshal(enroll)
	if e != nil {
		err = e
		return
	}
	selection = sshOnboardingSelection{
		LocalStage: p.LocalStage,
		RemoteStage: deployment.SSHStageSelection{Directory: p.RemoteDirectory, Selection: deployment.Selection{
			Component: "nodrix", Version: p.Version, Members: []deployment.Member{
				{Name: "nodrix", Identity: p.BinaryIdentity, Executable: true},
				{Name: "unit.source", Identity: bundleIdentity(rawUnit)},
				{Name: "install-plan.json", Identity: bundleIdentity(installRaw)},
				{Name: "enrollment.json", Identity: bundleIdentity(enrollRaw)},
			},
		}},
		Executable: "nodrix", InstallPlan: "install-plan.json", EnrollmentPlan: "enrollment.json",
		Node: cfg.Node, ControllerEpoch: cfg.Epoch, TargetPeer: p.TargetPeer, JumpPeer: p.JumpPeer,
		ExpectedRegistration: registration,
	}
	// Validate the exact inventory before creating temporary files.
	if p.StageConfiguration {
		selection.RemoteStage.Selection.Members = append(selection.RemoteStage.Selection.Members, deployment.Member{Name: "agent.json", Identity: configIdentity})
	}
	if e = selection.RemoteStage.Validate(); e != nil {
		err = e
		return
	}
	if e = p.TargetPeer.Validate(); e != nil {
		err = e
		return
	}
	if p.JumpPeer != nil {
		if e = p.JumpPeer.Validate(); e != nil {
			err = e
			return
		}
	}
	// Only generated non-key configuration and machine-plan bytes. The
	// independently prepared TLS private key and join file stay on the node.
	dir, e := os.MkdirTemp("", "nodrix-onboarding-bundle-")
	if e != nil {
		err = e
		return
	}
	cleanup = func() error { return diagnostic.Wrap("deployment.onboarding.bundle_cleanup", os.RemoveAll(dir)) }
	defer func() {
		if err != nil {
			err = errors.Join(err, cleanup())
		}
	}()
	sources = map[string]string{"nodrix": p.BinarySource}
	for _, file := range []struct {
		name string
		raw  []byte
	}{
		{"unit.source", rawUnit}, {"install-plan.json", installRaw}, {"enrollment.json", enrollRaw}, {"agent.json", rawConfig},
	} {
		if file.name == "agent.json" && !p.StageConfiguration {
			continue
		}
		if err = ctx.Err(); err != nil {
			return
		}
		name := filepath.Join(dir, file.name)
		if e = os.WriteFile(name, file.raw, 0600); e != nil {
			err = diagnostic.Wrap("deployment.onboarding.bundle_stage", e)
			return
		}
		sources[file.name] = name
	}
	// No byte hash calculated from an untrusted executable is accepted
	// in place of the independently supplied source identity. Stage owns
	// exact verification; the compiler merely derives configuration and
	// native plan identities from the selected local bytes.
	return selection, sources, cleanup, nil
}
