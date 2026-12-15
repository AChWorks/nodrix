package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/AChWorks/nodrix/internal/deployment"
	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// All selections converge on the existing local configuration/identity,
// enrollment and native installation consumers. The guide has no separate
// installation ledger, trust source, service manager or admission API.
type agentSetupSelection struct {
	Config, Join, PrepareProfile, FinishProfile, FinishCertificate                                     string
	Mode, Node, Epoch, ControllerURL, ServerCA, ClientCA, ServerName, ManagementDialAddress, ExpiresAt string
	ConfigSelected                                                                                     bool
}

func (s agentSetupSelection) hasAction() bool {
	return s.Join != "" || s.PrepareProfile != "" || s.FinishProfile != "" || s.FinishCertificate != "" || s.Mode != ""
}

func (s agentSetupSelection) validate() error {
	if !filepath.IsAbs(s.Config) {
		return agentSetupError("arguments", "select an absolute Agent configuration")
	}
	modes := 0
	for _, v := range []string{s.Join, s.PrepareProfile, s.FinishProfile, s.FinishCertificate, s.Mode} {
		if v != "" {
			modes++
		}
	}
	if modes > 1 {
		return agentSetupError("arguments", "select one Agent setup or identity action")
	}
	if s.Mode != "" && s.Mode != "local-only" && s.Mode != "external-issuer" {
		return agentSetupError("arguments", "select local-only or external-issuer")
	}
	if s.Mode == "" && (s.Node != "" || s.Epoch != "" || s.ControllerURL != "" || s.ServerCA != "" || s.ClientCA != "" || s.ServerName != "" || s.ManagementDialAddress != "") {
		return agentSetupError("arguments", "select the standalone setup mode for new identity and trust inputs")
	}
	if s.Mode != "" || s.FinishCertificate != "" {
		if !identityDirectory(filepath.Dir(s.Config)) || filepath.Base(s.Config) != nodeIdentityConfig {
			return agentSetupError("configuration", "select the agent.json path in the intended protected identity directory")
		}
	}
	if s.Mode != "" && (!protocol.ValidID(s.Node) || s.Epoch != "" && !protocol.ValidID(s.Epoch)) {
		return agentSetupError("identity", "select a valid Node ID and optional epoch")
	}
	if s.Mode == "local-only" && (s.ControllerURL != "" || s.ServerCA != "" || s.ClientCA != "" || s.ServerName != "" || s.ManagementDialAddress != "") {
		return agentSetupError("arguments", "select external-issuer or an invitation to configure a Controller")
	}
	if s.Mode == "external-issuer" && (s.ControllerURL == "" || !protocol.ValidID(s.Epoch) || !filepath.IsAbs(s.ServerCA) || !filepath.IsAbs(s.ClientCA)) {
		return agentSetupError("trust", "select the Controller HTTPS authority, exact Controller epoch and independently accepted public server/client CA files")
	}
	if s.ExpiresAt != "" && s.FinishCertificate == "" {
		return agentSetupError("arguments", "select an optional registration deadline when finishing the external certificate")
	}
	if _, err := protocol.ParseRegistrationExpiry(s.ExpiresAt); err != nil {
		return agentSetupError("registration", "select a registration expiration in RFC3339 format or leave it empty")
	}
	if s.FinishCertificate != "" && !filepath.IsAbs(s.FinishCertificate) {
		return agentSetupError("certificate", "select an absolute public issued certificate path")
	}
	return nil
}

// Both fresh standalone and Controller-generated ordinary templates use
// the same defaults. The advanced existing configuration path is unchanged.
func standaloneAgentTemplate(s agentSetupSelection, epoch string) ([]byte, error) {
	fields := ordinaryAgentRuntimeDefaults(ordinaryRequestBytes, ordinaryRequestTimeout, true)
	fields["node"], fields["epoch"] = s.Node, epoch
	fields["controller_url"] = s.ControllerURL
	if s.Mode == "external-issuer" {
		fields["tls"] = tlsFiles{CA: s.ServerCA, ServerName: s.ServerName}
		if s.ManagementDialAddress != "" {
			fields["controller_dial_address"] = s.ManagementDialAddress
		}
	}
	return json.MarshalIndent(fields, "", "  ")
}

// Local-only first setup has a retained epoch even if the operator did
// not choose one. A retry reads that exact configuration rather than
// creating a replacement identity or opening/resetting a journal.
func prepareStandaloneLocalAgent(ctx context.Context, s agentSetupSelection) (string, error) {
	if err := s.validate(); err != nil {
		return "", err
	}
	if s.Mode != "local-only" {
		return "", agentSetupError("arguments", "select local-only setup")
	}
	dir := filepath.Dir(s.Config)
	reconcile := func() (string, error) {
		if err := checkIdentityDirectory(dir); err != nil {
			return "", err
		}
		raw, err := readIdentityPrivate(s.Config)
		if err != nil {
			return "", err
		}
		var prior agentConfig
		if err = decodeConfig(bytes.NewReader(raw), &prior); err != nil {
			return "", err
		}
		epoch := s.Epoch
		if epoch == "" {
			epoch = prior.Epoch
		}
		if !protocol.ValidID(epoch) {
			return "", agentSetupError("identity", "retained Agent epoch is invalid")
		}
		expected, err := standaloneAgentTemplate(s, epoch)
		if err != nil {
			return "", err
		}
		if !bytes.Equal(raw, expected) {
			return "", agentSetupError("configuration", "existing Agent configuration differs; use the retained configuration or its recovery workflow, not a new identity")
		}
		return s.Config, nil
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if _, err := os.Lstat(dir); err == nil {
		return reconcile()
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	if err := deployment.TrustedInstallDirectory(filepath.Dir(dir)); err != nil {
		return "", err
	}
	epoch := s.Epoch
	if epoch == "" {
		epoch = diagnostic.NewRequestID()
	}
	raw, err := standaloneAgentTemplate(s, epoch)
	if err != nil {
		return "", err
	}
	_, err = publishLocalConfiguration(ctx, deployment.AgentRole, "local-only", raw, dir)
	if err != nil && !errors.Is(err, os.ErrExist) {
		return "", err
	}
	return reconcile()
}

// The external issuer path accepts only explicitly selected public trust
// and an existing Controller epoch. It works offline, creates the same
// local private identity, and does not contact or admit at the Controller.
func prepareStandaloneExternalAgent(ctx context.Context, s agentSetupSelection) (localNodeIdentityResult, error) {
	if err := s.validate(); err != nil {
		return localNodeIdentityResult{}, err
	}
	if s.Mode != "external-issuer" {
		return localNodeIdentityResult{}, agentSetupError("arguments", "select external-issuer setup")
	}
	dir := filepath.Dir(s.Config)
	template, err := standaloneAgentTemplate(s, s.Epoch)
	if err != nil {
		return localNodeIdentityResult{}, err
	}
	if _, err = validateConfigurationPreparation(deployment.AgentRole, "identity-template", template, dir); err != nil {
		return localNodeIdentityResult{}, err
	}
	raw, cfg, err := renderNodeIdentityConfig(template, dir)
	if err != nil {
		return localNodeIdentityResult{}, err
	}
	readTrust := func(path string) ([]byte, error) {
		data, e := readConfigBytes(path)
		if e != nil {
			return nil, identityFailure("trust", "configuration", "selected public CA file unavailable", e)
		}
		return identityPublicTrust(data)
	}
	server, err := readTrust(s.ServerCA)
	if err != nil {
		return localNodeIdentityResult{}, err
	}
	client, err := readTrust(s.ClientCA)
	if err != nil {
		return localNodeIdentityResult{}, err
	}
	return prepareSelectedNodeIdentity(ctx, dir, raw, server, client, cfg)
}

func finishStandaloneAgentCertificate(ctx context.Context, s agentSetupSelection) (localNodeFinalizeResult, error) {
	if err := s.validate(); err != nil {
		return localNodeFinalizeResult{}, err
	}
	if s.FinishCertificate == "" {
		return localNodeFinalizeResult{}, agentSetupError("certificate", "select the issued public certificate")
	}
	dir := filepath.Dir(s.Config)
	node, err := readLocalNodeIdentity(dir)
	if err != nil {
		return localNodeFinalizeResult{}, err
	}
	raw, err := readConfigBytes(s.FinishCertificate)
	if err != nil {
		return localNodeFinalizeResult{}, identityFailure("certificate", "configuration", "selected public client certificate unavailable", err)
	}
	return finalizeSelectedNodeIdentity(ctx, dir, s.ExpiresAt, node, raw)
}

// Recognize the shared generated preparation, not an arbitrary manual
// config with an unavailable optional file. Never ask for a consumed join
// secret merely to retry installing an already finalized Agent.
func pendingAgentPreparation(path string) (bool, error) {
	if _, err := os.Lstat(filepath.Join(filepath.Dir(path), nodeIdentityRequest)); errors.Is(err, os.ErrNotExist) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	var cfg agentConfig
	if err := config(path, &cfg); err != nil {
		return false, err
	}
	if cfg.TLS.Cert != filepath.Join(filepath.Dir(path), nodeIdentityCertDir, nodeIdentityCert) {
		return false, nil
	}
	if _, err := os.Lstat(cfg.TLS.Cert); err == nil {
		return false, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	_, err := readLocalNodeIdentity(filepath.Dir(path))
	return err == nil, err
}

// The generated public request is already stored in the identity
// directory. Output its hash and plain PEM for an external signer, not
// private key or Join credential. JSON callers get the existing wrapper.
func reportStandaloneRequest(out, prompts io.Writer, s agentSetupSelection, r localNodeIdentityResult, asJSON bool, lang string) error {
	tr := agentSetupText(lang)
	fmt.Fprintln(prompts, tr("Identity prepared. This step does not install a service or admit a Node.", "هویت آماده شد؛ این مرحله سرویس نصب نمی‌کند و نود را در Controller نمی‌پذیرد."))
	fmt.Fprintln(prompts, tr("Public request:", "درخواست عمومی:"), filepath.Join(filepath.Dir(s.Config), nodeIdentityRequest))
	fmt.Fprintln(prompts, "SHA-256:", r.RequestSHA256)
	fmt.Fprintln(prompts, tr("Obtain the client certificate from the selected issuer. Run the same verified launcher again to finish with that certificate.", "گواهی کلاینت را از صادرکننده انتخاب‌شده بگیرید؛ برای تکمیل، همان Launcher تأییدشده را دوباره اجرا کنید."))
	if asJSON {
		return emitRecovery(out, r)
	}
	_, err := io.WriteString(out, r.Request.CSR)
	return err
}
