package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/AChWorks/nodrix/internal/artifact"
	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/deployment"
	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// Prepare the ordinary fresh Controller using its selected service account
// and reachable dedicated PostgreSQL database. The same configuration,
// trust, onboarding and panel primitives also serve explicit manual and
// existing-install paths. No role, database or service is adopted here.
type localControllerSetupPlan struct {
	Directory         string               `json:"directory"`
	DSNFile           string               `json:"dsn_file"`
	Epoch             string               `json:"epoch"`
	ControllerURL     string               `json:"controller_url"`
	Listen            string               `json:"listen,omitempty"`
	Socket            string               `json:"socket,omitempty"`
	RequestBytes      int64                `json:"request_bytes,omitempty"`
	RequestTimeout    duration             `json:"request_timeout,omitempty"`
	AuthorityNotAfter string               `json:"authority_not_after,omitempty"`
	ServingNotAfter   string               `json:"serving_not_after,omitempty"`
	Version           string               `json:"version"`
	AgentBinary       string               `json:"agent_binary"`
	AgentIdentity     artifact.Identity    `json:"agent_identity"`
	AgentTemplate     string               `json:"agent_template,omitempty"`
	Panel             controllerSetupPanel `json:"panel"`
}
type controllerSetupPanel struct {
	Owner              string   `json:"owner,omitempty"`
	PasswordFile       string   `json:"password_file,omitempty"`
	InitialIP          string   `json:"initial_ip,omitempty"`
	Listen             string   `json:"listen,omitempty"`
	PublicURL          string   `json:"public_url,omitempty"`
	Certificate        string   `json:"certificate,omitempty"`
	Key                string   `json:"key,omitempty"`
	ACMEDomain         string   `json:"acme_domain,omitempty"`
	ACMEEmail          string   `json:"acme_email,omitempty"`
	AcceptACMETerms    bool     `json:"accept_acme_terms,omitempty"`
	TrustedIngress     []string `json:"trusted_ingress,omitempty"`
	SaveSSHCredentials bool     `json:"save_ssh_credentials,omitempty"`
}
type controllerSetupResult struct {
	State                 string                           `json:"state"`
	Epoch                 string                           `json:"epoch"`
	Database              *controller.InstallationDatabase `json:"database,omitempty"`
	Configuration         string                           `json:"configuration,omitempty"`
	ConfigurationIdentity artifact.Identity                `json:"configuration_identity,omitzero"`
	PanelConfiguration    string                           `json:"panel_configuration,omitempty"`
	PanelURL              string                           `json:"panel_url,omitempty"`
	PanelCertificate      string                           `json:"panel_certificate,omitempty"`
	ServerCA              string                           `json:"server_ca,omitempty"`
	Onboarding            *controllerOnboardingPreparation `json:"onboarding,omitempty"`
	Reused                bool                             `json:"reused"`
}

func setupError(stage, detail string) error {
	return diagnostic.Known("deployment.controller_setup."+stage, "configuration", errors.New(detail))
}

func controllerPanelInitArgs(path string, selected panelConfig, panel controllerSetupPanel) []string {
	args := []string{"init", "-config", path, "-state", selected.State, "-catalog", selected.Catalog, "-owner", selected.Owner, "-password-file", panel.PasswordFile, "-listen", selected.Listen, "-public-url", selected.PublicURL, "-cert", selected.Cert, "-key", selected.Key, "-acme-domain", selected.ACMEDomain, "-acme-email", selected.ACMEEmail, "-trusted-ingress", strings.Join(selected.TrustedIngress, ","), "-ssh-onboarding-profiles", selected.SSHOnboardingProfiles, "-ssh-onboarding-catalog", selected.SSHOnboardingCatalog, "-ssh-credential-key", selected.SSHCredentialKey}
	if selected.AcceptACMETerms {
		args = append(args, "-accept-acme-terms")
	}
	if panel.InitialIP != "" {
		args = append(args, "-initial-ip", panel.InitialIP)
	}
	return args
}

func prepareControllerSetup(ctx context.Context, p localControllerSetupPlan) (out controllerSetupResult, err error) {
	out.State = "not_prepared"
	if !identityDirectory(p.Directory) || !protocol.ValidID(p.Epoch) || !filepath.IsAbs(p.DSNFile) || p.Version == "" || !exactArtifact(p.AgentIdentity) || !filepath.IsAbs(p.AgentBinary) {
		return out, setupError("selection", "select the private state, exact epoch, protected database DSN and verified Agent release")
	}
	if err = deployment.TrustedInstallDirectory(p.Directory); err != nil {
		return out, err
	}
	if err = panelPrivateDir(p.Directory, false); err != nil {
		return out, err
	}
	u, err := url.Parse(p.ControllerURL)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return out, setupError("endpoint", "select the canonical Controller HTTPS endpoint")
	}
	if p.Listen == "" {
		p.Listen = ":7790"
	}
	if p.Socket == "" {
		p.Socket = "/run/nodrix-controller/api.sock"
	}
	if p.RequestBytes == 0 {
		p.RequestBytes = ordinaryRequestBytes
	}
	if p.RequestTimeout == 0 {
		p.RequestTimeout = duration(ordinaryRequestTimeout)
	}
	if p.RequestBytes <= 0 || p.RequestTimeout <= 0 || !filepath.IsAbs(p.Socket) {
		return out, setupError("configuration", "select valid Controller local socket and request settings")
	}
	if _, _, err = net.SplitHostPort(p.Listen); err != nil {
		return out, setupError("configuration", "select Controller listener host and port")
	}
	// The default browser endpoint is independent of the machine TLS.
	// An explicit certificate/ACME/ingress selection keeps its meaning.
	panel := p.Panel
	if panel.Owner == "" {
		panel.Owner = "owner"
	}
	if panel.InitialIP == "" && panel.Certificate == "" && panel.ACMEDomain == "" && panel.PublicURL == "" {
		if net.ParseIP(u.Hostname()) == nil {
			return out, setupError("panel", "select the dashboard IP or an explicit HTTPS domain/certificate/ingress")
		}
		panel.InitialIP = u.Hostname()
	}
	if panel.Listen == "" {
		if panel.InitialIP != "" {
			panel.Listen = ":7788"
		} else if panel.ACMEDomain != "" {
			panel.Listen = ":443"
		} else {
			panel.Listen = "127.0.0.1:7788"
		}
	}
	// Check selected artifact and database before creating trust or config.
	source, err := deployment.Observe(ctx, p.AgentBinary, nil)
	if err != nil {
		return out, err
	}
	if source.Disk.State != "observed" || source.Disk.File == nil || source.Disk.File.Identity != p.AgentIdentity {
		return out, setupError("artifact", "selected Agent executable differs from accepted bytes")
	}
	dsnRaw, err := readIdentityPrivate(p.DSNFile)
	if err != nil {
		return out, err
	}
	defer clear(dsnRaw)
	dsn := strings.TrimSpace(string(dsnRaw))
	if dsn == "" {
		return out, setupError("database", "select the actual dedicated PostgreSQL connection")
	}
	probe, cancel := context.WithTimeout(ctx, time.Duration(p.RequestTimeout))
	db, err := controller.ObserveInstallationDatabase(probe, dsn, p.Epoch)
	cancel()
	if err != nil {
		return out, diagnostic.WithDetail("deployment.controller_setup.database", "unavailable", "selected PostgreSQL database could not be qualified", err)
	}
	out.Database = &db
	if db.State != "no_non_system_relations_observed" && db.State != "matching_identity" {
		return out, setupError("database", "selected database is neither empty nor the matching Controller epoch; use existing recovery or migration")
	}
	// A matching epoch by itself does not admit an unrelated or lost
	// installation. Only an empty database may accompany newly generated
	// trust/configuration. Recover retained material for an existing writer.
	dir := filepath.Join(p.Directory, "configuration")
	configPath := filepath.Join(dir, "controller.json")
	old, oldErr := readIdentityPrivate(configPath)
	if oldErr != nil && !errors.Is(oldErr, os.ErrNotExist) {
		return out, oldErr
	}
	if db.State == "matching_identity" && errors.Is(oldErr, os.ErrNotExist) {
		return out, setupError("database", "matching database has no retained local Controller configuration; use the existing recovery workflow")
	}
	if oldErr == nil {
		var retained controllerConfig
		if retained, err = decodeControllerRuntimeConfig(old); err != nil {
			return out, err
		}
		if retained.Epoch != p.Epoch || retained.DSN != dsn {
			return out, setupError("configuration", "retained Controller database/epoch differs from selected setup")
		}
		if _, e := os.Lstat(filepath.Join(p.Directory, "trust", trustSelectionFile)); e != nil {
			return out, setupError("trust", "retained Controller configuration has no selected initial trust record; recover the original material")
		}
	}
	out.Epoch = p.Epoch
	out.State = "database_qualified"
	trustDir := filepath.Join(p.Directory, "trust")
	now := time.Now().UTC()
	trustPlan := localControllerTrustPlan{Directory: trustDir, Names: []string{u.Hostname()}, AuthorityNotAfter: p.AuthorityNotAfter, ServingNotAfter: p.ServingNotAfter}
	// Read the native trust selection on retry so a convenience lifetime
	// does not become an accidental request for a new CA.
	if _, e := os.Lstat(trustDir); e == nil {
		var prior controllerTrustRecord
		raw, e := readIdentityPrivate(filepath.Join(trustDir, trustSelectionFile))
		if e != nil {
			return out, e
		}
		if e = decodeConfig(bytes.NewReader(raw), &prior); e != nil {
			return out, e
		}
		if trustPlan.AuthorityNotAfter == "" {
			trustPlan.AuthorityNotAfter = prior.Selection.AuthorityNotAfter
		}
		if trustPlan.ServingNotAfter == "" {
			trustPlan.ServingNotAfter = prior.Selection.ServingNotAfter
		}
	} else if !errors.Is(e, os.ErrNotExist) {
		return out, e
	}
	if trustPlan.AuthorityNotAfter == "" {
		trustPlan.AuthorityNotAfter = now.AddDate(10, 0, 0).Format(time.RFC3339)
	}
	if trustPlan.ServingNotAfter == "" {
		expiry, e := time.Parse(time.RFC3339, trustPlan.AuthorityNotAfter)
		if e != nil {
			return out, setupError("trust", "select RFC3339 certificate validity")
		}
		end := now.AddDate(1, 0, 0)
		if expiry.Before(end) {
			end = expiry
		}
		trustPlan.ServingNotAfter = end.Format(time.RFC3339)
	}
	trust, err := prepareControllerTrust(ctx, trustPlan)
	if err != nil {
		return out, err
	}
	out.ServerCA = trust.ServerCA
	// Marshal duration exactly as the runtime's native JSON decoder expects.
	cfg := controllerConfig{ClientRenewal: &clientRenewalConfig{Certificate: trust.TLS.CA, Key: trust.ClientIssuerKey, SHA256: trust.ClientCASHA256}, DSN: dsn, Epoch: p.Epoch, Socket: p.Socket, Listen: p.Listen, TLS: trust.TLS, LocalOwners: []uint32{uint32(os.Geteuid())}, RequestBytes: p.RequestBytes, RequestTimeout: p.RequestTimeout}
	raw, err := json.MarshalIndent(struct {
		controllerConfig
		RequestTimeout string `json:"request_timeout"`
	}{cfg, time.Duration(cfg.RequestTimeout).String()}, "", "  ")
	if err != nil {
		return out, err
	}
	out.Configuration = configPath
	out.ConfigurationIdentity = bundleIdentity(raw)
	if errors.Is(oldErr, os.ErrNotExist) {
		_, err = prepareLocalConfiguration(ctx, deployment.ControllerRole, "controller", raw, dir)
		if err != nil {
			return out, err
		}
	} else if !bytes.Equal(old, raw) {
		return out, setupError("configuration", "retained Controller configuration differs; preserve existing settings and use the native configuration or recovery workflow")
	} else {
		out.Reused = true
	}
	out.State = "configuration_prepared"
	onboard, err := prepareControllerOnboarding(ctx, localControllerOnboardingPlan{Directory: filepath.Join(p.Directory, "onboarding"), ControllerConfig: out.Configuration, ControllerURL: p.ControllerURL, ServerCA: trust.ServerCA, Version: p.Version, BinarySource: source.Disk.ResolvedPath, BinaryIdentity: p.AgentIdentity, IssuerCertificate: trust.TLS.CA, IssuerKey: trust.ClientIssuerKey, AgentTemplate: p.AgentTemplate})
	if err != nil {
		return out, err
	}
	out.Onboarding = &onboard
	key := ""
	if panel.SaveSSHCredentials {
		keyDir := filepath.Join(p.Directory, "ssh-key")
		key = filepath.Join(keyDir, deployment.SSHCredentialKeyMember)
		if _, e := os.Lstat(keyDir); errors.Is(e, os.ErrNotExist) {
			if _, e = deployment.ProvisionSSHCredentialKey(ctx, keyDir); e != nil && !errors.Is(e, os.ErrExist) {
				return out, e
			}
		} else if e != nil {
			return out, e
		}
		if _, err = deployment.LoadSSHCredentialKey(key); err != nil {
			return out, err
		}
	}
	out.PanelConfiguration = filepath.Join(p.Directory, "panel.json")
	selected := panelConfig{Listen: panel.Listen, PublicURL: panel.PublicURL, State: filepath.Join(p.Directory, "panel"), Catalog: filepath.Join(p.Directory, "backups"), Owner: panel.Owner, Cert: panel.Certificate, Key: panel.Key, ACMEDomain: panel.ACMEDomain, ACMEEmail: panel.ACMEEmail, AcceptACMETerms: panel.AcceptACMETerms, TrustedIngress: panel.TrustedIngress, SSHOnboardingProfiles: onboard.Profiles, SSHOnboardingCatalog: onboard.Catalog, SSHCredentialKey: key}
	if _, e := os.Lstat(out.PanelConfiguration); e == nil {
		prior, e := loadPanelConfig(out.PanelConfiguration)
		if e != nil {
			return out, e
		}
		selected.PasswordHash = prior.PasswordHash
		if panel.InitialIP != "" {
			addr, e := initialPanelEndpoint(&selected, panel.InitialIP, true)
			if e != nil {
				return out, e
			}
			material, e := prepareInitialPanelTLS(ctx, selected.State, addr)
			if e != nil {
				return out, e
			}
			selected.Cert, selected.Key = material.CertificatePath, material.KeyPath
		}
		// Preserve all owner-changed fields, including password, and
		// never replace an existing panel config. A different selection
		// is an explicit configure operation, not an install replay.
		if prior.State != selected.State || prior.Catalog != selected.Catalog || prior.Owner != selected.Owner || prior.Listen != selected.Listen || prior.PublicURL != selected.PublicURL || prior.Cert != selected.Cert || prior.Key != selected.Key || prior.ACMEDomain != selected.ACMEDomain || prior.ACMEEmail != selected.ACMEEmail || prior.AcceptACMETerms != selected.AcceptACMETerms || strings.Join(prior.TrustedIngress, ",") != strings.Join(selected.TrustedIngress, ",") || prior.SSHOnboardingProfiles != selected.SSHOnboardingProfiles || prior.SSHOnboardingCatalog != selected.SSHOnboardingCatalog || (panel.SaveSSHCredentials && prior.SSHCredentialKey != key) {
			return out, setupError("panel", "retained panel selection differs; use existing panel configure without replacing owner settings")
		}
		if _, e = panelTLS(prior); e != nil {
			return out, e
		}
		out.PanelURL, out.PanelCertificate = prior.PublicURL, prior.Cert
	} else if !errors.Is(e, os.ErrNotExist) {
		return out, e
	} else {
		// The installer supplies a protected password file; do not emit
		// a generated password into a machine receipt or retained log.
		if !filepath.IsAbs(panel.PasswordFile) {
			return out, setupError("owner", "select a protected initial owner password file")
		}
		pw, e := readIdentityPrivate(panel.PasswordFile)
		if e != nil {
			return out, e
		}
		clear(pw)
		args := controllerPanelInitArgs(out.PanelConfiguration, selected, panel)
		if err = panelCommand(ctx, args, bytes.NewReader(nil), io.Discard); err != nil {
			return out, err
		}
		got, err := loadPanelConfig(out.PanelConfiguration)
		if err != nil {
			return out, err
		}
		out.PanelURL, out.PanelCertificate = got.PublicURL, got.Cert
	}
	out.State = "prepared"
	return out, nil
}
