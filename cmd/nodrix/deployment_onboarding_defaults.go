package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"time"

	"github.com/AChWorks/nodrix/internal/artifact"
	"github.com/AChWorks/nodrix/internal/deployment"
	"github.com/AChWorks/nodrix/internal/privatefs"
	"github.com/AChWorks/nodrix/internal/protocol"
	native "github.com/AChWorks/nodrix/packaging/systemd"
)

// Local first-install composition. The service account selects a previously
// verified artifact and its actual Controller trust. No new network authority,
// remote execution, saved-credential key or enrollment is created here.
// Custom profiles and independently prepared bundles retain their own inputs.
type localControllerOnboardingPlan struct {
	Directory         string            `json:"directory"`
	ControllerConfig  string            `json:"controller_config"`
	ControllerURL     string            `json:"controller_url"`
	ServerCA          string            `json:"server_ca"`
	ServerName        string            `json:"server_name,omitempty"`
	Version           string            `json:"version"`
	BinarySource      string            `json:"binary_source"`
	BinaryIdentity    artifact.Identity `json:"binary_identity"`
	IssuerCertificate string            `json:"issuer_certificate,omitempty"`
	IssuerKey         string            `json:"issuer_key,omitempty"`
	// Existing optional runtime settings for the ordinary Agent template.
	// Defaults are conveniences, not additional runtime policy limits.
	AgentTemplate string `json:"agent_template,omitempty"`
}

type controllerOnboardingPreparation struct {
	Catalog      string `json:"catalog"`
	Profiles     string `json:"profiles"`
	ProfileID    string `json:"profile_id"`
	Revision     string `json:"revision"`
	IssuerSHA256 string `json:"issuer_sha256,omitempty"`
	Reused       bool   `json:"reused"`
}

func prepareControllerOnboarding(ctx context.Context, p localControllerOnboardingPlan) (out controllerOnboardingPreparation, err error) {
	if !identityDirectory(p.Directory) || p.Version == "" || !exactArtifact(p.BinaryIdentity) {
		return out, onboardingError("setup", "select a private onboarding directory, version and independently verified Agent artifact")
	}
	if err = deployment.TrustedInstallDirectory(filepath.Dir(p.Directory)); err != nil {
		return out, err
	}
	for _, path := range []string{p.ControllerConfig, p.ServerCA, p.BinarySource} {
		if !filepath.IsAbs(path) {
			return out, onboardingError("setup", "select absolute local configuration, CA and artifact paths")
		}
	}
	obs, err := deployment.Observe(ctx, p.BinarySource, nil)
	if err != nil {
		return out, err
	}
	if obs.Disk.State != "observed" || obs.Disk.File == nil || obs.Disk.File.Identity != p.BinaryIdentity {
		return out, onboardingError("setup", "selected Agent artifact differs from accepted bytes")
	}
	configRaw, err := readConfigBytes(p.ControllerConfig)
	if err != nil {
		return out, err
	}
	cfg, err := decodeControllerRuntimeConfig(configRaw)
	if err != nil || !protocol.ValidID(cfg.Epoch) {
		return out, onboardingError("setup", "select a valid Controller epoch and configuration")
	}
	// Read only the public TLS inputs. The setup does not copy the serving
	// private key or provision a new issuer on an existing Controller.
	serverCA, err := readConfigBytes(p.ServerCA)
	if err != nil {
		return out, err
	}
	serverRoots, err := identityRoots(serverCA)
	if err != nil {
		return out, err
	}
	servingRaw, err := readConfigBytes(cfg.TLS.Cert)
	if err != nil {
		return out, err
	}
	servingChain, _, _, err := identityCertificateChain(servingRaw)
	if err != nil {
		return out, err
	}
	clientCA, err := readConfigBytes(cfg.TLS.CA)
	if err != nil {
		return out, err
	}
	clientRoots, err := identityRoots(clientCA)
	if err != nil {
		return out, err
	}
	endpoint, err := url.Parse(p.ControllerURL)
	if err != nil || endpoint.Scheme != "https" || endpoint.Hostname() == "" || endpoint.User != nil || endpoint.RawQuery != "" || endpoint.Fragment != "" || (endpoint.Path != "" && endpoint.Path != "/") {
		return out, onboardingError("setup", "select the actual canonical Controller HTTPS endpoint")
	}
	name := p.ServerName
	if name == "" {
		name = endpoint.Hostname()
	}
	if err = verifyRecoveryChain(servingChain, serverRoots, name, x509.ExtKeyUsageServerAuth, time.Now()); err != nil {
		return out, identityFailure("setup_server_trust", "validation", "selected endpoint name and server CA do not verify the Controller serving certificate", err)
	}
	if (p.IssuerCertificate == "") != (p.IssuerKey == "") {
		return out, onboardingError("setup", "select both dedicated issuer certificate and key, or leave manual/external issuance available")
	}
	if p.IssuerCertificate != "" {
		if !filepath.IsAbs(p.IssuerCertificate) || !filepath.IsAbs(p.IssuerKey) {
			return out, onboardingError("setup", "select absolute dedicated issuer paths")
		}
		_, issuerPEM, err := selectedNodeIssuer(cfg, clientRoots, servingRaw, p.IssuerCertificate, p.IssuerKey, "", time.Now())
		if err != nil {
			return out, err
		}
		keyRaw, err := readIdentityPrivate(p.IssuerKey)
		if err != nil {
			return out, err
		}
		_, err = tls.X509KeyPair(issuerPEM, keyRaw)
		clear(keyRaw)
		if err != nil {
			return out, identityFailure("issuer_key", "configuration", "selected issuer certificate and private key do not match", err)
		}
	}
	fields := map[string]json.RawMessage{}
	if p.AgentTemplate != "" {
		raw, err := readConfigBytes(p.AgentTemplate)
		if err != nil {
			return out, err
		}
		if err = json.Unmarshal(raw, &fields); err != nil || fields == nil {
			return out, onboardingError("setup", "select an Agent configuration object")
		}
	}
	put := func(key string, value any) { fields[key], _ = json.Marshal(value) }
	defaults := map[string]any{"socket": "/run/nodrix-agent/api.sock", "journal": "/var/lib/nodrix-agent/journal.db", "request_bytes": cfg.RequestBytes, "request_timeout": time.Duration(cfg.RequestTimeout).String(), "effect_timeout": "60s", "poll_interval": "2s", "parallelism": 1}
	if p.AgentTemplate == "" {
		defaults["managed_engine_provisioning"] = true
		// The existing engine-independent certificate generation store
		// is available to ordinary fresh Agents without changing the
		// behavior of explicitly supplied local profiles.
		defaults["certificates"] = "/var/lib/nodrix-agent/certificates"
	}
	for key, value := range defaults {
		if _, ok := fields[key]; !ok {
			put(key, value)
		}
	}
	// Only this ordinary installation identity and transport selection are
	// regenerated. Preserve other selected settings, including alternates.
	put("node", "pending-node")
	put("epoch", cfg.Epoch)
	put("controller_url", p.ControllerURL)
	put("tls", tlsFiles{CA: p.ServerCA, ServerName: p.ServerName})
	delete(fields, "join_file")
	rawTemplate, err := json.MarshalIndent(fields, "", "  ")
	if err != nil {
		return out, err
	}
	identity := native.DefaultAgentIdentityDirectory
	if _, err = validateConfigurationPreparation(deployment.AgentRole, "identity-template", rawTemplate, identity); err != nil {
		return out, err
	}
	unit, err := native.DefaultAgentBootstrapTemplate()
	if err != nil {
		return out, err
	}
	out.Catalog = filepath.Join(p.Directory, "catalog")
	out.Profiles = filepath.Join(p.Directory, "profiles")
	out.ProfileID = "default"
	profile := localOnboardingProfile{Version: p.Version, BinarySource: obs.Disk.ResolvedPath, BinaryIdentity: p.BinaryIdentity,
		ConfigTemplate: filepath.Join(p.Directory, "agent-template.json"), UnitSource: filepath.Join(p.Directory, "agent.service"),
		UnitPath: "/etc/systemd/system/nodrix-agent.service", Store: "/usr/local/libexec/nodrix", RemoteParent: "/root", IdentityDirectory: identity,
		Binding:           deployment.SystemdBinding{Role: deployment.AgentRole, Unit: "nodrix-agent.service", Config: filepath.Join(identity, nodeIdentityConfig), UID: 0, GID: 0},
		IssuerCertificate: p.IssuerCertificate, IssuerKey: p.IssuerKey}
	profileRaw, err := json.MarshalIndent(profile, "", "  ")
	if err != nil {
		return out, err
	}
	members := map[string][]byte{"agent-template.json": rawTemplate, "agent.service": unit, "profiles/default.json": profileRaw}
	_, statErr := os.Lstat(p.Directory)
	if errors.Is(statErr, os.ErrNotExist) {
		_, err = privatefs.Publish(ctx, p.Directory, "deployment.onboarding.setup", ".nodrix-onboarding-setup-", func(root *os.Root, _ string) error {
			for _, dir := range []string{"profiles", "catalog"} {
				if e := root.Mkdir(dir, 0700); e != nil {
					return e
				}
			}
			for name, raw := range members {
				if e := identityWrite(root, name, raw); e != nil {
					return e
				}
			}
			return errors.Join(privatefs.SyncDirectory(root, "profiles"), privatefs.SyncDirectory(root, "catalog"))
		})
		if err != nil && !errors.Is(err, os.ErrExist) {
			return out, err
		}
		out.Reused = errors.Is(err, os.ErrExist)
	} else if statErr != nil {
		return out, statErr
	} else {
		out.Reused = true
	}
	// Reconcile an exact retry. The live catalog may already contain valid
	// selections; never clear it, overwrite an edited profile or regenerate
	// a key. Explicit alternative profiles can coexist with this default.
	for _, dir := range []string{p.Directory, out.Profiles, out.Catalog} {
		if err = panelPrivateDir(dir, false); err != nil {
			return out, err
		}
		if err = deployment.TrustedInstallDirectory(dir); err != nil {
			return out, err
		}
	}
	for name, raw := range members {
		old, e := readIdentityPrivate(filepath.Join(p.Directory, name))
		if e != nil {
			return out, e
		}
		if !bytes.Equal(old, raw) {
			return out, onboardingError("setup", "existing installation profile differs; preserve it and select an explicit new profile or configuration")
		}
	}
	g := backupGeneration{config: cfg}
	g.material.ClientCA = clientCA
	resolved, err := resolveOnboardingProfile(out.Profiles, out.ProfileID, g)
	if err != nil {
		return out, err
	}
	out.Revision, out.IssuerSHA256 = resolved.Revision, resolved.IssuerSHA256
	if p.IssuerCertificate != "" && out.IssuerSHA256 == "" {
		return out, onboardingError("setup", "selected dedicated issuer is unavailable")
	}
	return out, nil
}

// Consume the same local preparation from panel setup/configuration. The
// plan is an explicit local administrator selection, not a browser input.
// Existing saved credential selections remain independent.
func preparePanelOnboarding(ctx context.Context, cfg *panelConfig, path string) error {
	var p localControllerOnboardingPlan
	if err := readSelectedConfig(path, &p); err != nil {
		return err
	}
	if p.Directory == "" {
		p.Directory = filepath.Join(cfg.State, "onboarding")
	}
	prepared, err := prepareControllerOnboarding(ctx, p)
	if err != nil {
		return err
	}
	cfg.SSHOnboardingCatalog, cfg.SSHOnboardingProfiles = prepared.Catalog, prepared.Profiles
	return nil
}
