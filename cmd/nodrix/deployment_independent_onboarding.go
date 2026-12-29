package main

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"path/filepath"
	"time"

	"github.com/AChWorks/nodrix/internal/artifact"
	"github.com/AChWorks/nodrix/internal/deployment"
	"github.com/AChWorks/nodrix/internal/protocol"
	native "github.com/AChWorks/nodrix/packaging/systemd"
)

// Both the command and offline paths carry this same owner-selected public
// trust and Agent configuration. Never include a Controller or Node key,
// join secret, SSH credential, signing-key path or Controller configuration.
type independentNodeProfile struct {
	ID                    string            `json:"id"`
	Directory             string            `json:"directory"`
	Version               string            `json:"version"`
	Artifact              artifact.Identity `json:"artifact"`
	Configuration         artifact.Identity `json:"configuration"`
	Template              json.RawMessage   `json:"template"`
	ServerCA              []byte            `json:"server_ca"`
	ClientCA              []byte            `json:"client_ca"`
	RegistrationExpiresAt string            `json:"registration_expires_at"`
}

type independentNodeResponse struct {
	ID            string                    `json:"id"`
	Directory     string                    `json:"directory"`
	Version       string                    `json:"version"`
	Artifact      artifact.Identity         `json:"artifact"`
	RequestSHA256 string                    `json:"request_sha256"`
	Certificate   string                    `json:"certificate"`
	Registration  protocol.NodeRegistration `json:"registration"`
}

// The local selected release identity owns launcher naming. The Controller's
// process architecture says nothing about the destination Agent. Observe
// only the exact selected bytes and the existing fixed ELF identification;
// custom profiles can also retain their independently selected target metadata
// when the executable is not locally available. Native install/identity
// admission still verifies the actual selected executable.
func independentLauncherArch(ctx context.Context, p localOnboardingProfile) (string, error) {
	if p.BinaryArch != "" && !protocol.ValidID(p.BinaryArch) {
		return "", onboardingError("profile", "invalid selected Agent release target metadata")
	}
	observed, err := deployment.Observe(ctx, p.BinarySource, nil)
	if err != nil {
		return "", err
	}
	var arch string
	if observed.Disk.State == "observed" && observed.Disk.File != nil && observed.Disk.File.Identity == p.BinaryIdentity && observed.Disk.File.ELFClass == "ELFCLASS64" {
		switch observed.Disk.File.ELFMachine {
		case "EM_X86_64":
			arch = "amd64"
		case "EM_AARCH64":
			arch = "arm64"
		}
	}
	if arch != "" {
		if p.BinaryArch != "" && p.BinaryArch != arch {
			return "", onboardingError("profile", "selected Agent release target metadata differs from observed exact executable")
		}
		return arch, nil
	}
	// The shipped public launcher inventory is not a platform cap.
	// An independently selected custom release may name another target.
	// Do not invent a target for missing, foreign or unrecognized bytes.
	return p.BinaryArch, nil
}

// Ordinary independent setup uses the same shipped native unit and
// identity layout as setup agent. Custom local installation plans remain
// available through the existing manual and SSH paths.
func independentProfileFor(p resolvedOnboardingProfile, id, node, expiry string) (out independentNodeProfile, err error) {
	directory := p.Profile.IdentityDirectory
	unit, err := native.AgentBootstrapTemplate(filepath.Join(directory, nodeIdentityConfig))
	if err != nil {
		return out, err
	}
	if !bytes.Equal(unit, p.Unit) || !identityDirectory(directory) || p.Profile.Binding.UID != 0 || p.Profile.Binding.GID != 0 ||
		p.Profile.UnitPath != "/etc/systemd/system/nodrix-agent.service" || p.Profile.Store != "/usr/local/libexec/nodrix" ||
		(p.Profile.EnableOnBoot != nil && !*p.Profile.EnableOnBoot) {
		return out, onboardingError("profile", "select an ordinary native Agent profile; custom installation plans remain available through SSH or manual installation")
	}
	template, err := renderOnboardingProfileTemplate(p, node, filepath.Join(directory, nodeIdentityServerCA))
	if err != nil {
		return out, err
	}
	config, _, err := renderNodeIdentityConfig(template, directory)
	if err != nil {
		return out, err
	}
	out = independentNodeProfile{
		ID: id, Directory: directory, Version: p.Profile.Version, Artifact: p.Profile.BinaryIdentity,
		Configuration: bundleIdentity(config), Template: template, ServerCA: p.ServerCA,
		ClientCA: p.ClientCA, RegistrationExpiresAt: expiry,
	}
	_, _, err = out.validate(directory)
	return
}

func (p independentNodeProfile) validate(directory string) ([]byte, agentConfig, error) {
	var cfg agentConfig
	if !protocol.ValidID(p.ID) || p.Directory != directory || !identityDirectory(directory) || p.Version == "" || !exactArtifact(p.Artifact) || !exactArtifact(p.Configuration) {
		return nil, cfg, onboardingError("profile", "invalid selected independent Agent profile")
	}
	if _, err := protocol.ParseRegistrationExpiry(p.RegistrationExpiresAt); err != nil {
		return nil, cfg, onboardingError("profile", "select the ordinary registration expiry")
	}
	for _, ca := range [][]byte{p.ServerCA, p.ClientCA} {
		canonical, err := identityPublicTrust(ca)
		if err != nil || !bytes.Equal(canonical, ca) {
			return nil, cfg, onboardingError("profile", "selected profile must contain canonical public trust")
		}
	}
	raw, cfg, err := renderNodeIdentityConfig(p.Template, directory)
	if err != nil {
		return nil, cfg, err
	}
	if bundleIdentity(raw) != p.Configuration {
		return nil, cfg, onboardingError("profile", "selected profile configuration differs from its exact identity")
	}
	if _, err = agentRegistry(cfg); err != nil {
		return nil, cfg, err
	}
	return raw, cfg, nil
}

func (p independentNodeProfile) prepare(ctx context.Context, directory, version string, id artifact.Identity) (localNodeIdentityResult, error) {
	if p.Version != version || p.Artifact != id {
		return localNodeIdentityResult{}, onboardingError("profile", "selected profile requires the exact verified Agent artifact")
	}
	raw, cfg, err := p.validate(directory)
	if err != nil {
		return localNodeIdentityResult{}, err
	}
	return prepareSelectedNodeIdentity(ctx, directory, raw, p.ServerCA, p.ClientCA, cfg)
}

// Share the SSH request validation with independent exchange: a signed
// CSR is not itself authority to choose another node, epoch or config.
func selectedIdentityRequest(r localNodeIdentityResult, node, epoch string, configuration artifact.Identity, serverSHA, clientSHA string) ([]byte, *x509.CertificateRequest, error) {
	raw, err := json.Marshal(r.Request)
	if err != nil {
		return nil, nil, err
	}
	if protocol.Digest(raw) != r.RequestSHA256 || r.Request.Node != node ||
		r.Request.Epoch != epoch || r.Request.Configuration != configuration ||
		r.Request.ServerCASHA256 != serverSHA || r.Request.ClientCASHA256 != clientSHA {
		return nil, nil, onboardingError("identity", "public Node request differs from the exact selected configuration, epoch or trust")
	}
	_, csr, err := decodeNodeIdentityRequest(raw)
	return raw, csr, err
}

func (p independentNodeProfile) request(r localNodeIdentityResult) ([]byte, *x509.CertificateRequest, error) {
	_, cfg, err := p.validate(p.Directory)
	if err != nil {
		return nil, nil, err
	}
	return selectedIdentityRequest(r, cfg.Node, cfg.Epoch, p.Configuration, protocol.Digest(p.ServerCA), protocol.Digest(p.ClientCA))
}

func independentResponseRegistration(r localNodeIdentityResult, certificate []byte, expiry string) (protocol.NodeRegistration, error) {
	_, leaf, canonical, err := identityCertificateChain(certificate)
	if err != nil {
		return protocol.NodeRegistration{}, err
	}
	if !bytes.Equal(canonical, certificate) {
		return protocol.NodeRegistration{}, onboardingError("identity", "select the canonical public certificate response")
	}
	return protocol.NodeRegistration{Node: r.Request.Node, CertificateSHA256: protocol.Digest(leaf.Raw),
		JoinSHA256: r.Request.JoinSHA256, ExpiresAt: expiry}, nil
}

func (p independentNodeResponse) finish(ctx context.Context, directory string) (localNodeFinalizeResult, error) {
	node, err := readLocalNodeIdentity(directory)
	if err != nil {
		return localNodeFinalizeResult{}, err
	}
	if !protocol.ValidID(p.ID) || p.Directory != directory || p.RequestSHA256 != node.result.RequestSHA256 {
		return localNodeFinalizeResult{}, onboardingError("identity", "response differs from retained Node request")
	}
	raw := []byte(p.Certificate)
	reg, err := independentResponseRegistration(node.result, raw, p.Registration.ExpiresAt)
	if err != nil {
		return localNodeFinalizeResult{}, err
	}
	if reg != p.Registration {
		return localNodeFinalizeResult{}, onboardingError("identity", "response registration differs from retained Node identity")
	}
	result, err := finalizeSelectedNodeIdentity(ctx, directory, p.Registration.ExpiresAt, node, raw)
	if err != nil {
		return result, err
	}
	if result.Registration != reg {
		return result, onboardingError("identity", "finalized registration differs from selected response")
	}
	return result, nil
}

// Use the existing dedicated issuer and ordinary immutable registration,
// not a new CA, a remote execution grant or a second registration manager.
// issueSelectedNodeClient retains the exact request before returning any
// certificate; a lost reply can only reconcile that same public request.
func issueIndependentNode(ctx context.Context, p independentNodeProfile, issuer sshOnboardingIssuer, g backupGeneration, directory string, r localNodeIdentityResult, admit func(context.Context, protocol.NodeRegistration) error) (out independentNodeResponse, err error) {
	raw, csr, err := p.request(r)
	if err != nil {
		return out, err
	}
	trust, err := identityPublicTrust(g.material.ClientCA)
	if err != nil || !bytes.Equal(trust, p.ClientCA) || g.config.Epoch != r.Request.Epoch {
		return out, onboardingError("identity", "running Controller epoch or client trust differs from selected profile")
	}
	expiry, err := protocol.ParseRegistrationExpiry(p.RegistrationExpiresAt)
	if err != nil || expiry.ExpiredAt(time.Now()) {
		return out, onboardingError("identity", "selected registration has expired")
	}
	if !protocol.ValidDigest(issuer.SHA256) {
		return out, onboardingError("identity", "select the configured dedicated issuer")
	}
	result, err := issueSelectedNodeClient(ctx, localClientIssuePlan{
		Directory: directory, IssuerCertificate: issuer.Certificate, IssuerKey: issuer.Key,
		IssuerSHA256: issuer.SHA256, RequestSHA256: r.RequestSHA256, NotAfter: issuer.NotAfter,
	}, raw, g.config, g.material.ClientCA, g.material.Certificate)
	if err != nil {
		return out, err
	}
	certificate, err := readIdentityPrivate(filepath.Join(directory, nodeIdentityCert))
	if err != nil {
		return out, err
	}
	reg, err := independentResponseRegistration(r, certificate, p.RegistrationExpiresAt)
	if err != nil {
		return out, err
	}
	chain, leaf, _, err := identityCertificateChain(certificate)
	if err != nil {
		return out, err
	}
	roots, err := identityRoots(p.ClientCA)
	if err != nil {
		return out, err
	}
	if err = validateIdentityClient(chain, leaf, csr, roots, time.Now()); err != nil {
		return out, err
	}
	if result.RequestSHA256 != r.RequestSHA256 || result.CertificateSHA256 != reg.CertificateSHA256 || result.NotAfter != issuer.NotAfter {
		return out, onboardingError("identity", "dedicated issuance receipt differs from selected request")
	}
	if err = admit(ctx, reg); err != nil {
		return out, err
	}
	return independentNodeResponse{ID: p.ID, Directory: p.Directory, Version: p.Version, Artifact: p.Artifact, RequestSHA256: r.RequestSHA256, Certificate: string(certificate), Registration: reg}, nil
}

func independentDocumentReadFailure(err error) error {
	if errors.Is(err, errUnexpectedConfigOwner) {
		return identityFailure("document", "configuration", "onboarding document belongs to another account. Verify the source and transfer it as the installing user or root", err)
	}
	return identityFailure("document", "configuration", "cannot open onboarding document. Check the path, file type and permissions", err)
}

func readIndependentDocument(path string, result any) error {
	if !filepath.IsAbs(path) {
		return errors.New("select an absolute local onboarding document path")
	}
	f, err := openConfig(path)
	if err != nil {
		return independentDocumentReadFailure(err)
	}
	defer f.Close()
	return decodeConfig(f, result)
}

// withManagementDial selects the runtime route independently of enrollment.
// Preserve all other selected template fields and bind the new exact
// configuration before CSR preparation and admission.
func (p independentNodeProfile) withManagementDial(address string) (independentNodeProfile, error) {
	if address == "" {
		return p, nil
	}
	if err := protocol.ValidateManagementAddress(address); err != nil {
		return p, onboardingError("profile", err.Error())
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(p.Template, &fields); err != nil {
		return p, err
	}
	fields["controller_dial_address"], _ = json.Marshal(address)
	var err error
	p.Template, err = json.Marshal(fields)
	if err != nil {
		return p, err
	}
	config, _, err := renderNodeIdentityConfig(p.Template, p.Directory)
	if err != nil {
		return p, err
	}
	p.Configuration = bundleIdentity(config)
	_, _, err = p.validate(p.Directory)
	return p, err
}
