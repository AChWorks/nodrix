package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/AChWorks/nodrix/internal/artifact"
	"github.com/AChWorks/nodrix/internal/deployment"
	"github.com/AChWorks/nodrix/internal/protocol"
	native "github.com/AChWorks/nodrix/packaging/systemd"
)

// A reusable installation profile is local administrator-owned deployment
// material. The owner panel selects its revision and ordinary Node/SSH
// inputs; it cannot select an arbitrary executable, path, unit or issuer.
type localOnboardingProfile struct {
	Version           string                    `json:"version"`
	BinarySource      string                    `json:"binary_source"`
	BinaryIdentity    artifact.Identity         `json:"binary_identity"`
	BinaryArch        string                    `json:"binary_arch,omitempty"` // optional exact release target metadata
	ConfigTemplate    string                    `json:"config_template"`
	UnitSource        string                    `json:"unit_source"`
	UnitPath          string                    `json:"unit_path"`
	Store             string                    `json:"store"`
	RemoteParent      string                    `json:"remote_parent"`
	IdentityDirectory string                    `json:"identity_directory"`
	Binding           deployment.SystemdBinding `json:"binding"`
	IssuerCertificate string                    `json:"issuer_certificate,omitempty"`
	IssuerKey         string                    `json:"issuer_key,omitempty"`
	EnableOnBoot      *bool                     `json:"enable_on_boot,omitempty"`
}

type resolvedOnboardingProfile struct {
	Profile                            localOnboardingProfile
	Revision, Epoch, IssuerSHA256      string
	Template, Unit, ServerCA, ClientCA []byte
}

func resolveOnboardingProfile(catalog, id string, g backupGeneration) (out resolvedOnboardingProfile, err error) {
	if !filepath.IsAbs(catalog) || !protocol.ValidID(id) {
		return out, onboardingError("profile", "select an existing local installation profile")
	}
	if err = panelPrivateDir(catalog, false); err != nil {
		return
	}
	raw, err := readConfigBytes(filepath.Join(catalog, id+".json"))
	if err != nil {
		return
	}
	if err = decodeConfig(bytes.NewReader(raw), &out.Profile); err != nil {
		return
	}
	p := out.Profile
	if p.Version == "" || !exactArtifact(p.BinaryIdentity) || !protocol.ValidID(g.config.Epoch) {
		return out, onboardingError("profile", "select verified release bytes and an active Controller epoch")
	}
	for _, loc := range []string{p.BinarySource, p.ConfigTemplate, p.UnitSource, p.UnitPath, p.Store, p.RemoteParent, p.IdentityDirectory} {
		if !filepath.IsAbs(loc) || filepath.Clean(loc) != loc {
			return out, onboardingError("profile", "select absolute resolved native and local source paths")
		}
	}
	if !identityDirectory(p.IdentityDirectory) {
		return out, onboardingError("profile", "select a new protected Node identity directory")
	}
	if p.Binding.Config != "" && p.Binding.Config != filepath.Join(p.IdentityDirectory, nodeIdentityConfig) {
		return out, onboardingError("profile", "selected native binding differs from the Node-local configuration")
	}
	out.Template, err = readConfigBytes(p.ConfigTemplate)
	if err != nil {
		return
	}
	var template agentConfig
	if err = decodeConfig(bytes.NewReader(out.Template), &template); err != nil {
		return
	}
	out.ServerCA, err = readConfigBytes(template.TLS.CA)
	if err != nil {
		return
	}
	out.ServerCA, err = identityPublicTrust(out.ServerCA)
	if err != nil {
		return
	}
	// Use captured running Controller trust, not a second independent
	// config file, a server signing key, or a CA provided by the browser.
	out.ClientCA, err = identityPublicTrust(g.material.ClientCA)
	if err != nil {
		return
	}
	out.Unit, err = readConfigBytes(p.UnitSource)
	if err != nil {
		return
	}
	if len(out.Unit) == 0 {
		return out, onboardingError("profile", "select an existing native unit fragment")
	}
	// An unavailable optional issuer does not block manual issuance.
	// Only a complete explicitly selected public issuer can be offered.
	if filepath.IsAbs(p.IssuerCertificate) && filepath.IsAbs(p.IssuerKey) {
		if rawIssuer, e := readConfigBytes(p.IssuerCertificate); e == nil {
			if _, _, canonical, e := identityCertificateChain(rawIssuer); e == nil {
				out.IssuerSHA256 = protocol.Digest(canonical)
			}
		}
	}
	out.Epoch = g.config.Epoch
	// Referenced source content and captured client trust participate in
	// the selection, not merely the mutable profile file name.
	manifest, err := json.Marshal([]string{protocol.Digest(raw), protocol.Digest(out.Template), protocol.Digest(out.Unit),
		protocol.Digest(out.ServerCA), protocol.Digest(out.ClientCA), out.Epoch, out.IssuerSHA256})
	if err != nil {
		return out, err
	}
	out.Revision = protocol.Digest(manifest)
	return out, nil
}

type onboardingProfileInput struct {
	Operation, Node, RegistrationExpiresAt, CertificateNotAfter string
	UseIssuer                                                   bool
	Target                                                      deployment.SSHPeer
	Jump                                                        *deployment.SSHPeer
}

type sshOnboardingIssuer struct {
	Certificate string `json:"certificate"`
	Key         string `json:"key"`
	SHA256      string `json:"sha256"`
	NotAfter    string `json:"not_after"`
}

type sshOnboardingIdentitySelection struct {
	Directory string               `json:"directory"`
	Issuer    *sshOnboardingIssuer `json:"issuer,omitempty"`
}

const (
	identityPrepareMember  = "identity-prepare.json"
	identityTemplateMember = "identity-template.json"
	identityServerMember   = "identity-server-ca.pem"
	identityClientMember   = "identity-client-ca.pem"
)

func pathsOverlap(a, b string) bool {
	inside := func(parent, child string) bool {
		rel, err := filepath.Rel(parent, child)
		return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
	}
	return inside(a, b) || inside(b, a)
}

// Compile the existing install/enrollment bundle and the Node-local identity
// preparation into a single exact bootstrap stage. The generated config is
// deterministic, so its byte identity can be selected BEFORE any SSH effect.
// No private key, join secret, or issuer key is a member of either stage.
func compileOnboardingProfile(ctx context.Context, p resolvedOnboardingProfile, in onboardingProfileInput, stage string) (selected sshOnboardingSelection, sources map[string]string, cleanup func() error, err error) {
	if !protocol.ValidID(in.Operation) || !protocol.ValidID(in.Node) || !protocol.ValidID(p.Epoch) {
		return selected, nil, nil, onboardingError("profile", "select a valid Node and operation")
	}
	if _, err = protocol.ParseRegistrationExpiry(in.RegistrationExpiresAt); err != nil {
		return selected, nil, nil, onboardingError("profile", "select an optional ordinary registration expiry in RFC3339 format")
	}
	profile := p.Profile
	// Existing custom units keep their selected lifecycle unless the owner
	// requests boot enablement. The shipped ordinary unit enables by default,
	// including profiles created before the option existed.
	enableOnBoot := false
	if profile.EnableOnBoot != nil {
		enableOnBoot = *profile.EnableOnBoot
	} else {
		ordinary, e := native.DefaultAgentBootstrapTemplate()
		if e != nil {
			return selected, nil, nil, e
		}
		enableOnBoot = bytes.Equal(p.Unit, ordinary)
	}
	remote := filepath.Join(profile.RemoteParent, "nodrix-onboarding-"+in.Operation)
	if pathsOverlap(remote, profile.IdentityDirectory) || pathsOverlap(remote+"-identity-response", profile.IdentityDirectory) {
		return selected, nil, nil, onboardingError("profile", "select disjoint native identity and bootstrap directories")
	}
	identity := &sshOnboardingIdentitySelection{Directory: profile.IdentityDirectory}
	if in.UseIssuer {
		if !protocol.ValidDigest(p.IssuerSHA256) {
			return selected, nil, nil, onboardingError("profile", "dedicated issuer is unavailable; select manual/external issuance")
		}
		expiry, e := time.Parse(time.RFC3339, in.CertificateNotAfter)
		if e != nil || !expiry.After(time.Now()) {
			return selected, nil, nil, onboardingError("profile", "select a future dedicated client certificate expiry in RFC3339 format")
		}
		identity.Issuer = &sshOnboardingIssuer{Certificate: profile.IssuerCertificate, Key: profile.IssuerKey, SHA256: p.IssuerSHA256, NotAfter: expiry.UTC().Truncate(time.Second).Format(time.RFC3339)}
	}
	templateRaw, err := renderOnboardingProfileTemplate(p, in.Node, filepath.Join(remote, identityServerMember))
	if err != nil {
		return
	}
	configRaw, _, err := renderNodeIdentityConfig(templateRaw, profile.IdentityDirectory)
	if err != nil {
		return
	}
	prepareRaw, err := json.Marshal(localNodeIdentityPlan{Directory: profile.IdentityDirectory, ConfigTemplate: filepath.Join(remote, identityTemplateMember), ClientCA: filepath.Join(remote, identityClientMember), ExpectedUID: &profile.Binding.UID})
	if err != nil {
		return
	}
	tmp, err := os.MkdirTemp("", "nodrix-onboarding-profile-")
	if err != nil {
		return
	}
	var bundleCleanup func() error
	cleanup = func() error {
		var e error
		if bundleCleanup != nil {
			e = bundleCleanup()
		}
		return errors.Join(e, os.RemoveAll(tmp))
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, cleanup())
		}
	}()
	write := func(name string, raw []byte) (string, error) {
		file := filepath.Join(tmp, name)
		return file, os.WriteFile(file, raw, 0600)
	}
	conf, err := write("agent.json", configRaw)
	if err != nil {
		return
	}
	unit, err := write("unit.source", p.Unit)
	if err != nil {
		return
	}
	binding := profile.Binding
	binding.Config = filepath.Join(profile.IdentityDirectory, nodeIdentityConfig)
	selected, sources, bundleCleanup, err = compileLocalOnboardingBundle(ctx, localOnboardingBundle{
		LocalStage: stage, RemoteDirectory: remote, Version: profile.Version, BinarySource: profile.BinarySource, BinaryIdentity: profile.BinaryIdentity,
		ConfigurationSource: conf, UnitSource: unit, UnitPath: profile.UnitPath, Store: profile.Store, Operation: in.Operation, Binding: binding,
		RegistrationExpiresAt: in.RegistrationExpiresAt, TargetPeer: in.Target, JumpPeer: in.Jump, EnableOnBoot: enableOnBoot,
	})
	if err != nil {
		return
	}
	selected.Identity = identity
	for _, member := range []struct {
		name string
		raw  []byte
	}{
		{identityPrepareMember, prepareRaw}, {identityTemplateMember, templateRaw}, {identityServerMember, p.ServerCA}, {identityClientMember, p.ClientCA},
	} {
		source, e := write(member.name, member.raw)
		if e != nil {
			err = e
			return
		}
		sources[member.name] = source
		selected.RemoteStage.Selection.Members = append(selected.RemoteStage.Selection.Members, deployment.Member{Name: member.name, Identity: bundleIdentity(member.raw)})
	}
	err = selected.RemoteStage.Validate()
	return
}

// Use the same Node-specific template in SSH and independent installation.
func renderOnboardingProfileTemplate(p resolvedOnboardingProfile, node, serverCA string) (raw []byte, err error) {
	if !protocol.ValidID(node) || !protocol.ValidID(p.Epoch) {
		return nil, onboardingError("profile", "select a valid Node and epoch")
	}
	var cfg agentConfig
	if err = decodeConfig(bytes.NewReader(p.Template), &cfg); err != nil {
		return
	}
	var fields map[string]json.RawMessage
	if err = json.Unmarshal(p.Template, &fields); err != nil {
		return
	}
	// Source template can be shared by all hosts. Its node, epoch and
	// generated identity paths are selection-specific; other runtime
	// settings (including engine paths) remain administrator-owned.
	fields["node"], _ = json.Marshal(node)
	fields["epoch"], _ = json.Marshal(p.Epoch)
	cfg.TLS.CA, cfg.TLS.Cert, cfg.TLS.Key = serverCA, "", ""
	fields["tls"], _ = json.Marshal(cfg.TLS)
	delete(fields, "join_file")
	return json.Marshal(fields)
}
