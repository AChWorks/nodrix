package main

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"

	"github.com/AChWorks/nodrix/internal/deployment"
	"github.com/AChWorks/nodrix/internal/protocol"
)

type sshOnboardingIdentity struct {
	directory, serverSHA, clientSHA string
	clientCA                        []byte
	issuer                          *sshOnboardingIssuer
}

// The automatic path composes the same exact native installation and
// enrollment plans with a deterministic config and public trust. Never
// accept a second unbound remote identity plan from the panel.
func (o sshOnboarding) inspectIdentitySelection() (out sshOnboardingIdentity, err error) {
	i := o.selected.Identity
	stage := o.selected.RemoteStage
	if i == nil || !identityDirectory(i.Directory) ||
		pathsOverlap(i.Directory, stage.Directory) || pathsOverlap(i.Directory, stage.Directory+"-identity-response") ||
		o.install.Activation.Binding.Config != filepath.Join(i.Directory, nodeIdentityConfig) {
		return out, onboardingError("identity", "selected Node identity directory differs from the exact native binding")
	}
	if i.Issuer != nil {
		s := *i.Issuer
		if !filepath.IsAbs(s.Certificate) || !filepath.IsAbs(s.Key) || !protocol.ValidDigest(s.SHA256) {
			return out, onboardingError("identity", "select an explicitly configured dedicated issuer")
		}
		if _, err = time.Parse(time.RFC3339, s.NotAfter); err != nil {
			return out, onboardingError("identity", "select the dedicated certificate expiry")
		}
		out.issuer = &s
	}
	read := func(name string) ([]byte, error) {
		return readOnboardingMember(o.selected.LocalStage, stage.Selection.Members, name)
	}
	raw, err := read(identityPrepareMember)
	if err != nil {
		return out, err
	}
	var plan localNodeIdentityPlan
	if err = decodeConfig(bytes.NewReader(raw), &plan); err != nil {
		return
	}
	if plan.Directory != i.Directory || plan.ConfigTemplate != filepath.Join(stage.Directory, identityTemplateMember) ||
		plan.ClientCA != filepath.Join(stage.Directory, identityClientMember) ||
		plan.ExpectedUID == nil || *plan.ExpectedUID != o.install.Activation.Binding.UID {
		return out, onboardingError("identity", "identity plan differs from selected native account or stage")
	}
	template, err := read(identityTemplateMember)
	if err != nil {
		return out, err
	}
	var cfg agentConfig
	if err = decodeConfig(bytes.NewReader(template), &cfg); err != nil {
		return
	}
	if cfg.TLS.CA != filepath.Join(stage.Directory, identityServerMember) {
		return out, onboardingError("identity", "identity template differs from selected public server trust")
	}
	config, cfg, err := renderNodeIdentityConfig(template, i.Directory)
	if err != nil {
		return out, err
	}
	if cfg.Node != o.selected.Node || cfg.Epoch != o.selected.ControllerEpoch || bundleIdentity(config) != o.install.ExpectedConfiguration {
		return out, onboardingError("identity", "generated configuration differs from selected install/enrollment")
	}
	server, err := read(identityServerMember)
	if err != nil {
		return out, err
	}
	client, err := read(identityClientMember)
	if err != nil {
		return out, err
	}
	for _, raw := range [][]byte{server, client} {
		public, e := identityPublicTrust(raw)
		if e != nil || !bytes.Equal(public, raw) {
			return out, onboardingError("identity", "selected stage must contain only canonical public trust")
		}
	}
	out.directory, out.serverSHA, out.clientSHA, out.clientCA = i.Directory, protocol.Digest(server), protocol.Digest(client), client
	return
}

func (o sshOnboarding) identityRuntime(g backupGeneration) error {
	if o.identity == nil {
		return onboardingError("identity", "select automatic Node identity preparation")
	}
	public, err := identityPublicTrust(g.material.ClientCA)
	if err != nil {
		return err
	}
	if g.config.Epoch != o.selected.ControllerEpoch || protocol.Digest(public) != o.identity.clientSHA {
		return onboardingError("identity", "running Controller epoch or client trust differs from the selected identity; reconcile the original selection")
	}
	return nil
}

// Re-encode the exact public request in its native canonical encoding.
// Do not trust a remote digest or a CSR subject alone as admission.
func (o sshOnboarding) identityRequest(r localNodeIdentityResult) (raw []byte, csr *x509.CertificateRequest, err error) {
	if o.identity == nil {
		return nil, nil, onboardingError("identity", "select generated identity")
	}
	raw, err = json.Marshal(r.Request)
	if err != nil {
		return
	}
	if protocol.Digest(raw) != r.RequestSHA256 || r.Request.Node != o.selected.Node ||
		r.Request.Epoch != o.selected.ControllerEpoch || r.Request.Configuration != o.install.ExpectedConfiguration ||
		r.Request.ServerCASHA256 != o.identity.serverSHA || r.Request.ClientCASHA256 != o.identity.clientSHA {
		return nil, nil, onboardingError("identity", "public Node request differs from the exact selected configuration, epoch or trust")
	}
	_, csr, err = decodeNodeIdentityRequest(raw)
	return
}

func (o sshOnboarding) prepareIdentity(ctx context.Context, access deployment.SSHAccess) (out localNodeIdentityResult, err error) {
	if o.identity == nil {
		return out, onboardingError("identity", "select generated identity")
	}
	stage, err := o.stage(ctx, access)
	if err != nil {
		return out, err
	}
	if !stage.Verified {
		return out, onboardingError("stage", "exact remote stage is not verified")
	}
	if err = o.lifecycle(ctx, access, identityPrepareMember, deployment.SSHNodeIdentityPrepare, &out); err != nil {
		return
	}
	_, _, err = o.identityRequest(out)
	return
}

// Validate a public response against the retained request. Historical
// receipts still identify the exact bytes after certificate expiration;
// only a new selection/finalization tests current validity.
func (o sshOnboarding) identityCertificate(r localNodeIdentityResult, raw []byte, current bool) (canonical []byte, digest string, err error) {
	_, csr, err := o.identityRequest(r)
	if err != nil {
		return nil, "", err
	}
	chain, leaf, canonical, err := identityCertificateChain(raw)
	if err != nil {
		return nil, "", err
	}
	equal, e := sameIdentityPublicKey(leaf.PublicKey, csr.PublicKey)
	if e != nil || !equal || leaf.IsCA {
		return nil, "", onboardingError("identity", "public certificate does not match the retained Node key")
	}
	if current {
		roots, e := identityRoots(o.identity.clientCA)
		if e != nil {
			return nil, "", e
		}
		if e = validateIdentityClient(chain, leaf, csr, roots, time.Now()); e != nil {
			return nil, "", e
		}
	}
	return canonical, protocol.Digest(leaf.Raw), nil
}

func (o sshOnboarding) validateIdentityReceipt(request localNodeIdentityResult, certificate string, result localNodeFinalizeResult) error {
	canonical, digest, err := o.identityCertificate(request, []byte(certificate), false)
	if err != nil {
		return err
	}
	if string(canonical) != certificate || result.RequestSHA256 != request.RequestSHA256 ||
		result.Configuration != o.install.ExpectedConfiguration ||
		result.Registration.JoinSHA256 != request.Request.JoinSHA256 ||
		result.Registration.CertificateSHA256 != digest {
		return onboardingError("identity", "finalized Node receipt differs from the retained public request or certificate response")
	}
	return o.validateRegistration(result.Registration)
}

func (o sshOnboarding) issueIdentity(ctx context.Context, g backupGeneration, dir string, r localNodeIdentityResult) ([]byte, error) {
	if err := o.identityRuntime(g); err != nil {
		return nil, err
	}
	s := o.identity.issuer
	if s == nil {
		return nil, onboardingError("identity", "select the external public certificate response")
	}
	raw, _, err := o.identityRequest(r)
	if err != nil {
		return nil, err
	}
	destination := filepath.Join(dir, "issued-client")
	result, err := issueSelectedNodeClient(ctx, localClientIssuePlan{Directory: destination, IssuerCertificate: s.Certificate, IssuerKey: s.Key, IssuerSHA256: s.SHA256, RequestSHA256: r.RequestSHA256, NotAfter: s.NotAfter}, raw, g.config, g.material.ClientCA, g.material.Certificate)
	if err != nil {
		return nil, err
	}
	certificate, err := readIdentityPrivate(filepath.Join(destination, nodeIdentityCert))
	if err != nil {
		return nil, err
	}
	canonical, digest, err := o.identityCertificate(r, certificate, true)
	if err != nil {
		return nil, err
	}
	if result.RequestSHA256 != r.RequestSHA256 || result.CertificateSHA256 != digest || result.NotAfter != s.NotAfter {
		return nil, onboardingError("identity", "dedicated issuance receipt differs from the retained selection")
	}
	return canonical, nil
}

// A separate exact public-response stage leaves the original stage
// immutable and reuses the original verified executable. A lost result
// can only reconcile the same request, response and native receipt.
func (o sshOnboarding) stageIdentityResponse(ctx context.Context, local string, request localNodeIdentityResult, certificate string) (response deployment.SSHStageSelection, err error) {
	canonical, _, err := o.identityCertificate(request, []byte(certificate), true)
	if err != nil {
		return
	}
	if string(canonical) != certificate {
		return response, onboardingError("identity", "select the exact retained canonical certificate")
	}
	remote := o.selected.RemoteStage.Directory + "-identity-response"

	raw, err := json.Marshal(localNodeFinalizePlan{Directory: o.identity.directory, RequestSHA256: request.RequestSHA256,
		Certificate: filepath.Join(remote, "client.pem"), RegistrationExpiresAt: o.enroll.RegistrationExpiresAt})
	if err != nil {
		return
	}
	response = deployment.SSHStageSelection{Directory: remote, Selection: deployment.Selection{Component: "nodrix", Version: o.selected.RemoteStage.Selection.Version,
		Members: []deployment.Member{{Name: "identity-finalize.json", Identity: bundleIdentity(raw)}, {Name: "client.pem", Identity: bundleIdentity(canonical)}}}}
	if _, err = os.Lstat(local); errors.Is(err, os.ErrNotExist) {
		tmp, e := os.MkdirTemp("", "nodrix-identity-response-")
		if e != nil {
			return response, e
		}
		defer func() { err = errors.Join(err, os.RemoveAll(tmp)) }()
		sources := map[string]string{}
		for _, f := range []struct {
			name string
			raw  []byte
		}{{"identity-finalize.json", raw}, {"client.pem", canonical}} {
			path := filepath.Join(tmp, f.name)
			if e = os.WriteFile(path, f.raw, 0600); e != nil {
				return response, e
			}
			sources[f.name] = path
		}
		if _, err = deployment.Stage(ctx, local, response.Selection, sources); err != nil {
			return
		}
	} else if err != nil {
		return
	}
	if err = deployment.InspectStage(ctx, local, response.Selection); err != nil {
		return
	}
	return response, nil
}

func (o sshOnboarding) finalizeIdentity(ctx context.Context, access deployment.SSHAccess, dir string, request localNodeIdentityResult, certificate string) (out localNodeFinalizeResult, err error) {
	if err = o.validateAccess(access); err != nil {
		return
	}
	local := filepath.Join(dir, "identity-response")
	response, err := o.stageIdentityResponse(ctx, local, request, certificate)
	if err != nil {
		return
	}
	staged, err := deployment.StageSSH(ctx, access, local, response)
	if err != nil {
		return
	}
	if !staged.Verified {
		return out, onboardingError("identity", "exact remote public response not verified")
	}
	var data bytes.Buffer
	if err = deployment.FinalizeStagedSSHIdentity(ctx, access, o.selected.RemoteStage, o.selected.Executable, response, &data); err != nil {
		return
	}
	if err = decodeConfig(&data, &out); err != nil {
		return
	}
	err = o.validateIdentityReceipt(request, certificate, out)
	return
}
