package main

import (
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/AChWorks/nodrix/internal/deployment"
	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
)

type onboardingProfileView struct {
	ID, Selection, Version, IssuerSHA256, RelayTarget string
}

type onboardingCreateView struct {
	Operation, Profile, Node, RegistrationExpiry, CertificateExpiry, IssuerMode string
	RegistrationExpiryMode                                                      string
	Target, Jump                                                                deployment.SSHPeer
	JumpEnabled                                                                 string
}

func newOnboardingCreate() onboardingCreateView {
	return onboardingCreateView{Operation: diagnostic.NewRequestID(), IssuerMode: "manual", JumpEnabled: "no", RegistrationExpiryMode: "never"}
}

func (p *panel) fillOnboardingProfiles(v *panelOnboardingView) {
	if p.cfg.SSHOnboardingProfiles == "" {
		return
	}
	v.ProfileConfigured = true
	g, _ := p.backup.snapshot()
	if err := panelPrivateDir(p.cfg.SSHOnboardingProfiles, false); err != nil {
		v.ProfilesUnavailable = true
		return
	}
	entries, err := os.ReadDir(p.cfg.SSHOnboardingProfiles)
	if err != nil {
		v.ProfilesUnavailable = true
		return
	}
	for _, entry := range entries {
		id := strings.TrimSuffix(entry.Name(), ".json")
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") || !protocol.ValidID(id) {
			continue
		}
		resolved, err := resolveOnboardingProfile(p.cfg.SSHOnboardingProfiles, id, g)
		if err != nil {
			v.ProfilesUnavailable = true
			continue
		}
		var template agentConfig
		_ = json.Unmarshal(resolved.Template, &template)
		target, _ := protocol.RelayTarget(template.ControllerURL)
		v.Profiles = append(v.Profiles, onboardingProfileView{RelayTarget: target, ID: id, Selection: id + ":" + resolved.Revision, Version: resolved.Profile.Version, IssuerSHA256: resolved.IssuerSHA256})
	}
	if v.Create != nil && !diagnostic.ValidRequestID(v.Create.Operation) {
		v.Create.Operation = diagnostic.NewRequestID()
	}
	if v.Create == nil {
		view := newOnboardingCreate()
		v.Create = &view
	}
}

// Separate presentation fields retain the same canonical SSH peer address.
// The existing prepared-bundle form and previously submitted address values
// remain supported. A default is offered only for a new empty selection.
type sshEndpointFields struct{ Host, Port string }

func sshEndpointView(address string) sshEndpointFields {
	if address == "" {
		return sshEndpointFields{Port: "22"}
	}
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return sshEndpointFields{Host: address}
	}
	return sshEndpointFields{Host: host, Port: port}
}

func onboardingCreateForm(r *http.Request) onboardingCreateView {
	get := r.PostForm.Get
	peer := func(prefix string) deployment.SSHPeer {
		address := strings.TrimSpace(get(prefix + "_address"))
		if r.PostForm.Has(prefix+"_host") || r.PostForm.Has(prefix+"_port") {
			host := strings.TrimSpace(get(prefix + "_host"))
			if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
				host = host[1 : len(host)-1]
			}
			address = net.JoinHostPort(host, strings.TrimSpace(get(prefix+"_port")))
		}
		return deployment.SSHPeer{Address: address, User: get(prefix + "_user"), HostKeySHA256: strings.TrimSpace(get(prefix + "_host_key"))}
	}
	return onboardingCreateView{Operation: get("operation"), Profile: get("profile"), Node: strings.TrimSpace(get("node")), RegistrationExpiry: get("registration_expiry"), RegistrationExpiryMode: get("registration_expiry_mode"),
		CertificateExpiry: certificateFormValue(r.PostForm), IssuerMode: get("issuer_mode"), Target: peer("target"), Jump: peer("jump"), JumpEnabled: get("jump_enabled")}
}

// Only a selected date supplies a deadline. A blank selected date is
// an error, not permission to silently change that choice to Never.
func onboardingRegistrationExpiry(mode, value string) (string, error) {
	if strings.HasPrefix(mode, "at:") {
		return onboardingUTC(mode[3:])
	}
	switch mode {
	case "never":
		return "", nil
	case "date":
		return onboardingUTC(value)
	default:
		return "", onboardingError("profile", "select never expires or a specific expiry date")
	}
}

type registrationExpiryFields struct{ Mode, Date string }

func registrationExpiryForm(mode, value string) registrationExpiryFields {
	if strings.HasPrefix(mode, "at:") {
		value = mode[3:]
		mode = "date"
	}
	if mode == "" {
		mode = "never"
		if value != "" {
			mode = "date"
		}
	}
	// On an error or preselected finite value, keep the actual selected
	// UTC timestamp in the browser's datetime-local representation.
	if parsed, err := time.Parse(time.RFC3339, value); err == nil {
		value = parsed.UTC().Format("2006-01-02T15:04:05")
	}
	return registrationExpiryFields{Mode: mode, Date: value}
}

// Browser datetime-local controls explicitly represent UTC. Keep the
// same ordinary native RFC3339 expiry, without another expiry policy.
func onboardingUTC(value string) (string, error) {
	for _, layout := range []string{"2006-01-02T15:04:05", "2006-01-02T15:04", time.RFC3339} {
		if parsed, err := time.Parse(layout, value); err == nil {
			return parsed.UTC().Format(time.RFC3339), nil
		}
	}
	return "", onboardingError("profile", "select an expiration date and time in UTC")
}

func (p *panel) onboardingCreateAction(w http.ResponseWriter, r *http.Request, s panelSession) {
	if !panelForm(w, r, s) {
		return
	}
	v, ok := p.onboardingPage(w, r, s, "onboarding_catalog")
	if !ok {
		return
	}
	form := onboardingCreateForm(r)
	v.Onboarding.Create = &form
	fail := func(err error) {
		readErr := p.fillOnboardingCatalog(v.Onboarding)
		p.fail(w, r, v, "onboarding.profile", errors.Join(err, readErr))
	}
	if !v.Onboarding.CatalogConfigured || p.cfg.SSHOnboardingProfiles == "" {
		fail(onboardingError("profile", "configure the local installation profiles and catalog"))
		return
	}
	if r.PostForm.Get("confirm") != "yes" || !diagnostic.ValidRequestID(form.Operation) || !protocol.ValidID(form.Node) {
		fail(onboardingError("profile", "confirm the selected installation profile, Node and peers"))
		return
	}
	id, rev, valid := strings.Cut(form.Profile, ":")
	if !valid || !protocol.ValidID(id) || !protocol.ValidDigest(rev) {
		fail(onboardingError("profile", "select an exact installation profile revision"))
		return
	}
	if err := form.Target.Validate(); err != nil {
		fail(err)
		return
	}
	var jump *deployment.SSHPeer
	switch form.JumpEnabled {
	case "no":
	case "yes":
		if err := form.Jump.Validate(); err != nil {
			fail(err)
			return
		}
		jump = &form.Jump
	default:
		fail(onboardingError("profile", "select direct SSH or an independently selected jump"))
		return
	}
	expiry, err := onboardingRegistrationExpiry(form.RegistrationExpiryMode, form.RegistrationExpiry)
	if err != nil {
		fail(err)
		return
	}
	in := onboardingProfileInput{Operation: "install-" + form.Operation, Node: form.Node, RegistrationExpiresAt: expiry, Target: form.Target, Jump: jump}
	switch form.IssuerMode {
	case "manual":
	case "dedicated":
		in.UseIssuer = true
		if form.CertificateExpiry != "issuer" {
			in.CertificateNotAfter, err = onboardingUTC(form.CertificateExpiry)
		}
		if err != nil {
			fail(err)
			return
		}
	default:
		fail(onboardingError("profile", "select manual/external or explicitly configured dedicated issuance"))
		return
	}
	g, _ := p.backup.snapshot()
	resolved, err := resolveOnboardingProfile(p.cfg.SSHOnboardingProfiles, id, g)
	if err != nil {
		fail(err)
		return
	}
	if resolved.Revision != rev {
		fail(onboardingError("profile", "installation profile changed; select its current revision"))
		return
	}
	if in.UseIssuer && form.CertificateExpiry == "issuer" {
		roots, e := identityRoots(g.material.ClientCA)
		if e != nil {
			fail(e)
			return
		}
		issuer, _, e := selectedNodeIssuer(g.config, roots, g.material.Certificate, resolved.Profile.IssuerCertificate, resolved.Profile.IssuerKey, resolved.IssuerSHA256, time.Now())
		if e != nil {
			fail(e)
			return
		}
		in.CertificateNotAfter = issuer.NotAfter.UTC().Format(time.RFC3339)
	}
	ctx := r.Context()
	if err = p.backup.store.VerifyOnboardingController(ctx, resolved.Epoch); err != nil {
		fail(err)
		return
	}
	selectionID := "auto-" + form.Operation
	lock, err := p.lockOnboardingRecord(selectionID)
	if err != nil {
		fail(err)
		return
	}
	defer lock.Close()
	selection, sources, cleanup, err := compileOnboardingProfile(ctx, resolved, in, filepath.Join(lock.Name(), "stage"))
	if err != nil {
		fail(err)
		return
	}
	err = publishOnboardingSelection(ctx, p.cfg.SSHOnboardingCatalog, selectionID, selection, sources, io.Discard)
	err = errors.Join(err, cleanup())
	if err != nil {
		fail(err)
		return
	}
	p.redirect(w, r, onboardingURL(selectionID))
}
