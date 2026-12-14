package main

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/privatefs"
	"github.com/AChWorks/nodrix/internal/protocol"
	releasepackaging "github.com/AChWorks/nodrix/packaging"
)

type independentOnboardingRecord struct {
	Mode                  string                 `json:"mode"`
	LauncherArch          string                 `json:"launcher_arch,omitempty"`
	MirrorURL             string                 `json:"mirror_url,omitempty"`
	EnrollmentDialAddress string                 `json:"enrollment_dial_address,omitempty"`
	Profile               independentNodeProfile `json:"profile"`
	Issuer                sshOnboardingIssuer    `json:"issuer"`
	TokenSHA256           string                 `json:"token_sha256,omitempty"`
}

type independentSelectionLink struct{ ID, Node, Version, Expiry string }

type panelIndependentView struct {
	Selections                                                       []independentSelectionLink
	Mode, ID, Node, Profile, RegistrationExpiry, CertificateExpiry   string
	ProfileJSON, ResponseJSON, Command, LocalCommand, State, Version string
	PrepareCommand, FinishCommand                                    string
	MirrorURL, EnrollmentDialAddress, ManagementDialAddress          string
}

func independentURL(mode, id string) string {
	base := "/node-onboarding/" + mode
	if id != "" {
		return base + "/" + id
	}
	return base
}

func (p *panel) independentDir(id string) string {
	return p.onboardingRecordDir("independent-" + id)
}

func (p *panel) loadIndependentRecord(id string) (r independentOnboardingRecord, err error) {
	if !diagnostic.ValidRequestID(id) {
		return r, onboardingError("record", "select an existing independent enrollment")
	}
	dir := p.independentDir(id)
	if err = panelPrivateDir(dir, false); err != nil {
		return
	}
	raw, err := readIdentityPrivate(filepath.Join(dir, "selection.json"))
	if err != nil {
		return r, err
	}
	if err = decodeConfig(bytes.NewReader(raw), &r); err != nil {
		return
	}
	if r.Profile.ID != id || (r.Mode != "command" && r.Mode != "offline") ||
		(r.LauncherArch != "" && !protocol.ValidID(r.LauncherArch)) ||
		(r.Mode == "command" && !protocol.ValidDigest(r.TokenSHA256)) ||
		(r.Mode == "offline" && r.TokenSHA256 != "") {
		return r, onboardingError("record", "retained independent enrollment differs from selection")
	}
	_, _, err = r.Profile.validate(r.Profile.Directory)
	return
}

func (p *panel) publishIndependentRecord(ctx context.Context, r independentOnboardingRecord) error {
	if err := panelPrivateDir(p.cfg.State, false); err != nil {
		return err
	}
	if !diagnostic.ValidRequestID(r.Profile.ID) {
		return onboardingError("record", "invalid enrollment selection")
	}
	raw, err := json.Marshal(r)
	if err != nil {
		return err
	}
	_, err = privatefs.Publish(ctx, p.independentDir(r.Profile.ID), "panel.independent.selection", ".nodrix-independent-", func(root *os.Root, _ string) error {
		return identityWrite(root, "selection.json", raw)
	})
	return err
}

func independentCancelled(dir string) (bool, error) {
	_, err := os.Lstat(filepath.Join(dir, "cancelled"))
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	return err == nil, err
}

func (p *panel) independentResponse(id string) (*independentNodeResponse, error) {
	raw, err := readIdentityPrivate(filepath.Join(p.independentDir(id), "response", "response.json"))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var response independentNodeResponse
	if err = decodeConfig(bytes.NewReader(raw), &response); err != nil {
		return nil, err
	}
	if response.ID != id {
		return nil, onboardingError("record", "retained response differs from enrollment selection")
	}
	return &response, nil
}

func (p *panel) issueIndependent(ctx context.Context, record independentOnboardingRecord, request localNodeIdentityResult) (out independentNodeResponse, err error) {
	id := record.Profile.ID
	lock, err := p.lockOnboardingRecord("independent-" + id)
	if err != nil {
		return out, err
	}
	defer lock.Close()
	cancelled, err := independentCancelled(lock.Name())
	if err != nil {
		return out, err
	}
	if cancelled {
		return out, onboardingError("join", "selected enrollment was cancelled")
	}
	g, _ := p.backup.snapshot()
	if err = p.backup.store.VerifyOnboardingController(ctx, request.Request.Epoch); err != nil {
		return out, err
	}
	out, err = issueIndependentNode(ctx, record.Profile, record.Issuer, g, filepath.Join(lock.Name(), "issued-client"), request, p.backup.store.Register)
	if err != nil {
		return out, err
	}
	raw, err := json.Marshal(out)
	if err != nil {
		return out, err
	}
	_, err = privatefs.Publish(ctx, filepath.Join(lock.Name(), "response"), "panel.independent.response", ".nodrix-response-", func(root *os.Root, _ string) error {
		return identityWrite(root, "response.json", raw)
	})
	if err != nil && !errors.Is(err, os.ErrExist) {
		return out, err
	}
	saved, err := p.independentResponse(id)
	if err != nil || saved == nil || *saved != out {
		return out, onboardingError("record", "retained public response differs from the exact enrollment")
	}
	return out, nil
}

func (p *panel) independentView(w http.ResponseWriter, r *http.Request, s panelSession, mode string) (panelPage, bool) {
	page, ok := p.onboardingPage(w, r, s, "onboarding_"+mode)
	if !ok {
		return page, false
	}
	page.Onboarding.Independent = &panelIndependentView{Mode: mode, ID: diagnostic.NewRequestID(),
		RegistrationExpiry: time.Now().UTC().Add(24 * time.Hour).Format("2006-01-02T15:04"), MirrorURL: p.cfg.AgentMirrorURL}
	p.fillOnboardingProfiles(page.Onboarding)
	// Recover selections from their existing durable records, not a
	// second catalog or any readable copy of the invitation secret.
	if entries, err := os.ReadDir(p.cfg.State); err == nil {
		for _, entry := range entries {
			id, ok := strings.CutPrefix(entry.Name(), "onboarding-independent-")
			if !ok || !entry.IsDir() || !diagnostic.ValidRequestID(id) {
				continue
			}
			record, e := p.loadIndependentRecord(id)
			if e != nil || record.Mode != mode {
				continue
			}
			_, cfg, e := record.Profile.validate(record.Profile.Directory)
			if e == nil {
				page.Onboarding.Independent.Selections = append(page.Onboarding.Independent.Selections,
					independentSelectionLink{ID: id, Node: cfg.Node, Version: record.Profile.Version, Expiry: record.Profile.RegistrationExpiresAt})
			}
		}
	}
	return page, true
}

func (p *panel) independentCreatePage(mode string) ownerHandler {
	return func(w http.ResponseWriter, r *http.Request, s panelSession) {
		page, ok := p.independentView(w, r, s, mode)
		if ok {
			p.render(w, r, page, http.StatusOK)
		}
	}
}

func (p *panel) independentCreateAction(mode string) ownerHandler {
	return func(w http.ResponseWriter, r *http.Request, s panelSession) {
		if !panelForm(w, r, s) {
			return
		}
		page, ok := p.independentView(w, r, s, mode)
		if !ok {
			return
		}
		view := page.Onboarding.Independent
		get := r.PostForm.Get
		view.ID, view.Node, view.Profile = get("operation"), strings.TrimSpace(get("node")), get("profile")
		view.RegistrationExpiry, view.CertificateExpiry = get("registration_expiry"), get("certificate_expiry")
		view.ManagementDialAddress = strings.TrimSpace(get("management_dial_address"))
		if mode == "command" {
			if r.PostForm.Has("mirror_url") {
				view.MirrorURL = strings.TrimSpace(get("mirror_url"))
			}
			view.EnrollmentDialAddress = strings.TrimSpace(get("enrollment_dial_address"))
		} else {
			view.MirrorURL = ""
		}
		fail := func(err error) { p.fail(w, r, page, "onboarding.independent", err) }
		profileID, rev, valid := strings.Cut(view.Profile, ":")
		if !diagnostic.ValidRequestID(view.ID) || !protocol.ValidID(view.Node) || !valid ||
			!protocol.ValidID(profileID) || !protocol.ValidDigest(rev) {
			fail(onboardingError("profile", "select the Node and exact installation profile"))
			return
		}
		g, _ := p.backup.snapshot()
		resolved, err := resolveOnboardingProfile(p.cfg.SSHOnboardingProfiles, profileID, g)
		if err != nil {
			fail(err)
			return
		}
		if resolved.Revision != rev {
			fail(onboardingError("profile", "installation profile changed; select its current revision"))
			return
		}
		expiry, err := onboardingUTC(view.RegistrationExpiry)
		if err != nil {
			fail(err)
			return
		}
		end, _ := time.Parse(time.RFC3339, expiry)
		if !end.After(time.Now()) {
			fail(onboardingError("profile", "select a future registration expiry"))
			return
		}
		profile, err := independentProfileFor(resolved, view.ID, view.Node, expiry)
		if err != nil {
			fail(err)
			return
		}
		profile, err = profile.withManagementDial(view.ManagementDialAddress)
		if err != nil {
			fail(err)
			return
		}
		if !protocol.ValidDigest(resolved.IssuerSHA256) {
			fail(onboardingError("identity", "dedicated issuer unavailable; use the existing manual or external issuer workflow"))
			return
		}
		roots, err := identityRoots(g.material.ClientCA)
		if err != nil {
			fail(err)
			return
		}
		issuer, _, err := selectedNodeIssuer(g.config, roots, g.material.Certificate, resolved.Profile.IssuerCertificate, resolved.Profile.IssuerKey, resolved.IssuerSHA256, time.Now())
		if err != nil {
			fail(err)
			return
		}
		certEnd := time.Now().UTC().AddDate(1, 0, 0).Truncate(time.Second)
		if issuer.NotAfter.Before(certEnd) {
			certEnd = issuer.NotAfter.UTC().Truncate(time.Second)
		}
		if view.CertificateExpiry != "" {
			selected, e := onboardingUTC(view.CertificateExpiry)
			if e != nil {
				fail(e)
				return
			}
			certEnd, _ = time.Parse(time.RFC3339, selected)
		}
		if !certEnd.After(time.Now()) {
			fail(onboardingError("identity", "select a future client certificate expiry"))
			return
		}
		if _, _, err = selectedNodeIssuer(g.config, roots, g.material.Certificate, resolved.Profile.IssuerCertificate, resolved.Profile.IssuerKey, resolved.IssuerSHA256, certEnd); err != nil {
			fail(err)
			return
		}
		arch, err := independentLauncherArch(r.Context(), resolved.Profile)
		if err != nil {
			fail(err)
			return
		}
		if mode == "command" && arch == "" {
			fail(onboardingError("profile", "Agent release launcher target is unverified; select the exact release target metadata or use the independently selected local launcher with offline enrollment"))
			return
		}
		record := independentOnboardingRecord{Mode: mode, LauncherArch: arch, MirrorURL: view.MirrorURL, EnrollmentDialAddress: view.EnrollmentDialAddress, Profile: profile, Issuer: sshOnboardingIssuer{
			Certificate: resolved.Profile.IssuerCertificate, Key: resolved.Profile.IssuerKey,
			SHA256: resolved.IssuerSHA256, NotAfter: certEnd.Format(time.RFC3339)}}
		var command, localCommand, code string
		if mode == "command" {
			origin, e := p.cfg.origin()
			if e != nil || origin == nil || origin.Scheme != "https" || !p.secure {
				fail(onboardingError("join", "configure the selected HTTPS panel endpoint or use offline installation"))
				return
			}
			pin, e := independentJoinPin(p.cfg, origin)
			if e != nil {
				fail(e)
				return
			}
			token := panelToken()
			code, err = (independentJoinCode{Origin: origin.String(), ID: view.ID, Secret: token, Pin: pin, DialAddress: record.EnrollmentDialAddress}).encode()
			if err != nil {
				fail(err)
				return
			}
			record.TokenSHA256 = protocol.Digest([]byte(token))
			command, localCommand, err = independentCommands(profile, record.LauncherArch, code, record.MirrorURL)
			if err != nil {
				fail(err)
				return
			}
		}
		ctx, cancel := p.operationContext(r)
		defer cancel()
		if err = p.backup.store.VerifyOnboardingController(ctx, resolved.Epoch); err != nil {
			fail(err)
			return
		}
		if err = p.publishIndependentRecord(ctx, record); err != nil {
			if errors.Is(err, os.ErrExist) {
				p.redirect(w, r, independentURL(mode, view.ID))
				return
			}
			fail(err)
			return
		}
		if err = p.fillIndependentDetail(r, view, record); err != nil {
			fail(err)
			return
		}
		view.Command, view.LocalCommand = command, localCommand
		p.render(w, r, page, http.StatusOK)
	}
}

// Pin the exact public release launcher generated from the same template
// and profile artifact as the release builder. No unverified curl | sh.
// Offline and selected mirror acquisition retain the existing launcher path.
func independentCommands(profile independentNodeProfile, arch, code, mirror string) (string, string, error) {
	launcher, source, artifactURL, err := releasepackaging.AgentReleaseSources(profile.Version, "linux", arch, profile.Artifact, mirror)
	if err != nil {
		return "", "", onboardingError("source", err.Error())
	}
	q := releasepackaging.ShellQuote
	artifactOption := ""
	if artifactURL != "" {
		artifactOption = " --artifact " + q(artifactURL)
	}
	script := "umask 077; d=$(mktemp -d) || exit; trap 'rm -f -- \"$d/install\"; rmdir -- \"$d\"' 0; " +
		"curl --disable --globoff --proto '=https' --proto-redir '=https' -fsSL -o \"$d/install\" -- " + q(source) +
		" && printf '%s  %s\\n' " + q(protocol.Digest(launcher)) + " \"$d/install\" | sha256sum -c - && sh \"$d/install\"" + artifactOption + " -- -join \"$1\""
	return "sh -c " + q(script) + " sh " + q(code), "sh " + independentLocalLauncher(arch) + " -- -join " + q(code), nil
}

// The native installation profile selects Linux systemd. The unknown
// target case remains usable with an explicitly chosen matching local
// launcher, without guessing the Controller's platform or a public URL.
func independentLocalLauncher(arch string) string {
	if arch == "" {
		return "install-agent.sh"
	}
	return "install-agent-linux-" + arch + ".sh"
}

func (p *panel) fillIndependentDetail(r *http.Request, view *panelIndependentView, record independentOnboardingRecord) error {
	view.ID, view.Mode, view.Version = record.Profile.ID, record.Mode, record.Profile.Version
	_, cfg, err := record.Profile.validate(record.Profile.Directory)
	if err != nil {
		return err
	}
	view.Node, view.State = cfg.Node, "onboarding_new"
	view.MirrorURL, view.EnrollmentDialAddress, view.ManagementDialAddress = record.MirrorURL, record.EnrollmentDialAddress, cfg.ControllerDialAddress
	view.RegistrationExpiry = record.Profile.RegistrationExpiresAt
	view.CertificateExpiry = record.Issuer.NotAfter
	cancelled, err := independentCancelled(p.independentDir(view.ID))
	if err != nil {
		return err
	}
	if cancelled {
		view.State = "onboarding_cancelled"
	}
	if expiry, _ := time.Parse(time.RFC3339, record.Profile.RegistrationExpiresAt); !cancelled && !expiry.After(time.Now()) {
		view.State = "pending_expired"
	}
	response, err := p.independentResponse(view.ID)
	if err != nil {
		return err
	}
	if response != nil && !cancelled {
		view.State = "pending"
		ctx, cancel := p.operationContext(r)
		defer cancel()
		observation, err := p.backup.store.ObserveRegistration(ctx, cfg.Epoch, response.Registration)
		if err != nil {
			return err
		}
		view.State = observation.State
	}
	if view.Mode == "offline" {
		launcher := "sh " + independentLocalLauncher(record.LauncherArch) + " -- "
		view.PrepareCommand = launcher + `-prepare-profile "$PWD/profile.json" > request.json`
		view.FinishCommand = launcher + `-finish-profile "$PWD/response.json"`
		raw, err := json.Marshal(record.Profile)
		if err != nil {
			return err
		}
		view.ProfileJSON = string(raw)
		if response != nil {
			raw, err = json.Marshal(response)
			if err != nil {
				return err
			}
			view.ResponseJSON = string(raw)
		}
	}
	return nil
}

func (p *panel) independentDetail(mode string, submit bool) ownerHandler {
	return func(w http.ResponseWriter, r *http.Request, s panelSession) {
		if submit && !panelForm(w, r, s) {
			return
		}
		page, ok := p.independentView(w, r, s, mode)
		if !ok {
			return
		}
		view := page.Onboarding.Independent
		record, err := p.loadIndependentRecord(r.PathValue("id"))
		if err != nil || record.Mode != mode {
			p.fail(w, r, page, "onboarding.independent", onboardingError("record", "selected independent enrollment unavailable"))
			return
		}
		fail := func(err error) {
			_ = p.fillIndependentDetail(r, view, record)
			p.fail(w, r, page, "onboarding.independent", err)
		}
		if submit {
			ctx, cancel := p.operationContext(r)
			defer cancel()
			switch r.PostForm.Get("action") {
			case "issue":
				if mode != "offline" {
					fail(onboardingError("identity", "select the offline enrollment request"))
					return
				}
				var request localNodeIdentityResult
				if err = decodeConfig(strings.NewReader(r.PostForm.Get("request")), &request); err != nil {
					fail(onboardingError("identity", "select the public Node request JSON"))
					return
				}
				if _, err = p.issueIndependent(ctx, record, request); err != nil {
					fail(err)
					return
				}
			case "cancel":
				lock, e := p.lockOnboardingRecord("independent-" + record.Profile.ID)
				if e != nil {
					fail(e)
					return
				}
				root, e := os.OpenRoot(lock.Name())
				if e == nil {
					e = privatefs.WriteFile(root, "cancelled", 0600, func(w io.Writer) error { return nil })
					if e == nil || errors.Is(e, os.ErrExist) {
						e = lock.Sync()
					}
					root.Close()
				}
				lock.Close()
				if e != nil {
					fail(e)
					return
				}
			default:
				fail(onboardingError("identity", "select the existing enrollment action"))
				return
			}
			p.redirect(w, r, independentURL(mode, record.Profile.ID))
			return
		}
		if err = p.fillIndependentDetail(r, view, record); err != nil {
			fail(err)
			return
		}
		p.render(w, r, page, http.StatusOK)
	}
}

// Only the opaque invitation for one selected Node authorizes this
// pre-enrollment exchange. Never accept an Owner cookie as its authority,
// and never expose general management operations through this route.
func (p *panel) independentExchange(w http.ResponseWriter, r *http.Request) {
	if !p.secure || p.backup == nil || p.backup.store == nil {
		http.Error(w, "Enrollment unavailable", http.StatusForbidden)
		return
	}
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	record, err := p.loadIndependentRecord(r.PathValue("id"))
	if !ok || err != nil || record.Mode != "command" ||
		subtle.ConstantTimeCompare([]byte(protocol.Digest([]byte(token))), []byte(record.TokenSHA256)) != 1 {
		http.Error(w, "Enrollment unavailable", http.StatusForbidden)
		return
	}
	cancelled, err := independentCancelled(p.independentDir(record.Profile.ID))
	expiry, _ := time.Parse(time.RFC3339, record.Profile.RegistrationExpiresAt)
	if err != nil || cancelled || !expiry.After(time.Now()) {
		http.Error(w, "Enrollment unavailable", http.StatusForbidden)
		return
	}
	ctx, cancel := p.operationContext(r)
	defer cancel()
	write := func(value any) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(value)
	}
	fail := func(err error) {
		failure := diagnostic.Describe(err)
		slog.Warn("independent enrollment request failed", "request_id", w.Header().Get(diagnostic.RequestIDHeader), "stage", failure.Stage, "class", failure.Class)
		http.Error(w, "Selected enrollment was not accepted", http.StatusUnprocessableEntity)
	}
	_, cfg, err := record.Profile.validate(record.Profile.Directory)
	if err != nil {
		fail(err)
		return
	}
	if err = p.backup.store.VerifyOnboardingController(ctx, cfg.Epoch); err != nil {
		fail(err)
		return
	}
	if r.Method == http.MethodGet {
		write(record.Profile)
		return
	}
	g, _ := p.backup.snapshot()
	var request localNodeIdentityResult
	if err = decodeConfig(http.MaxBytesReader(w, r.Body, g.config.RequestBytes), &request); err != nil {
		fail(onboardingError("identity", "invalid public request"))
		return
	}
	response, err := p.issueIndependent(ctx, record, request)
	if err != nil {
		fail(err)
		return
	}
	write(response)
}
