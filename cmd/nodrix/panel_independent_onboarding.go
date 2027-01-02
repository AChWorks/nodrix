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

	"github.com/AChWorks/nodrix/internal/deployment"
	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/privatefs"
	"github.com/AChWorks/nodrix/internal/protocol"
	releasepackaging "github.com/AChWorks/nodrix/packaging"
)

type independentOnboardingRecord struct {
	Mode                  string                 `json:"mode"`
	LauncherArch          string                 `json:"launcher_arch,omitempty"`
	LocalArtifactSource   string                 `json:"local_artifact_source,omitempty"`
	MirrorURL             string                 `json:"mirror_url,omitempty"`
	EnrollmentDialAddress string                 `json:"enrollment_dial_address,omitempty"`
	Profile               independentNodeProfile `json:"profile"`
	Issuer                sshOnboardingIssuer    `json:"issuer"`
	Target                *deployment.SSHPeer    `json:"target,omitempty"`
	Jump                  *deployment.SSHPeer    `json:"jump,omitempty"`
	TokenSHA256           string                 `json:"token_sha256,omitempty"`
}

type independentSelectionLink struct{ ID, Node, Version, Expiry, Mode, Epoch string }

type enrollmentHistoryItem struct {
	independentSelectionLink
	State, Contact string
	NodeLabel      protocol.NodeInventory
	Cancelled      bool
}

type enrollmentProgress struct {
	Registered, Authenticated, Installed, Ready bool
	RuntimeAt                                   time.Time
	Next                                        string
}

type panelIndependentView struct {
	Progress                                                                                                enrollmentProgress
	NodeName                                                                                                string
	Choices                                                                                                 []relayChoice
	RelayKey                                                                                                string
	Selections                                                                                              []independentSelectionLink
	Mode, ID, Node, Profile, RegistrationExpiry, CertificateExpiry                                          string
	RegistrationExpiryMode                                                                                  string
	ProfileJSON, ResponseJSON, Command, LocalCommand, State, Version                                        string
	PrepareCommand, FinishCommand                                                                           string
	ManualPrepareCommand, OfflineWorkDirectory, OfflineBundleName, OfflineArtifactName, OfflineLauncherName string
	OfflineBundleAvailable                                                                                  bool
	RecoveryPrepareCommand, RecoveryFinishCommand, RecoveryRequestPath, RecoveryResponsePath                string
	LocalBundleJoinCommand, RecoveryLocalFinishCommand                                                      string
	RecoveryResponseAvailable, Cancelled                                                                    bool
	MirrorURL, EnrollmentDialAddress, ManagementDialAddress                                                 string
	Target, Jump                                                                                            deployment.SSHPeer
	JumpEnabled                                                                                             string
	SSHResult                                                                                               *independentSSHReceipt
	Invitation                                                                                              string
}

func onlineIndependentMode(mode string) bool { return mode == "command" || mode == "ssh" }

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
	if r.Profile.ID != id || (!onlineIndependentMode(r.Mode) && r.Mode != "offline") ||
		(r.LauncherArch != "" && !protocol.ValidID(r.LauncherArch)) ||
		(onlineIndependentMode(r.Mode) && !protocol.ValidDigest(r.TokenSHA256)) ||
		(r.Mode == "offline" && (r.TokenSHA256 != "" || !filepath.IsAbs(r.LocalArtifactSource))) ||
		(r.LocalArtifactSource != "" && !filepath.IsAbs(r.LocalArtifactSource)) {
		return r, onboardingError("record", "retained independent enrollment differs from selection")
	}
	if r.Mode == "ssh" {
		if r.Target == nil || r.Target.Validate() != nil || (r.Jump != nil && r.Jump.Validate() != nil) {
			return r, onboardingError("record", "retained SSH peer selection is invalid")
		}
	} else if r.Target != nil || r.Jump != nil {
		return r, onboardingError("record", "unexpected SSH peer selection")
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
		RegistrationExpiryMode: "never", MirrorURL: p.cfg.AgentMirrorURL}
	if mode == "ssh" {
		page.Onboarding.Independent.Target.User = "root"
		page.Onboarding.Independent.JumpEnabled = "no"
	}
	// A detail refresh needs only its exact record. Avoid scanning every
	// saved selection or rebuilding the new-install profile catalog.
	if r.PathValue("id") != "" {
		return page, true
	}
	p.fillOnboardingProfiles(page.Onboarding)
	// Ordinary independent enrollment already requires the configured
	// dedicated issuer. Keep unsuitable profiles in the prepared/manual
	// workflow, and offer only compatible selections here.
	profiles := page.Onboarding.Profiles
	page.Onboarding.Profiles = nil
	for _, profile := range profiles {
		if protocol.ValidDigest(profile.IssuerSHA256) {
			page.Onboarding.Profiles = append(page.Onboarding.Profiles, profile)
		} else {
			page.Onboarding.ProfilesUnavailable = true
		}
	}
	if p.backup != nil && p.backup.store != nil && len(page.Onboarding.Profiles) > 0 {
		var targets []string
		for _, profile := range page.Onboarding.Profiles {
			targets = append(targets, profile.RelayTarget)
		}
		ctx, cancel := p.operationContext(r)
		defer cancel()
		if rows, e := p.backup.store.ManagedRelays(ctx); e == nil {
			page.Onboarding.Independent.Choices = relayChoices(rows, "", targets, onlineIndependentMode(mode), p.relayEnrollment())
		}
	}
	page.Onboarding.Independent.Selections, page.Onboarding.HistoryPartial = p.independentSelections(mode)
	return page, true
}

// Project the existing private selections, without a second index or any
// readable copy of a command, invitation token, installation key or response.
func (p *panel) independentSelections(mode string) ([]independentSelectionLink, bool) {
	var links []independentSelectionLink
	entries, err := os.ReadDir(p.cfg.State)
	if err != nil {
		return nil, true
	}
	partial := false
	for _, entry := range entries {
		id, ok := strings.CutPrefix(entry.Name(), "onboarding-independent-")
		if !ok || !entry.IsDir() || !diagnostic.ValidRequestID(id) {
			continue
		}
		record, e := p.loadIndependentRecord(id)
		if e != nil {
			partial = true
			continue
		}
		if mode != "" && record.Mode != mode {
			continue
		}
		_, cfg, e := record.Profile.validate(record.Profile.Directory)
		if e != nil {
			partial = true
			continue
		}
		links = append(links, independentSelectionLink{ID: id, Node: cfg.Node, Version: record.Profile.Version, Expiry: record.Profile.RegistrationExpiresAt, Mode: record.Mode, Epoch: cfg.Epoch})
	}
	return links, partial
}

func (p *panel) fillEnrollmentHistory(ctx context.Context, view *panelOnboardingView) {
	links, partial := p.independentSelections(view.HistoryMode)
	view.HistoryPartial = partial
	for _, link := range links {
		item := enrollmentHistoryItem{independentSelectionLink: link, State: "unknown", NodeLabel: protocol.NodeInventory{Node: link.Node}}
		if ctx.Err() != nil || !p.observeEnrollmentHistory(ctx, &item) {
			view.HistoryPartial = true
		}
		view.History = append(view.History, item)
	}
}

// Only an exact retained response can establish admission. Cancelling a
// join invitation never revokes a registration that has already been issued.
func (p *panel) observeEnrollmentHistory(ctx context.Context, item *enrollmentHistoryItem) bool {
	cancelled, err := independentCancelled(p.independentDir(item.ID))
	if err != nil {
		return false
	}
	item.Cancelled = cancelled
	response, err := p.independentResponse(item.ID)
	if err != nil {
		return false
	}
	if response == nil {
		expiry, e := protocol.ParseRegistrationExpiry(item.Expiry)
		if e != nil {
			return false
		}
		switch {
		case cancelled:
			item.State = "onboarding_cancelled"
		case expiry.ExpiredAt(time.Now()):
			item.State = "pending_expired"
		default:
			item.State = "nx_enrollment_unclaimed"
		}
		return true
	}
	if response.Registration.Node != item.Node {
		return false
	}
	observation, n, at, err := p.backup.store.ObserveEnrollment(ctx, item.Epoch, response.Registration)
	if err != nil {
		return false
	}
	item.State = observation.State
	if item.State == "enrolled" {
		item.NodeLabel = n
		item.Contact = panelNodeContact(n, item.Epoch, at, p.backup.store.DiscoveryPolicy().ContactMaxAge)
	}
	return true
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
		view.RegistrationExpiry, view.CertificateExpiry = get("registration_expiry"), certificateFormValue(r.PostForm)
		view.RegistrationExpiryMode = get("registration_expiry_mode")
		view.ManagementDialAddress = strings.TrimSpace(get("management_dial_address"))
		if mode == "ssh" {
			sshForm := onboardingCreateForm(r)
			view.Target, view.Jump, view.JumpEnabled = sshForm.Target, sshForm.Jump, sshForm.JumpEnabled
		}
		if onlineIndependentMode(mode) {
			if r.PostForm.Has("mirror_url") {
				view.MirrorURL = strings.TrimSpace(get("mirror_url"))
			}
			view.EnrollmentDialAddress = strings.TrimSpace(get("enrollment_dial_address"))
		} else {
			view.MirrorURL = ""
		}
		fail := func(err error) { p.fail(w, r, page, "onboarding.independent", err) }
		profileID, rev, valid := strings.Cut(view.Profile, ":")
		if !protocol.ValidID(view.Node) {
			fail(onboardingError("node_id", "Invalid Node ID. Start with a letter or digit and use only ASCII letters, digits, hyphens or underscores."))
			return
		}
		if !diagnostic.ValidRequestID(view.ID) || !valid ||
			!protocol.ValidID(profileID) || !protocol.ValidDigest(rev) {
			fail(onboardingError("profile", "select the exact installation profile"))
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
		expiry, err := onboardingRegistrationExpiry(view.RegistrationExpiryMode, view.RegistrationExpiry)
		if err != nil {
			fail(err)
			return
		}
		end, err := protocol.ParseRegistrationExpiry(expiry)
		if err != nil || end.ExpiredAt(time.Now()) {
			fail(onboardingError("profile", "select a future registration expiry"))
			return
		}
		profile, err := independentProfileFor(resolved, view.ID, view.Node, expiry)
		if err != nil {
			fail(err)
			return
		}
		management, enrollment := view.ManagementDialAddress, view.EnrollmentDialAddress
		view.RelayKey = get("managed_relay")
		if view.RelayKey != "" {
			if management != "" || enrollment != "" {
				fail(onboardingError("profile", "choose a managed relay or manual dial addresses"))
				return
			}
			_, cfg, e := profile.validate(profile.Directory)
			if e != nil {
				fail(e)
				return
			}
			target, _ := protocol.RelayTarget(cfg.ControllerURL)
			selected, e := selectRelay(view.Choices, view.RelayKey, view.Node, target)
			if e != nil {
				fail(e)
				return
			}
			management, enrollment = selected.Management, selected.Enrollment
		}
		profile, err = profile.withManagementDial(management)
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
		if view.CertificateExpiry == "issuer" {
			certEnd = issuer.NotAfter.UTC().Truncate(time.Second)
		} else if view.CertificateExpiry != "" {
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
		if onlineIndependentMode(mode) && arch == "" {
			fail(onboardingError("profile", "Agent release launcher target is unverified; select the exact release target metadata or use the independently selected local launcher with offline enrollment"))
			return
		}
		record := independentOnboardingRecord{Mode: mode, LauncherArch: arch, MirrorURL: view.MirrorURL, EnrollmentDialAddress: enrollment, Profile: profile, Issuer: sshOnboardingIssuer{
			Certificate: resolved.Profile.IssuerCertificate, Key: resolved.Profile.IssuerKey,
			SHA256: resolved.IssuerSHA256, NotAfter: certEnd.Format(time.RFC3339)}}
		record.LocalArtifactSource = resolved.Profile.BinarySource
		var command, localCommand, code string
		var sshAuth panelOnboardingAuth
		if mode == "ssh" {
			if get("confirm") != "yes" {
				fail(onboardingError("ssh", "confirm the selected SSH installation"))
				return
			}
			record.Target = &view.Target
			if view.JumpEnabled == "yes" {
				record.Jump = &view.Jump
			}
		}
		if onlineIndependentMode(mode) {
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
		if mode == "ssh" {
			// An existing immutable selection is never replaced by
			// another create request.
			if _, e := os.Lstat(p.independentDir(record.Profile.ID)); e == nil {
				p.redirect(w, r, independentURL(mode, view.ID))
				return
			} else if !errors.Is(e, os.ErrNotExist) {
				fail(e)
				return
			}
			sshAuth, err = p.connectOnboardingPeers(ctx, r, *record.Target, record.Jump)
			if err != nil {
				fail(err)
				return
			}
		}
		if err = p.publishWithRelay(ctx, record, view.RelayKey); err != nil {
			if errors.Is(err, os.ErrExist) {
				p.redirect(w, r, independentURL(mode, view.ID))
				return
			}
			fail(err)
			return
		}
		if mode == "ssh" {
			// SSH acquisition/installation is governed by this request's
			// lifetime, not the short Controller database query timeout.
			err = p.executeIndependentSSH(r.Context(), record, sshAuth, code)
		}
		readErr := p.fillIndependentDetail(r, page.Onboarding, record)
		view.Command, view.LocalCommand = command, localCommand
		if view.OfflineBundleAvailable && command != "" {
			view.LocalBundleJoinCommand = localBundleJoinCommand(view, localCommand)
		}
		if mode == "ssh" {
			if err == nil {
				// The installer returned success. Do not expose the
				// invitation unnecessarily, and observe Join separately.
				view.Command, view.LocalCommand, view.LocalBundleJoinCommand = "", "", ""
			} else {
				view.Invitation = code
			}
		}
		if err = errors.Join(err, readErr); err != nil {
			fail(err)
			return
		}
		p.render(w, r, page, http.StatusOK)
	}
}

// Pin the exact public release launcher generated from the same template
// and profile artifact as the release builder. No unverified curl | sh.
// Offline and selected mirror acquisition retain the existing launcher path.
func independentCommands(profile independentNodeProfile, arch, code, mirror string) (string, string, error) {
	plan, err := releasepackaging.NewAgentInstallPlan(profile.Version, "linux", arch, profile.Artifact, mirror)
	if err != nil {
		return "", "", onboardingError("source", err.Error())
	}
	command, local := plan.Commands(code)
	return command, local, nil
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

// Installation, registration, join and management readiness have
// independent evidence. The Controller can receive a registration before
// installation finishes. An installer exit alone cannot imply contact.
func (v *panelIndependentView) enrollmentProgress(profile independentNodeProfile, registered bool, inv protocol.NodeInventory, contact string) enrollmentProgress {
	progress := enrollmentProgress{
		Installed:     v.SSHResult != nil && v.SSHResult.State == "onboarding_ssh_completed",
		Registered:    registered,
		Authenticated: v.State == "enrolled",
	}
	switch v.State {
	case "onboarding_new":
		switch v.Mode {
		case "offline":
			progress.Next = "onboarding_transfer_step"
		case "ssh":
			progress.Next = "onboarding_ssh_step"
		default:
			progress.Next = "onboarding_run_step"
		}
	case "pending":
		progress.Next = "onboarding_join_step"
		if v.Mode == "offline" {
			progress.Next = "onboarding_finish_step"
		}
	case "enrolled":
		progress.Next = "onboarding_poll_step"
		if r := inv.LastRuntime; r != nil {
			progress.RuntimeAt = r.ReceivedAt
			if r.Identity.Artifact != profile.Artifact {
				progress.Next = "onboarding_runtime_differs"
			} else {
				progress.Installed = true
				if contact == "recent" {
					progress.Ready = true
					progress.Next = "onboarding_ready_step"
				}
			}
		}
	}
	return progress
}

func (p *panel) fillIndependentDetail(r *http.Request, onboarding *panelOnboardingView, record independentOnboardingRecord) error {
	view := onboarding.Independent
	view.ID, view.Mode, view.Version = record.Profile.ID, record.Mode, record.Profile.Version
	_, cfg, err := record.Profile.validate(record.Profile.Directory)
	if err != nil {
		return err
	}
	view.Node, view.State = cfg.Node, "onboarding_new"
	view.MirrorURL, view.EnrollmentDialAddress, view.ManagementDialAddress = record.MirrorURL, record.EnrollmentDialAddress, cfg.ControllerDialAddress
	if record.Mode == "ssh" {
		view.Target = *record.Target
		view.JumpEnabled = "no"
		if record.Jump != nil {
			view.Jump, view.JumpEnabled = *record.Jump, "yes"
		}
		view.SSHResult, err = p.readIndependentSSHReceipt(record.Profile.ID)
		if err != nil {
			return err
		}
		ctx, cancel := p.operationContext(r)
		p.fillIndependentSSHChoices(ctx, onboarding, *record.Target, record.Jump)
		cancel()
	}
	view.RegistrationExpiry = record.Profile.RegistrationExpiresAt
	view.CertificateExpiry = record.Issuer.NotAfter
	cancelled, err := independentCancelled(p.independentDir(view.ID))
	if err != nil {
		return err
	}
	view.Cancelled = cancelled
	if cancelled {
		view.State = "onboarding_cancelled"
	}
	if expiry, e := protocol.ParseRegistrationExpiry(record.Profile.RegistrationExpiresAt); !cancelled && (e != nil || expiry.ExpiredAt(time.Now())) {
		view.State = "pending_expired"
	}
	response, err := p.independentResponse(view.ID)
	if err != nil {
		return err
	}
	// Cancellation retires the invitation, not the admitted registration.
	// Keep observing the original admitted Node even after cancellation.
	var inv protocol.NodeInventory
	var contact string
	registered := false
	if response != nil {
		view.State = "unknown"
		ctx, cancel := p.operationContext(r)
		defer cancel()
		observation, n, at, err := p.backup.store.ObserveEnrollment(ctx, cfg.Epoch, response.Registration)
		if err != nil {
			return err
		}
		view.State = observation.State
		switch view.State {
		case "pending", "pending_expired", "enrolled", "revoked":
			registered = true
		}
		if view.State == "enrolled" {
			inv = n
			view.NodeName = panelNodeName(n)
			contact = panelNodeContact(n, cfg.Epoch, at, p.backup.store.DiscoveryPolicy().ContactMaxAge)
		}
	}
	view.Progress = view.enrollmentProgress(record.Profile, registered, inv, contact)
	// Availability is checked against the exact bytes when downloaded.
	view.OfflineBundleAvailable = record.LauncherArch != "" && record.LocalArtifactSource != ""
	fillIndependentOfflineCommands(view, record.Profile.ID, record.LauncherArch)
	if onlineIndependentMode(view.Mode) {
		fillIndependentRecoveryCommands(view, record.Profile)
		view.RecoveryResponseAvailable = response != nil
	}
	if view.Mode == "offline" {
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
		var uploaded *localNodeIdentityResult
		var uploadErr error
		if submit {
			if strings.HasPrefix(r.Header.Get("Content-Type"), "multipart/form-data") {
				var admitted bool
				uploaded, admitted, uploadErr = readIndependentRequestUpload(w, r, s)
				if !admitted {
					return
				}
			} else if !panelForm(w, r, s) {
				return
			}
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
			_ = p.fillIndependentDetail(r, page.Onboarding, record)
			p.fail(w, r, page, "onboarding.independent", err)
		}
		if submit {
			if uploadErr != nil {
				fail(uploadErr)
				return
			}
			ctx, cancel := p.operationContext(r)
			defer cancel()
			action := r.PostForm.Get("action")
			if uploaded != nil {
				action = "issue"
			}
			switch action {
			case "ssh-install":
				if mode != "ssh" || r.PostForm.Get("confirm") != "yes" {
					fail(onboardingError("ssh", "confirm the selected SSH installation"))
					return
				}
				code := strings.TrimSpace(r.PostForm.Get("invitation"))
				if err = p.checkIndependentSSHInvitation(record, code); err != nil {
					fail(err)
					return
				}
				auth, e := p.connectOnboardingPeers(ctx, r, *record.Target, record.Jump)
				if e == nil {
					e = p.executeIndependentSSH(r.Context(), record, auth, code)
				}
				if e != nil {
					view.Invitation = code
					fail(e)
					return
				}
			case "issue":
				// The authenticated Owner may complete the same retained
				// selection by public document exchange if the original
				// invitation is lost. This is the existing issuer/admission,
				// never a fresh invitation or a replacement Node.
				var request localNodeIdentityResult
				if uploaded != nil {
					request = *uploaded
				} else if err = decodeConfig(strings.NewReader(r.PostForm.Get("request")), &request); err != nil {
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
		if err = p.fillIndependentDetail(r, page.Onboarding, record); err != nil {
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
	if !ok || err != nil || !onlineIndependentMode(record.Mode) ||
		subtle.ConstantTimeCompare([]byte(protocol.Digest([]byte(token))), []byte(record.TokenSHA256)) != 1 {
		http.Error(w, "Enrollment unavailable", http.StatusForbidden)
		return
	}
	cancelled, err := independentCancelled(p.independentDir(record.Profile.ID))
	expiry, expiryErr := protocol.ParseRegistrationExpiry(record.Profile.RegistrationExpiresAt)
	if err != nil || cancelled || expiryErr != nil || expiry.ExpiredAt(time.Now()) {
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
