package main

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"os"
	"slices"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/deployment"
	"github.com/AChWorks/nodrix/internal/protocol"
)

type onboardingCatalogEntry struct {
	ID, Node, Version, Phase string
	Target                   deployment.SSHPeer
	Jump                     *deployment.SSHPeer
}
type onboardingCheckView struct {
	Name, State string
}
type onboardingPreviewView struct {
	Store, Artifact, Unit string
	Checks                []onboardingCheckView
}
type panelOnboardingView struct {
	History                                                                                             []enrollmentHistoryItem
	HistoryMode                                                                                         string
	HistoryPartial                                                                                      bool
	Independent                                                                                         *panelIndependentView
	Entries                                                                                             []onboardingCatalogEntry
	Selected                                                                                            *onboardingCatalogEntry
	Manifest, Revision, Operation, Artifact, Configuration, Phase                                       string
	KeyConfigured, AuthReady, CatalogConfigured, Ready                                                  bool
	SSHChoicesUnavailable                                                                               bool
	TargetChoices, JumpChoices                                                                          []controller.SSHCredentialSelection
	Preview                                                                                             *onboardingPreviewView
	RegistrationState, NativePhase, ContactState                                                        string
	CanPreview, CanPrepare, CanSubmit, CanObserve, CanRetry                                             bool
	Profiles                                                                                            []onboardingProfileView
	Create                                                                                              *onboardingCreateView
	ProfileConfigured, ProfilesUnavailable                                                              bool
	GeneratedIdentity, CanIdentityPrepare, CanIdentityFinalize, IdentityResponseSelected                bool
	IdentityIssuerSHA256, IdentityIssuerExpiry, IdentityRequestSHA256, IdentityCSR, IdentityRequestJSON string
}

func onboardingURL(id string) string { return "/node-onboarding/bundles/" + url.PathEscape(id) }

func onboardingEntry(id string, selected sshOnboardingSelection, phase string) onboardingCatalogEntry {
	return onboardingCatalogEntry{ID: id, Node: selected.Node, Version: selected.RemoteStage.Selection.Version,
		Phase: phase, Target: selected.TargetPeer, Jump: selected.JumpPeer}
}

func (p *panel) onboardingPage(w http.ResponseWriter, r *http.Request, s panelSession, page string) (panelPage, bool) {
	v := p.page(r, s, page)
	v.Onboarding = &panelOnboardingView{CatalogConfigured: p.cfg.SSHOnboardingCatalog != "", KeyConfigured: p.cfg.SSHCredentialKey != ""}
	if p.backup == nil || p.backup.store == nil {
		p.fail(w, r, v, "onboarding", panelError("onboarding.offline", "Active Controller required."))
		return v, false
	}
	return v, true
}

func (p *panel) onboardingAddPage(w http.ResponseWriter, r *http.Request, s panelSession) {
	v, ok := p.onboardingPage(w, r, s, "node_add")
	if ok {
		p.render(w, r, v, http.StatusOK)
	}
}

func (p *panel) onboardingCatalogPage(w http.ResponseWriter, r *http.Request, s panelSession) {
	v, ok := p.onboardingPage(w, r, s, "onboarding_catalog")
	if !ok {
		return
	}
	ctx, cancel := p.operationContext(r)
	defer cancel()
	if mode := r.URL.Query().Get("mode"); onlineIndependentMode(mode) || mode == "offline" {
		v.Onboarding.HistoryMode = mode
	}
	p.fillEnrollmentHistory(ctx, v.Onboarding)
	if err := p.fillOnboardingCatalog(v.Onboarding); err != nil {
		p.fail(w, r, v, "onboarding.catalog", err)
		return
	}
	p.render(w, r, v, http.StatusOK)
}

func (p *panel) fillOnboardingCatalog(v *panelOnboardingView) error {
	if !v.CatalogConfigured {
		return nil
	}
	p.fillOnboardingProfiles(v)
	if err := panelPrivateDir(p.cfg.SSHOnboardingCatalog, false); err != nil {
		// A configured catalog may be created by the explicit profile
		// publication; a GET never creates any directory.
		if errors.Is(err, os.ErrNotExist) && v.ProfileConfigured {
			return nil
		}
		return err
	}
	items, err := os.ReadDir(p.cfg.SSHOnboardingCatalog)
	if err != nil {
		return err
	}
	var failures []error
	for _, item := range items {
		if !item.IsDir() || !protocol.ValidID(item.Name()) {
			continue
		}
		selected, manifest, err := loadOnboardingSelection(p.cfg.SSHOnboardingCatalog, item.Name())
		if err != nil {
			failures = append(failures, err)
			v.Entries = append(v.Entries, onboardingCatalogEntry{ID: item.Name(), Phase: "onboarding_unavailable"})
			continue
		}
		record, err := p.readOnboardingRecord(item.Name(), manifest)
		phase := record.Phase
		if err != nil {
			failures = append(failures, err)
			phase = "onboarding_unavailable"
		}
		v.Entries = append(v.Entries, onboardingEntry(item.Name(), selected, phase))
	}
	return errors.Join(failures...)
}

func safeOnboardingState(state string, known ...string) string {
	if slices.Contains(known, state) {
		return state
	}
	return "unknown"
}

// Do not project arbitrary remote strings (including diagnostics,
// source URLs, config, output or paths) into the HTML or a view signature.
func onboardingPreview(v *localInstallationPreparation) *onboardingPreviewView {
	if v == nil {
		return nil
	}
	i := v.Inspection
	out := &onboardingPreviewView{
		Store:    safeOnboardingState(i.StoreState, "absent", "owned", "unqualified"),
		Artifact: safeOnboardingState(i.ArtifactState, "verified_retained", "unresolved", "missing", "available", "not_retained", "unqualified"),
		Unit:     safeOnboardingState(i.UnitState, "absent", "owned", "unqualified", "conflict", "unmanaged", "adoption_candidate", "retained", "recoverable_publication", "available"),
	}
	if v.Prerequisites != nil {
		checks := slices.Clone(v.Prerequisites.Checks)
		if v.Prerequisites.Application != nil {
			checks = append(checks, v.Prerequisites.Application.Checks...)
		}
		for _, check := range checks {
			name := safeOnboardingState(check.Name,
				"service_user", "service_group", "service_account", "systemctl", "busctl", "configuration", "service_context",
				"tls_material", "certificate", "private_key", "ca", "journal", "join_file", "stl_binary", "stl_ip", "address_ip", "route_ip", "configured_adapters",
				"path_iperf3", "path_ss", "backhaul_binary", "backhaul_systemctl", "backhaul_busctl", "backhaul_ss", "backhaul_template",
				"backhaul_user", "backhaul_group", "backhaul_account", "frp_server_binary", "frp_server_systemctl", "frp_server_busctl",
				"frp_server_ss", "frp_server_template", "frp_server_user", "frp_server_group", "frp_server_account",
				"frp_client_binary", "frp_client_systemctl", "frp_client_busctl", "frp_client_ss", "frp_client_template",
				"frp_client_user", "frp_client_group", "frp_client_account", "apt_get", "dpkg_query", "dpkg_deb")
			if name == "unknown" {
				name = "onboarding_other_check"
			}
			out.Checks = append(out.Checks, onboardingCheckView{Name: name, State: safeOnboardingState(check.State, "present", "observed", "missing", "not_applicable", "not_initialized")})
		}
	}
	return out
}

func (p *panel) fillOnboardingDetail(ctx context.Context, v *panelOnboardingView, s panelSession, id string) (sshOnboardingSelection, panelOnboardingRecord, error) {
	selected, manifest, err := loadOnboardingSelection(p.cfg.SSHOnboardingCatalog, id)
	if err != nil {
		return selected, panelOnboardingRecord{}, err
	}
	v.Selected = &onboardingCatalogEntry{}
	*v.Selected = onboardingEntry(id, selected, "onboarding_new")
	v.Manifest = manifest
	record, err := p.readOnboardingRecord(id, manifest)
	if err != nil {
		return selected, record, err
	}
	v.Phase, v.Revision = record.Phase, record.Revision
	v.Selected.Phase = record.Phase
	o, err := newSSHOnboarding(ctx, selected)
	if err != nil {
		return selected, record, err
	}
	if err = o.bindIdentityRecord(record); err != nil {
		return selected, record, err
	}
	v.Operation, v.Artifact, v.Configuration = o.worker.Operation, o.worker.Worker.SHA256, o.install.ExpectedConfiguration.SHA256
	_, v.AuthReady = s.OnboardingAuth[onboardingSessionKey(id, manifest)]
	v.CanPreview = record.Phase == "onboarding_new" || record.Phase == "onboarding_staging" || record.Phase == "onboarding_previewed"
	v.CanPrepare = record.Phase == "onboarding_previewed" || record.Phase == "onboarding_preparing"
	v.CanSubmit = record.Phase == "onboarding_prepared"
	v.CanRetry = record.Phase == "onboarding_submitting" || record.Phase == "onboarding_observed" || record.Phase == "onboarding_observation_unconfirmed"
	v.CanObserve = record.Prepared != nil && (record.Phase == "onboarding_submitting" || record.Phase == "onboarding_submitted" || record.Phase == "onboarding_observed" || record.Phase == "onboarding_observation_unconfirmed")
	p.fillOnboardingIdentity(v, o, record)
	v.Preview = onboardingPreview(record.Preview)
	if record.Prepared != nil {
		if err = o.validatePreparation(*record.Prepared); err != nil {
			return selected, record, err
		}
		v.Preview = onboardingPreview(record.Prepared)
	}
	if record.Registration != nil {
		if err = o.validateRegistration(*record.Registration); err != nil {
			return selected, record, err
		}
		reg, err := p.backup.store.ObserveRegistration(ctx, o.selected.ControllerEpoch, *record.Registration)
		if err != nil {
			return selected, record, err
		}
		v.RegistrationState = safeOnboardingState(reg.State, "absent", "pending", "pending_expired", "enrolled", "revoked", "conflict")
	}
	if record.Activation != nil && record.Prepared != nil {
		if record.Activation.Request != *record.Prepared.Update.Plan.ExpectedRequest || !validOnboardingActivation(*record.Activation) {
			return selected, record, onboardingError("record", "retained activation differs from exact preparation")
		}
		v.NativePhase = safeOnboardingState(record.Activation.Phase, "preparing", "prepared", "restart_requested", "verified")
		if record.Activation.Phase == "verified" {
			contact, err := o.contact(ctx, p.backup.store, *record.Prepared, *record.Registration, *record.Activation)
			if err != nil {
				return selected, record, err
			}
			v.ContactState = safeOnboardingState(contact.State, "matching_authenticated_runtime_observed", "different_runtime_observed", "waiting_authenticated_runtime", "native_activation_unverified", "pending", "pending_expired", "enrolled", "revoked", "conflict", "absent")
			v.CanPreview, v.CanPrepare, v.CanSubmit, v.CanRetry, v.CanObserve = false, false, false, false, false
		}
	}
	if v.KeyConfigured {
		v.TargetChoices, err = p.backup.store.ListSSHCredentialsForPeer(ctx, selected.TargetPeer)
		if err != nil {
			return selected, record, err
		}
		if selected.JumpPeer != nil {
			v.JumpChoices, err = p.backup.store.ListSSHCredentialsForPeer(ctx, *selected.JumpPeer)
			if err != nil {
				return selected, record, err
			}
		}
	}
	v.Ready = true
	return selected, record, nil
}

func (p *panel) onboardingDetailPage(w http.ResponseWriter, r *http.Request, s panelSession) {
	v, ok := p.onboardingPage(w, r, s, "onboarding_detail")
	if !ok {
		return
	}
	ctx := r.Context()
	id := r.PathValue("selection")
	_, _, err := p.fillOnboardingDetail(ctx, v.Onboarding, s, id)
	if err != nil {
		p.fail(w, r, v, "onboarding.read", err)
		return
	}
	if v.Onboarding.ContactState == "matching_authenticated_runtime_observed" || v.Onboarding.NativePhase == "verified" {
		p.setOnboardingAuth(r, s, onboardingSessionKey(id, v.Onboarding.Manifest), nil)
		v.Onboarding.AuthReady = false
	}
	p.render(w, r, v, http.StatusOK)
}

func (p *panel) onboardingAction(w http.ResponseWriter, r *http.Request, s panelSession) {
	if !panelForm(w, r, s) {
		return
	}
	v, ok := p.onboardingPage(w, r, s, "onboarding_detail")
	if !ok {
		return
	}
	id := r.PathValue("selection")
	// Error render re-reads only safe state, never copies PostForm fields.
	fail := func(err error) {
		ctx := r.Context()
		if current, valid := p.session(r); valid {
			s = current
		}
		_, _, readErr := p.fillOnboardingDetail(ctx, v.Onboarding, s, id)
		p.fail(w, r, v, "onboarding.action", errors.Join(err, readErr))
	}
	// A transport/install action uses the request's cancellable context,
	// not the short Controller database/query budget (large artifact
	// transfer and package acquisition need their native duration).
	ctx := r.Context()
	selected, manifest, err := loadOnboardingSelection(p.cfg.SSHOnboardingCatalog, id)
	if err != nil {
		fail(err)
		return
	}
	if r.PostForm.Get("manifest") != manifest {
		fail(onboardingError("selection", "catalog selection changed; review again"))
		return
	}
	key := onboardingSessionKey(id, manifest)
	action := r.PostForm.Get("action")
	if action == "forget" {
		p.setOnboardingAuth(r, s, key, nil)
		p.redirect(w, r, onboardingURL(id))
		return
	}
	o, err := newSSHOnboarding(ctx, selected)
	if err != nil {
		fail(err)
		return
	}
	if err = p.backup.store.VerifyOnboardingController(ctx, selected.ControllerEpoch); err != nil {
		fail(err)
		return
	}
	if action == "connect" || action == "credential-delete" {
		if r.PostForm.Get("confirm") != "yes" {
			fail(onboardingError("confirm", "confirm the exact selected credential action"))
			return
		}
		if action == "connect" {
			auth, e := p.connectOnboarding(ctx, r, o)
			if e != nil {
				fail(e)
				return
			}
			p.setOnboardingAuth(r, s, key, &auth)
		} else {
			if err = p.removeOnboardingCredential(ctx, r, o); err != nil {
				fail(err)
				return
			}
			// A removed selection is not a current authenticated session.
			p.setOnboardingAuth(r, s, key, nil)
		}
		p.redirect(w, r, onboardingURL(id))
		return
	}
	if !slices.Contains([]string{"identity-prepare", "identity-finalize", "preview", "prepare", "submit", "observe"}, action) {
		fail(onboardingError("action", "select a supported onboarding action"))
		return
	}
	if r.PostForm.Get("confirm") != "yes" && action != "observe" {
		fail(onboardingError("confirm", "confirm the exact selected onboarding action"))
		return
	}
	lock, err := p.lockOnboardingRecord(id)
	if err != nil {
		fail(err)
		return
	}
	defer lock.Close()
	record, err := p.readOnboardingRecord(id, manifest)
	if err != nil {
		fail(err)
		return
	}
	if r.PostForm.Get("revision") != record.Revision {
		fail(onboardingError("record", "onboarding receipt changed; review the current state"))
		return
	}
	auth, ok := s.OnboardingAuth[key]
	if !ok {
		fail(onboardingError("credential", "connect using the selected SSH credentials"))
		return
	}
	access, err := p.resolveOnboardingAccess(ctx, auth)
	if err != nil {
		fail(err)
		return
	}
	if err = o.validateAccess(access); err != nil {
		fail(err)
		return
	}
	if action == "identity-prepare" || action == "identity-finalize" {
		err = p.runOnboardingIdentityAction(ctx, lock, o, access, &record, action, r.PostForm.Get("certificate"))
	} else {
		err = p.runOnboardingAction(ctx, lock, o, access, &record, action)
	}
	if err != nil {
		fail(err)
		return
	}
	if record.Phase == "onboarding_native_verified" {
		p.setOnboardingAuth(r, s, key, nil)
	}
	p.redirect(w, r, onboardingURL(id))
}

func (p *panel) runOnboardingAction(ctx context.Context, lock *os.File, o sshOnboarding, access deployment.SSHAccess, record *panelOnboardingRecord, action string) error {
	if err := o.bindIdentityRecord(*record); err != nil {
		return err
	}
	if o.identity != nil {
		if record.Identity == nil || record.Identity.Finalized == nil {
			return onboardingError("identity", "finalize the selected Node identity before native installation")
		}
		if action != "observe" {
			g, _ := p.backup.snapshot()
			if err := o.identityRuntime(g); err != nil {
				return err
			}
			if _, _, err := o.identityCertificate(*record.Identity.Request, []byte(record.Identity.Certificate), true); err != nil {
				return err
			}
		}
	}
	write := func(phase string) error {
		record.Phase = phase
		return saveOnboardingRecord(lock, record)
	}
	store := p.backup.store
	switch action {
	case "preview":
		if !slices.Contains([]string{"onboarding_new", "onboarding_identity_finalized", "onboarding_staging", "onboarding_previewed"}, record.Phase) {
			return onboardingError("phase", "preview is not a new installation after native preparation")
		}
		if err := write("onboarding_staging"); err != nil {
			return err
		}
		stage, err := o.stage(ctx, access)
		if err != nil {
			return err
		}
		if !stage.Verified {
			return onboardingError("stage", "exact remote stage is not verified")
		}
		preview, err := o.installation(ctx, access, false)
		// Persist partial diagnostic evidence without granting preparation.
		record.Preview = &preview
		if err != nil {
			return errors.Join(err, write("onboarding_staging"))
		}
		return write("onboarding_previewed")
	case "prepare":
		if record.Phase != "onboarding_previewed" && record.Phase != "onboarding_preparing" {
			return onboardingError("phase", "review the exact preview before preparing")
		}
		if err := write("onboarding_preparing"); err != nil {
			return err
		}
		reg, err := o.registration(ctx, access)
		if err != nil {
			return err
		}
		// Retain the exact node-local registration before native
		// preparation, whose result can be lost after real effects.
		// Replay must never bind a previous installation to newly
		// observed TLS/join material.
		if err = retainOnboardingRegistration(lock, record, reg); err != nil {
			return err
		}
		prepared, err := o.installation(ctx, access, true)
		if err != nil {
			record.Preview = &prepared
			return errors.Join(err, write("onboarding_preparing"))
		}
		record.Prepared = &prepared
		return write("onboarding_prepared")
	case "submit", "observe":
		if record.Prepared == nil || record.Registration == nil {
			return onboardingError("phase", "verified preparation is required")
		}
		if err := o.validatePreparation(*record.Prepared); err != nil {
			return err
		}
		if err := o.validateRegistration(*record.Registration); err != nil {
			return err
		}
		if action == "observe" {
			if !slices.Contains([]string{"onboarding_submitting", "onboarding_submitted", "onboarding_observed", "onboarding_observation_unconfirmed"}, record.Phase) {
				return onboardingError("phase", "select a recorded submission to observe")
			}
			activation, err := o.activation(ctx, access, *record.Prepared)
			if err != nil {
				// Do not erase earlier acknowledged admission. This is
				// an uncertain native read, not proof of failed install.
				return errors.Join(err, write("onboarding_observation_unconfirmed"))
			}
			record.Activation = &activation
			if activation.Phase == "verified" {
				return write("onboarding_native_verified")
			}
			return write("onboarding_observed")
		}
		if !slices.Contains([]string{"onboarding_prepared", "onboarding_submitting", "onboarding_observed", "onboarding_observation_unconfirmed"}, record.Phase) {
			return onboardingError("phase", "observe the exact native operation before retrying")
		}
		reg, err := store.ObserveRegistration(ctx, o.selected.ControllerEpoch, *record.Registration)
		if err != nil {
			return err
		}
		if reg.State == "absent" || reg.State == "pending" {
			// The local files can change even if their configuration
			// paths have not. Reobserve before first admission or a
			// pending enrollment; enrolled replays need no join file.
			current, err := o.registration(ctx, access)
			if err != nil {
				return err
			}
			if current != *record.Registration {
				return onboardingError("registration", "selected node-local identity changed; reconcile the original selection")
			}
		}
		if err = write("onboarding_submitting"); err != nil {
			return err
		}
		if _, err = o.admitRegistration(ctx, store, *record.Registration); err != nil {
			return err
		}
		submitted, err := o.submit(ctx, store, access, *record.Prepared, *record.Registration)
		if submitted.Worker != nil || submitted.Activation != nil {
			record.Submission = &submitted
		}
		if submitted.Activation != nil && err == nil {
			record.Activation = submitted.Activation
			return write("onboarding_native_verified")
		}
		if err != nil {
			return errors.Join(err, write("onboarding_submitting"))
		}
		return write("onboarding_submitted")
	default:
		return onboardingError("action", "unknown onboarding action")
	}
}
