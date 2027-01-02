package main

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/deployment"
	"github.com/AChWorks/nodrix/internal/protocol"
)

func TestOnboardingPanelNavigation(t *testing.T) {
	cfg := panelTestConfig(t, t.TempDir())
	// These routes are local UI only; no query is sent to a database.
	client := openPanelTestClient(t, context.Background(), cfg, &backupManager{store: &controller.Store{}}, "")
	client.get("/node-onboarding", http.StatusSeeOther)
	client.login()
	raw := client.get("/node-onboarding?lang=en", http.StatusOK)
	requirePanelText(t, raw, "SSH-assisted installation")
	requirePanelText(t, raw, "Connect existing Agent")
	requirePanelText(t, raw, "Install with command")
	requirePanelText(t, raw, "Manual / Offline installation")
	requirePanelText(t, client.get("/node-onboarding/command", 200), "Install with command")
	requirePanelText(t, client.get("/node-onboarding/ssh", 200), "SSH-assisted installation")
	requirePanelText(t, raw, "/node-onboarding/ssh")
	requirePanelText(t, client.get("/node-onboarding/offline", 200), "Manual / Offline installation")
	requirePanelText(t, raw, "/nodes/register")
	requirePanelText(t, client.get("/node-onboarding/bundles", 200), "SSH-assisted installation is not configured on this Controller")
	requirePanelText(t, client.get("/node-onboarding?lang=fa", 200), "dir=\"rtl\"")
	for _, mode := range []string{"command", "ssh", "offline"} {
		filtered := client.get("/node-onboarding/bundles?lang=en&mode="+mode, http.StatusOK)
		requirePanelText(t, filtered, `<option value="`+mode+`" selected>`)
		requirePanelText(t, filtered, `<h1>Nodes</h1>`)
	}
	client.request("POST", "/node-onboarding/ssh", "application/x-www-form-urlencoded", strings.NewReader("csrf=invalid"), 403)
	client.request("POST", "/node-onboarding/bundles", "application/x-www-form-urlencoded", strings.NewReader("csrf=invalid"), 403)
	client.request("POST", "/node-onboarding/bundles/example", "application/x-www-form-urlencoded", strings.NewReader("csrf=invalid"), 403)
}

func onboardingTemplateFixture(lang, state string, authenticated bool) panelPage {
	dir := "ltr"
	if lang == "fa" {
		dir = "rtl"
	}
	entry := onboardingCatalogEntry{ID: "fixture-selection", Node: "fixture-node", Version: "fixture-version", Phase: state,
		Target: deployment.SSHPeer{Address: "127.0.0.1:22", User: "fixture", HostKeySHA256: "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"},
		Jump:   &deployment.SSHPeer{Address: "127.0.0.1:23", User: "fixture-jump", HostKeySHA256: "SHA256:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA"}}
	view := &panelOnboardingView{Selected: &entry, Manifest: protocol.Digest([]byte("fixture")), Revision: "fixture-revision", Phase: state, Ready: true,
		KeyConfigured: true, AuthReady: authenticated, TargetChoices: []controller.SSHCredentialSelection{{ID: "fixture-selection", Revision: "fixture-revision"}},
		JumpChoices: []controller.SSHCredentialSelection{{ID: "fixture-jump-selection", Revision: "fixture-jump-revision"}},
		Operation:   "fixture-install", Artifact: protocol.Digest([]byte("fixture artifact")), Configuration: protocol.Digest([]byte("fixture configuration")),
		Preview:    &onboardingPreviewView{Store: "absent", Artifact: "verified_retained", Unit: "available", Checks: []onboardingCheckView{{Name: "configuration", State: "observed"}}},
		CanPreview: state == "onboarding_new", CanPrepare: state == "onboarding_previewed", CanSubmit: state == "onboarding_prepared",
		CanObserve: state == "onboarding_submitted" || state == "onboarding_observation_unconfirmed", CanRetry: state == "onboarding_observation_unconfirmed"}
	if state == "onboarding_native_verified" {
		view.NativePhase = "verified"
		view.RegistrationState = "enrolled"
		view.ContactState = "matching_authenticated_runtime_observed"
	}
	if state == "onboarding_submitted" || state == "onboarding_observation_unconfirmed" {
		view.RegistrationState = "pending"
	}
	return panelPage{Page: "onboarding_detail", Lang: lang, Dir: dir, CSRF: "fixture-csrf", Owner: "fixture-owner", Onboarding: view}
}

func onboardingIdentityTemplateFixture(lang, state string) panelPage {
	v := onboardingTemplateFixture(lang, state, true)
	x := v.Onboarding
	if state == "create" {
		v.Page = "onboarding_catalog"
		x.Selected = nil
		x.CatalogConfigured = true
		x.ProfileConfigured = true
		x.Profiles = []onboardingProfileView{{ID: "fixture-profile", Selection: "fixture-profile:" + protocol.Digest([]byte("profile")), Version: "fixture-release", IssuerSHA256: protocol.Digest([]byte("issuer"))}}
		form := newOnboardingCreate()
		x.Create = &form
		return v
	}
	x.GeneratedIdentity = true
	x.CanPreview = state == "onboarding_identity_finalized"
	x.CanIdentityPrepare = state == "onboarding_identity_preparing"
	x.CanIdentityFinalize = state == "onboarding_identity_requested" || state == "external" || state == "onboarding_identity_finalizing"
	x.IdentityRequestSHA256 = protocol.Digest([]byte("request"))
	x.IdentityIssuerSHA256 = protocol.Digest([]byte("issuer"))
	x.IdentityIssuerExpiry = "2027-01-01T00:00:00Z"
	if state == "external" {
		x.Phase = "onboarding_identity_requested"
		x.IdentityIssuerSHA256 = ""
		x.IdentityCSR = "-----BEGIN CERTIFICATE REQUEST-----\nfixture-only\n-----END CERTIFICATE REQUEST-----"
		x.IdentityRequestJSON = "{\"fixture\":true}"
	}
	x.IdentityResponseSelected = state == "onboarding_identity_finalizing"
	x.Preview = nil
	return v
}

func TestOnboardingGeneratedTemplateStates(t *testing.T) {
	tpl, err := newPanelTemplate()
	if err != nil {
		t.Fatal(err)
	}
	for _, lang := range []string{"en", "fa"} {
		for _, state := range []string{"create", "onboarding_identity_preparing", "onboarding_identity_requested", "external", "onboarding_identity_finalizing", "onboarding_identity_finalized"} {
			var out bytes.Buffer
			v := onboardingIdentityTemplateFixture(lang, state)
			if err = tpl.ExecuteTemplate(&out, "panel.html", v); err != nil {
				t.Fatalf("%s/%s: %v", lang, state, err)
			}
			html := out.String()
			if state == "create" {
				for _, attr := range []string{`name="profile"`, `name="operation"`, `data-auth-when="jump_enabled:yes"`, `data-auth-when="issuer_mode:dedicated"`, `name="registration_expiry"`} {
					requirePanelText(t, out.Bytes(), attr)
				}
			} else {
				if strings.Contains(html, `name="action" value="preview"`) != (state == "onboarding_identity_finalized") {
					t.Fatal("native preview out of order")
				}
				if strings.Contains(html, `name="certificate"`) != (state == "external") {
					t.Fatal("unexpected certificate control")
				}
				if strings.Contains(html, `name="action" value="identity-finalize"`) != v.Onboarding.CanIdentityFinalize {
					t.Fatal("finalization action mismatch")
				}
				if strings.Contains(html, `name="action" value="identity-prepare"`) != v.Onboarding.CanIdentityPrepare {
					t.Fatal("identity preparation mismatch")
				}
			}
			if strings.Contains(html, "issuer_key") || strings.Contains(html, "PRIVATE KEY-----") {
				t.Fatal("private identity rendered")
			}
		}
	}
}

func TestOnboardingTemplateStates(t *testing.T) {
	tpl, err := newPanelTemplate()
	if err != nil {
		t.Fatal(err)
	}
	for _, lang := range []string{"en", "fa"} {
		for _, state := range []string{"onboarding_new", "onboarding_previewed", "onboarding_prepared", "onboarding_submitted", "onboarding_observation_unconfirmed", "onboarding_native_verified"} {
			var out bytes.Buffer
			v := onboardingTemplateFixture(lang, state, true)
			if err := tpl.ExecuteTemplate(&out, "panel.html", v); err != nil {
				t.Fatalf("%s/%s: %v", lang, state, err)
			}
			requirePanelText(t, out.Bytes(), "fixture-node")
			requirePanelText(t, out.Bytes(), "127.0.0.1:23")
			requirePanelText(t, out.Bytes(), panelText(lang, state))
			if state == "onboarding_native_verified" {
				requirePanelText(t, out.Bytes(), "/nodes/fixture-node")
				if strings.Contains(out.String(), "name=\"action\" value=\"submit\"") || strings.Contains(out.String(), "name=\"action\" value=\"connect\"") {
					t.Fatal("verified view exposes another install action")
				}
			} else {
				requirePanelText(t, out.Bytes(), "name=\"manifest\"")
				requirePanelText(t, out.Bytes(), "name=\"jump_mode\"")
				for _, peer := range []string{"target", "jump"} {
					for _, mode := range []string{"password", "key", "saved", "password,key"} {
						requirePanelText(t, out.Bytes(), "data-auth-when=\""+peer+"_mode:"+mode+"\"")
					}
				}
			}
		}
	}
}

func TestOnboardingDurableReceipt(t *testing.T) {
	p := panel{cfg: panelTestConfig(t, t.TempDir())}
	id, manifest := "fixture", protocol.Digest([]byte("selected manifest"))
	record, err := p.readOnboardingRecord(id, manifest)
	if err != nil || record.Phase != "onboarding_new" {
		t.Fatal("new receipt", err)
	}
	lock, err := p.lockOnboardingRecord(id)
	if err != nil {
		t.Fatal(err)
	}
	if other, err := p.lockOnboardingRecord(id); err == nil {
		other.Close()
		lock.Close()
		t.Fatal("concurrent action acquired exact lock")
	}
	record.Phase = "onboarding_staging"
	if err := saveOnboardingRecord(lock, &record); err != nil {
		lock.Close()
		t.Fatal(err)
	}
	lock.Close()
	reopened := panel{cfg: p.cfg}
	got, err := reopened.readOnboardingRecord(id, manifest)
	if err != nil || got.Revision != record.Revision || got.Phase != record.Phase {
		t.Fatal("durable readback", err)
	}
	if _, err := reopened.readOnboardingRecord(id, protocol.Digest([]byte("different manifest"))); err == nil {
		t.Fatal("changed manifest reused original receipt")
	}
	if got, err := reopened.readOnboardingRecord("another-selection", manifest); err != nil || got.Phase != "onboarding_new" {
		t.Fatal("independent selection", err)
	}
	if filepath.Dir(p.onboardingRecordDir(id)) != p.cfg.State {
		t.Fatal("unexpected receipt location")
	}
}

func TestOnboardingRegistrationSurvivesInterruptedPreparation(t *testing.T) {
	p := panel{cfg: panelTestConfig(t, t.TempDir())}
	id, manifest := "fixture", protocol.Digest([]byte("selected manifest"))
	r, err := p.readOnboardingRecord(id, manifest)
	if err != nil {
		t.Fatal(err)
	}
	lock, err := p.lockOnboardingRecord(id)
	if err != nil {
		t.Fatal(err)
	}
	r.Phase = "onboarding_preparing"
	reg := protocol.NodeRegistration{Node: "fixture", CertificateSHA256: protocol.Digest([]byte("fixture cert")), JoinSHA256: protocol.Digest([]byte("fixture join")), ExpiresAt: "2030-01-01T00:00:00Z"}
	if err = retainOnboardingRegistration(lock, &r, reg); err != nil {
		lock.Close()
		t.Fatal(err)
	}
	lock.Close()
	// A new process/session finds the same admitted preparation intent,
	// even without a successful native preparation result.
	reopened := panel{cfg: p.cfg}
	r, err = reopened.readOnboardingRecord(id, manifest)
	if err != nil || r.Registration == nil || *r.Registration != reg || r.Prepared != nil || r.Phase != "onboarding_preparing" {
		t.Fatal("lost exact pre-effect registration", err)
	}
	lock, err = reopened.lockOnboardingRecord(id)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	before := r.Revision
	changed := reg
	changed.CertificateSHA256 = protocol.Digest([]byte("different fixture cert"))
	if err = retainOnboardingRegistration(lock, &r, changed); err == nil {
		t.Fatal("accepted changed registration for previous preparation")
	}
	if err = retainOnboardingRegistration(lock, &r, reg); err != nil || r.Revision != before {
		t.Fatal("exact replay changed retained intent", err)
	}
	after, err := reopened.readOnboardingRecord(id, manifest)
	if err != nil || after.Registration == nil || *after.Registration != reg || after.Revision != before {
		t.Fatal("retained selection changed", err)
	}
}

func TestOnboardingPeerEndpointFields(t *testing.T) {
	for _, test := range []struct {
		values url.Values
		want   string
	}{
		{url.Values{"target_host": {"example.test"}, "target_port": {"2201"}}, "example.test:2201"},
		{url.Values{"target_host": {"2001:db8::1"}, "target_port": {"22"}}, "[2001:db8::1]:22"},
		{url.Values{"target_host": {"[2001:db8::1]"}, "target_port": {"2222"}}, "[2001:db8::1]:2222"},
		{url.Values{"target_address": {"legacy.example:2223"}}, "legacy.example:2223"},
		{url.Values{"target_host": {"example.test"}, "target_port": {"invalid"}}, "example.test:invalid"},
	} {
		r := httptest.NewRequest("POST", "/", strings.NewReader(test.values.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if err := r.ParseForm(); err != nil {
			t.Fatal(err)
		}
		got := onboardingCreateForm(r).Target.Address
		if got != test.want {
			t.Fatalf("got %q want %q", got, test.want)
		}
	}
	if view := sshEndpointView("[2001:db8::1]:2222"); view.Host != "2001:db8::1" || view.Port != "2222" {
		t.Fatal(view)
	}
	if view := sshEndpointView(""); view.Port != "22" || view.Host != "" {
		t.Fatal(view)
	}
}

func TestOnboardingRegistrationExpiryFields(t *testing.T) {
	for _, tc := range []struct {
		mode, value, want string
		invalid           bool
	}{
		{"", "", "", true},
		{"never", "", "", false},
		{"never", "2027-01-01T00:00:00Z", "", false},
		{"date", "2027-01-01T00:00:00Z", "2027-01-01T00:00:00Z", false},
		{"date", "2027-01-01T03:30:00+03:30", "2027-01-01T00:00:00Z", false},
		{"date", "", "", true},
		{"date", "never", "", true},
		{"unknown", "", "", true},
	} {
		got, err := onboardingRegistrationExpiry(tc.mode, tc.value)
		if (err != nil) != tc.invalid || got != tc.want {
			t.Fatal(tc, got, err)
		}
	}
	if v := registrationExpiryForm("", "2027-01-01T00:00:00Z"); v.Mode != "date" || v.Date != "2027-01-01T00:00:00" {
		t.Fatal(v)
	}
	if v := registrationExpiryForm("date", ""); v.Mode != "date" || v.Date != "" {
		t.Fatal("invalid custom date selection silently reset", v)
	}
}

// Retained SSH results use the same fixed, localized reason without
// treating a lost response or success as a confirmed certificate failure.
func TestSSHIdentityFailurePresentation(t *testing.T) {
	tpl, err := newPanelTemplate()
	if err != nil {
		t.Fatal(err)
	}
	for _, lang := range []string{"en", "fa"} {
		for _, state := range []string{"onboarding_ssh_failed", "onboarding_ssh_unconfirmed", "onboarding_ssh_completed"} {
			for _, code := range []string{deployment.SSHInstallCertificateNotYetValid, deployment.SSHInstallCertificateExpired} {
				v := onboardingIdentityTemplateFixture(lang, "create")
				v.Page = "onboarding_ssh"
				receipt := &independentSSHReceipt{State: state, Attempt: 1, FailureStage: "deployment.ssh.identity." + code + "/deployment.ssh.exit", FailureClass: "native_failure"}
				v.Onboarding.Independent = &panelIndependentView{Mode: "ssh", ID: "fixture", Node: "fixture-node", State: "onboarding_new", SSHResult: receipt}
				var out bytes.Buffer
				if err := tpl.ExecuteTemplate(&out, "panel.html", v); err != nil {
					t.Fatal(err)
				}
				want := state == "onboarding_ssh_failed"
				if strings.Contains(out.String(), panelText(lang, "onboarding_ssh_"+code)) != want {
					t.Fatal(lang, state, code, "certificate reason differs")
				}
			}
		}
	}
}

// The exact revision must be submitted, never silently replace a previously
// selected stale profile. Multiple compatible profiles remain explicit.
func TestOnboardingProfileSelectionContract(t *testing.T) {
	tpl, err := newPanelTemplate()
	if err != nil {
		t.Fatal(err)
	}
	profiles := []onboardingProfileView{
		{ID: "one", Selection: "one:current-revision", Version: "v1", IssuerSHA256: "issuer"},
		{ID: "two", Selection: "two:current-revision", Version: "v2", IssuerSHA256: "issuer"},
	}
	for _, test := range []struct {
		name     string
		profiles []onboardingProfileView
		selected string
		auto     bool
	}{
		{"single", profiles[:1], "", true},
		{"single-retained", profiles[:1], profiles[0].Selection, true},
		{"stale", profiles[:1], "one:old-revision", false},
		{"multiple", profiles, "", false},
		{"multiple-retained", profiles, profiles[1].Selection, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			for _, lang := range []string{"en", "fa"} {
				var out bytes.Buffer
				err := tpl.ExecuteTemplate(&out, "onboarding_profile_selection", map[string]any{"lang": lang, "profiles": test.profiles, "selected": test.selected})
				if err != nil {
					t.Fatal(err)
				}
				raw := out.String()
				if test.auto {
					requirePanelText(t, out.Bytes(), `type="hidden" name="profile" value="one:current-revision"`)
					requirePanelText(t, out.Bytes(), `data-profile-summary`)
					if strings.Contains(raw, `<select name="profile"`) {
						t.Fatal("unexpected profile selection")
					}
				} else {
					requirePanelText(t, out.Bytes(), `<select name="profile" required>`)
					if strings.Contains(raw, `type="hidden" name="profile"`) {
						t.Fatal("profile auto-selected")
					}
					if test.name == "stale" && strings.Contains(raw, `value="one:current-revision" selected`) {
						t.Fatal("stale revision implicitly replaced")
					}
					if test.name == "multiple-retained" {
						requirePanelText(t, out.Bytes(), `value="two:current-revision" selected`)
					}
				}
			}
		})
	}
}
