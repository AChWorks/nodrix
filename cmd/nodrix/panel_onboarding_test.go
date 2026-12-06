package main

import (
	"bytes"
	"context"
	"net/http"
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
	requirePanelText(t, raw, "Manual / existing Agent")
	requirePanelText(t, raw, "/nodes/register")
	requirePanelText(t, client.get("/node-onboarding/bundles", 200), "SSH onboarding catalog is not configured")
	requirePanelText(t, client.get("/node-onboarding?lang=fa", 200), "dir=\"rtl\"")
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
