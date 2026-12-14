package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/artifact"
	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/deployment"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// Local composition using the exact selected stage, private HTTP
// read/validation and native CLI contracts. No SSH connections,
// database writes, real host units, guest changes or added authority.
func TestGeneratedOnboardingProfileIdentity(t *testing.T) {
	qualifyGeneratedOnboardingProfile(t, "", artifact.Identity{})
}

func TestGeneratedOnboardingCandidateCLI(t *testing.T) {
	binary, digest := os.Getenv("NODRIX_TEST_INSTALL_BINARY"), os.Getenv("NODRIX_TEST_INSTALL_SHA256")
	if binary == "" && digest == "" {
		t.Skip("select exact private candidate executable")
	}
	if !filepath.IsAbs(binary) || !protocol.ValidDigest(digest) {
		t.Fatal("exact private candidate selection required")
	}
	observed, err := deployment.Observe(context.Background(), binary, nil)
	if err != nil || observed.Disk.State != "observed" || observed.Disk.File == nil || observed.Disk.File.SHA256 != digest {
		t.Fatal("candidate identity differs", err)
	}
	qualifyGeneratedOnboardingProfile(t, binary, observed.Disk.File.Identity)
}

func qualifyGeneratedOnboardingProfile(t *testing.T, binary string, binaryIdentity artifact.Identity) {
	for _, dedicated := range []bool{true, false} {
		t.Run(map[bool]string{true: "dedicated", false: "external"}[dedicated], func(t *testing.T) {
			ctx := context.Background()
			f, native := newIdentityFixture(t), newInstallFixture(t)
			identity := filepath.Join(f.dir, "node-identity")
			native.write(native.unitSource, bytes.ReplaceAll(native.rawUnit, []byte(native.config), []byte(filepath.Join(identity, nodeIdentityConfig))), 0600)
			binding := native.input.Activation.Binding
			binding.Config = ""
			bus, err := os.ReadFile(binding.Busctl)
			if err != nil {
				t.Fatal(err)
			}
			native.write(binding.Busctl, bytes.ReplaceAll(bus, []byte(native.config), []byte(filepath.Join(identity, nodeIdentityConfig))), 0700)
			if binary != "" {
				native.artifactSource, native.input.Artifact = binary, binaryIdentity
			}
			profiles, catalog := filepath.Join(f.dir, "profiles"), filepath.Join(f.dir, "catalog")
			if err := os.Mkdir(profiles, 0700); err != nil {
				t.Fatal(err)
			}
			enableOnBoot := true
			profile := localOnboardingProfile{EnableOnBoot: &enableOnBoot, Version: "fixture", BinarySource: native.artifactSource, BinaryIdentity: native.input.Artifact, ConfigTemplate: f.template, UnitSource: native.unitSource, UnitPath: native.fragment, Store: native.input.Store, RemoteParent: f.dir, IdentityDirectory: identity, Binding: binding}
			if dedicated {
				profile.IssuerCertificate, profile.IssuerKey = f.issuerCert, f.issuerKey
			}
			profileFile := filepath.Join(profiles, "fixture.json")
			f.writeJSON(profileFile, profile)
			runtime, err := loadControllerRuntime(f.controller)
			if err != nil {
				t.Fatal(err)
			}
			g := backupGenerationFor(runtime.config, runtime.material)
			r, err := resolveOnboardingProfile(profiles, "fixture", g)
			if err != nil {
				t.Fatal(err)
			}
			if (r.IssuerSHA256 != "") != dedicated {
				t.Fatal("issuer selection differs")
			}
			now := time.Now().UTC()
			peer := deployment.SSHPeer{Address: "127.0.0.1:22", User: "fixture", HostKeySHA256: "SHA256:" + base64.RawStdEncoding.EncodeToString(make([]byte, 32))}
			cfg := panelTestConfig(t, t.TempDir())
			cfg.SSHOnboardingProfiles, cfg.SSHOnboardingCatalog = profiles, catalog
			// Read-only catalog and pre-publication validation use the real
			// HTTP handler. The unused Store is deliberately not connected:
			// no database or valid remote-effecting action is exercised here.
			manager := &backupManager{store: &controller.Store{}, current: g}
			web := openPanelTestClient(t, ctx, cfg, manager, "")
			web.login()
			const catalogRoute = "/node-onboarding/bundles"
			rawForm := web.get(catalogRoute+"?lang=en", http.StatusOK)
			operation := regexp.MustCompile("name=\"operation\" value=\"([^\"]+)\"").FindSubmatch(rawForm)
			if len(operation) != 2 {
				t.Fatal("missing generated profile form operation")
			}
			requirePanelText(t, rawForm, "value=\"fixture:"+r.Revision+"\"")
			requirePanelText(t, web.get(catalogRoute+"?lang=fa", http.StatusOK), "lang=\"fa\" dir=\"rtl\"")
			mode := "manual"
			if dedicated {
				mode = "dedicated"
			}
			fields := url.Values{
				"operation": {string(operation[1])}, "profile": {"fixture:" + r.Revision},
				"node": {"selected-node"}, "target_address": {peer.Address}, "target_user": {peer.User}, "target_host_key": {peer.HostKeySHA256},
				"jump_enabled": {"no"}, "issuer_mode": {mode}, "confirm": {"yes"},
				"registration_expiry_mode": {"date"},
				"registration_expiry":      {now.Add(10 * time.Minute).Format("2006-01-02T15:04")},
				"certificate_expiry":       {now.Add(20 * time.Minute).Format("2006-01-02T15:04:05")},
			}
			f.absent(catalog, identity, native.input.Store, native.fragment)
			// Exercise the actual browser-form parser and UTC conversion;
			// the valid selected input is handed to the existing local
			// compiler below, not submitted to a live Controller.
			request, err := http.NewRequest(http.MethodPost, catalogRoute, strings.NewReader(fields.Encode()))
			if err != nil {
				t.Fatal(err)
			}
			request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			if err = request.ParseForm(); err != nil {
				t.Fatal(err)
			}
			form := onboardingCreateForm(request)
			regExpiry, err := onboardingRegistrationExpiry(form.RegistrationExpiryMode, form.RegistrationExpiry)
			if err != nil {
				t.Fatal(err)
			}
			certExpiry, err := onboardingUTC(form.CertificateExpiry)
			if err != nil {
				t.Fatal(err)
			}
			in := onboardingProfileInput{Operation: "install-" + form.Operation, Node: form.Node, Target: form.Target, RegistrationExpiresAt: regExpiry, UseIssuer: form.IssuerMode == "dedicated", CertificateNotAfter: certExpiry}
			if in.Node != "selected-node" || in.Target != peer || in.UseIssuer != dedicated || form.JumpEnabled != "no" || form.Profile != "fixture:"+r.Revision || regExpiry != now.Add(10*time.Minute).Truncate(time.Minute).Format(time.RFC3339) || certExpiry != now.Add(20*time.Minute).Truncate(time.Second).Format(time.RFC3339) {
				t.Fatal("browser profile input or UTC binding differs")
			}
			// Reject before Store access: independently selected profile
			// revision is stale. A GET/invalid POST must publish nothing.
			originalUnit, err := os.ReadFile(native.unitSource)
			if err != nil {
				t.Fatal(err)
			}
			native.write(native.unitSource, append(bytes.Clone(originalUnit), '\n'), 0600)
			updated, err := resolveOnboardingProfile(profiles, "fixture", g)
			if err != nil || updated.Revision == r.Revision {
				t.Fatal("profile revision did not follow changed source", err)
			}
			stale := url.Values{}
			for k, v := range fields {
				stale[k] = append([]string(nil), v...)
			}
			rejected, _ := web.post(catalogRoute, stale, http.StatusUnprocessableEntity)
			requirePanelText(t, rejected, "fixture:"+updated.Revision)
			f.absent(catalog, identity, native.input.Store, native.fragment,
				filepath.Join(cfg.State, "onboarding-auto-"+form.Operation))
			native.write(native.unitSource, originalUnit, 0600)
			restored, err := resolveOnboardingProfile(profiles, "fixture", g)
			if err != nil || restored.Revision != r.Revision {
				t.Fatal("exact restored profile revision differs", err)
			}
			panel := panel{cfg: cfg, backup: manager}
			lock, err := panel.lockOnboardingRecord("fixture")
			if err != nil {
				t.Fatal(err)
			}
			defer lock.Close()
			selected, sources, cleanup, err := compileOnboardingProfile(ctx, r, in, filepath.Join(lock.Name(), "stage"))
			if err != nil {
				t.Fatal(err)
			}
			defer cleanup()
			if err = publishOnboardingSelection(ctx, catalog, "fixture", selected, sources, io.Discard); err != nil {
				t.Fatal(err)
			}
			if err = publishOnboardingSelection(ctx, catalog, "fixture", selected, sources, io.Discard); err != nil {
				t.Fatal("exact replay", err)
			}
			got, manifest, err := loadOnboardingSelection(catalog, "fixture")
			if err != nil {
				t.Fatal(err)
			}
			o, err := newSSHOnboarding(ctx, got)
			if err != nil {
				t.Fatal(err)
			}
			f.absent(identity, selected.RemoteStage.Directory, native.input.Store, native.fragment)
			// Read the actual catalog and detail after local publication;
			// no registration exists, so no Store query is made.
			route := onboardingURL("fixture")
			requirePanelText(t, web.get(catalogRoute, http.StatusOK), route)
			requirePanelText(t, web.get(route+"?lang=en", http.StatusOK), panelText("en", "onboarding_new"))
			checkIdentityView := func(phase string, preview, prepare, finalize, response bool, csr string) {
				t.Helper()
				v := &panelOnboardingView{}
				// Reopen from durable files rather than passing the
				// in-memory receipt to the view under test.
				if _, record, e := panel.fillOnboardingDetail(ctx, v, panelSession{}, "fixture"); e != nil || record.Phase != phase {
					t.Fatalf("local generated view %s: %v", phase, e)
				}
				if !v.Ready || !v.GeneratedIdentity || v.CanPreview != preview || v.CanIdentityPrepare != prepare || v.CanIdentityFinalize != finalize || v.IdentityResponseSelected != response || v.CanPrepare || v.CanSubmit || v.CanObserve || v.CanRetry || v.IdentityCSR != csr {
					t.Fatalf("unexpected generated view capabilities for %s", phase)
				}
				requirePanelText(t, web.get(route+"?lang=fa", http.StatusOK), panelText("fa", phase))
			}
			checkIdentityView("onboarding_new", false, true, false, false, "")
			// Copy only the explicitly selected public fixture files locally
			// to model a verified stage without contacting a remote host.
			if _, err = deployment.Stage(ctx, selected.RemoteStage.Directory, selected.RemoteStage.Selection, sources); err != nil {
				t.Fatal(err)
			}
			if binary != "" {
				f.binary = filepath.Join(selected.RemoteStage.Directory, selected.Executable)
				native.binary = f.binary
			}
			var plan localNodeIdentityPlan
			if err = readSelectedConfig(filepath.Join(selected.RemoteStage.Directory, identityPrepareMember), &plan); err != nil {
				t.Fatal(err)
			}
			wrong := *plan.ExpectedUID + 1
			bad := plan
			bad.ExpectedUID = &wrong
			if _, err = prepareNodeIdentity(ctx, bad); err == nil {
				t.Fatal("wrong native account accepted")
			}
			f.absent(identity)
			var req localNodeIdentityResult
			if err = f.run("node-identity-prepare", plan, &req); err != nil {
				t.Fatal(err)
			}
			if _, _, err = o.identityRequest(req); err != nil {
				t.Fatal(err)
			}
			if req.Request.Configuration != o.install.ExpectedConfiguration || req.Request.Node != in.Node {
				t.Fatal("config identity differs")
			}
			var again localNodeIdentityResult
			if err = f.run("node-identity-prepare", plan, &again); err != nil || again != req {
				t.Fatal("identity replay differs", err)
			}
			changed := req
			changed.Request.JoinSHA256 = protocol.Digest([]byte("different"))
			if _, _, err = o.identityRequest(changed); err == nil {
				t.Fatal("changed request accepted")
			}
			requested := panelOnboardingRecord{Manifest: manifest, Phase: "onboarding_identity_requested", Identity: &panelOnboardingIdentityRecord{Request: &req}}
			if err = saveOnboardingRecord(lock, &requested); err != nil {
				t.Fatal(err)
			}
			csr := ""
			if !dedicated {
				csr = req.Request.CSR
			}
			checkIdentityView("onboarding_identity_requested", false, false, true, false, csr)
			var cert []byte
			if dedicated {
				cert, err = o.issueIdentity(ctx, g, lock.Name(), req)
				if err != nil {
					t.Fatal(err)
				}
				replay, e := o.issueIdentity(ctx, g, lock.Name(), req)
				if e != nil || !bytes.Equal(replay, cert) {
					t.Fatal("issuance replay changed", e)
				}
			} else {
				if _, err = o.issueIdentity(ctx, g, lock.Name(), req); err == nil {
					t.Fatal("implicit issuer accepted")
				}
				i := f.issue(plan, req, "external-issuer")
				var receipt clientIssueResult
				if err = f.run("node-client-issue", i, &receipt); err != nil {
					t.Fatal(err)
				}
				cert, err = readIdentityPrivate(filepath.Join(i.Directory, nodeIdentityCert))
				if err != nil {
					t.Fatal(err)
				}
			}
			cert, _, err = o.identityCertificate(req, cert, true)
			if err != nil {
				t.Fatal(err)
			}
			state := panelOnboardingRecord{Manifest: manifest, Phase: "onboarding_identity_finalizing", Identity: &panelOnboardingIdentityRecord{Request: &req, Certificate: string(cert)}}
			if err = saveOnboardingRecord(lock, &state); err != nil {
				t.Fatal(err)
			}
			retained, err := panel.readOnboardingRecord("fixture", manifest)
			if err != nil || o.bindIdentityRecord(retained) != nil {
				t.Fatal("public intent not recoverable", err)
			}
			checkIdentityView("onboarding_identity_finalizing", false, false, true, true, csr)
			responseDir := filepath.Join(lock.Name(), "identity-response")
			response, err := o.stageIdentityResponse(ctx, responseDir, req, string(cert))
			if err != nil {
				t.Fatal(err)
			}
			responseAgain, err := o.stageIdentityResponse(ctx, responseDir, req, string(cert))
			if err != nil || responseAgain.Directory != response.Directory {
				t.Fatal("response replay", err)
			}
			sources2 := map[string]string{}
			for _, m := range response.Selection.Members {
				sources2[m.Name] = filepath.Join(responseDir, m.Name)
			}
			if _, err = deployment.Stage(ctx, response.Directory, response.Selection, sources2); err != nil {
				t.Fatal(err)
			}
			var final localNodeFinalizePlan
			if err = readSelectedConfig(filepath.Join(response.Directory, "identity-finalize.json"), &final); err != nil {
				t.Fatal(err)
			}
			var result localNodeFinalizeResult
			if err = f.run("node-identity-finalize", final, &result); err != nil {
				t.Fatal(err)
			}
			if err = o.validateIdentityReceipt(req, string(cert), result); err != nil {
				t.Fatal(err)
			}
			state.Phase = "onboarding_identity_finalized"
			state.Identity.Finalized = &result
			state.Registration = &result.Registration
			if err = saveOnboardingRecord(lock, &state); err != nil {
				t.Fatal(err)
			}
			retained, err = panel.readOnboardingRecord("fixture", manifest)
			if err != nil {
				t.Fatal(err)
			}
			recovered, err := newSSHOnboarding(ctx, got)
			if err != nil {
				t.Fatal(err)
			}
			if err = recovered.bindIdentityRecord(retained); err != nil {
				t.Fatal(err)
			}
			// Finalized readback requires a real registration Store for the
			// full page; test its local identity projection independently.
			v := &panelOnboardingView{}
			panel.fillOnboardingIdentity(v, recovered, retained)
			if !v.GeneratedIdentity || !v.CanPreview || v.CanIdentityPrepare || v.CanIdentityFinalize || !v.IdentityResponseSelected || v.IdentityRequestSHA256 != req.RequestSHA256 || v.IdentityCSR != "" {
				t.Fatal("finalized local identity view did not allow native preview")
			}
			reg, err := prepareLocalEnrollment(ctx, recovered.enroll)
			if err != nil || reg != result.Registration || recovered.validateRegistration(reg) != nil {
				t.Fatal("ordinary enrollment contract", err)
			}
			reg.JoinSHA256 = protocol.Digest([]byte("different"))
			if recovered.validateRegistration(reg) == nil {
				t.Fatal("different admission accepted")
			}
			badRecord := retained
			badRecord.Registration = &reg
			if recovered.bindIdentityRecord(badRecord) == nil {
				t.Fatal("different durable registration accepted")
			}
			// A mismatched final receipt must not enable a fresh local
			// view, even if its outer manifest/revision remains valid.
			if err = saveOnboardingRecord(lock, &badRecord); err != nil {
				t.Fatal(err)
			}
			if _, _, err = panel.fillOnboardingDetail(ctx, &panelOnboardingView{}, panelSession{}, "fixture"); err == nil {
				t.Fatal("mismatched finalized record accepted by view")
			}
			if err = saveOnboardingRecord(lock, &retained); err != nil {
				t.Fatal(err)
			}
			// Exact generated config and receipt are accepted by the ordinary
			// enrollment consumer. TLS handshakes are tested by the existing
			// identity suite; no real native effect is made by this test.
			join, err := readIdentityPrivate(filepath.Join(identity, nodeIdentityJoin))
			if err != nil {
				t.Fatal(err)
			}
			for _, dir := range []string{selected.LocalStage, responseDir} {
				entries, err := os.ReadDir(dir)
				if err != nil {
					t.Fatal(err)
				}
				for _, entry := range entries {
					if entry.Name() == selected.Executable {
						continue
					}
					raw, err := os.ReadFile(filepath.Join(dir, entry.Name()))
					if err != nil {
						t.Fatal(err)
					}
					if bytes.Contains(raw, join) || bytes.Contains(raw, []byte("PRIVATE KEY")) {
						t.Fatal("private identity entered selected stage")
					}
				}
			}
			raw, err := json.Marshal(retained)
			if err != nil || bytes.Contains(raw, join) || bytes.Contains(raw, []byte("PRIVATE KEY")) {
				t.Fatal("private identity entered receipt", err)
			}
			// The exact published selection remains immutable independently
			// of later profile edits.
			changedSelection := got
			changedSelection.Node = "other"
			if publishOnboardingSelection(ctx, catalog, "fixture", changedSelection, sources, io.Discard) == nil {
				t.Fatal("changed selection accepted")
			}
			native.absent(native.input.Store, native.fragment, native.reloadLog)
			// The existing native-manager fixture consumes the exact
			// generated plan. This is preparation, not real activation.
			preview, err := native.run(recovered.install, "install-preview")
			if err != nil || preview.Inspection.StoreState != "absent" || preview.Update.Plan != nil {
				t.Fatal("generated preview", err)
			}
			native.absent(native.input.Store, native.fragment, native.reloadLog)
			prepared, err := native.run(recovered.install, "install-prepare")
			if err != nil {
				t.Fatal("generated native preparation", err)
			}
			native.assertPrepared(prepared)
			if !recovered.install.Activation.EnableOnBoot || !prepared.Update.Plan.EnableOnBoot || !prepared.Update.Plan.ExpectedRequest.EnableOnBoot {
				t.Fatal("ordinary SSH first installation lost its boot enablement selection")
			}
			changedBoot := *prepared.Update.Plan
			changedBoot.EnableOnBoot = false
			changedPreparation := prepared
			changedPreparation.Update.Plan = &changedBoot
			if recovered.validatePreparation(changedPreparation) == nil {
				t.Fatal("changed boot enablement selection accepted")
			}
			if err = recovered.validatePreparation(prepared); err != nil {
				t.Fatal(err)
			}
			replay, err := native.run(recovered.install, "install-prepare")
			if err != nil || replay.Worker == nil || prepared.Worker == nil || *replay.Worker != *prepared.Worker {
				t.Fatal("generated native replay", err)
			}
			t.Log("LOCAL_GENERATED_PROFILE_CONTRACT_PASS catalog/read-only HTTP and stale rejection, UTC input, durable identity views and local preparation; no SSH/DB/installed activation")
		})
	}
}
