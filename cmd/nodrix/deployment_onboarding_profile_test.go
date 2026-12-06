package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"github.com/AChWorks/nodrix/internal/artifact"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/deployment"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// Local composition using the exact selected stage and native CLI
// contract. No SSH, HTTP action, host unit, guest or OS authority.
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
			profile := localOnboardingProfile{Version: "fixture", BinarySource: native.artifactSource, BinaryIdentity: native.input.Artifact, ConfigTemplate: f.template, UnitSource: native.unitSource, UnitPath: native.fragment, Store: native.input.Store, RemoteParent: f.dir, IdentityDirectory: identity, Binding: binding}
			if dedicated {
				profile.IssuerCertificate, profile.IssuerKey = f.issuerCert, f.issuerKey
			}
			profileFile := filepath.Join(profiles, "fixture.json")
			f.writeJSON(profileFile, profile)
			controller, err := loadControllerRuntime(f.controller)
			if err != nil {
				t.Fatal(err)
			}
			g := backupGenerationFor(controller.config, controller.material)
			r, err := resolveOnboardingProfile(profiles, "fixture", g)
			if err != nil {
				t.Fatal(err)
			}
			if (r.IssuerSHA256 != "") != dedicated {
				t.Fatal("issuer selection differs")
			}
			now := time.Now().UTC()
			peer := deployment.SSHPeer{Address: "127.0.0.1:22", User: "fixture", HostKeySHA256: "SHA256:" + base64.RawStdEncoding.EncodeToString(make([]byte, 32))}
			in := onboardingProfileInput{Operation: "fixture-install", Node: "selected-node", Target: peer, RegistrationExpiresAt: now.Add(10 * time.Minute).Format(time.RFC3339), UseIssuer: dedicated, CertificateNotAfter: now.Add(20 * time.Minute).Format(time.RFC3339)}
			panel := panel{cfg: panelTestConfig(t, t.TempDir())}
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
			// Changing referenced profile content invalidates the old
			// browser selection without overwriting its retained stage.
			f.write(native.unitSource, append(native.rawUnit, '\n'))
			after, err := resolveOnboardingProfile(profiles, "fixture", g)
			if err != nil || after.Revision == r.Revision {
				t.Fatal("profile source revision unchanged", err)
			}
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
			if err = recovered.validatePreparation(prepared); err != nil {
				t.Fatal(err)
			}
			replay, err := native.run(recovered.install, "install-prepare")
			if err != nil || replay.Worker == nil || prepared.Worker == nil || *replay.Worker != *prepared.Worker {
				t.Fatal("generated native replay", err)
			}
		})
	}
}
