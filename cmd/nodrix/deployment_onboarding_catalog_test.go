package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/deployment"
)

func TestLocalOnboardingCatalogPublication(t *testing.T) {
	f := newInstallFixture(t)
	f.input.RetainWorkerPlan = true
	f.input.ExpectedConfiguration = installIdentity(f.rawConfig)
	enrollment := localLifecyclePlan{Binding: &f.input.Activation.Binding, RegistrationExpiresAt: time.Now().Add(time.Hour).UTC().Format(time.RFC3339), RegistrationEpoch: "fixture-epoch", ExpectedConfiguration: f.input.ExpectedConfiguration}
	rawInstall, err := json.Marshal(f.input)
	if err != nil {
		t.Fatal(err)
	}
	rawEnrollment, err := json.Marshal(enrollment)
	if err != nil {
		t.Fatal(err)
	}
	ip, ep := filepath.Join(f.dir, "install-plan.json"), filepath.Join(f.dir, "enrollment.json")
	f.write(ip, rawInstall, 0600)
	f.write(ep, rawEnrollment, 0600)
	p := localOnboardingPublishPlan{
		Catalog: filepath.Join(f.dir, "catalog"), ID: "example",
		Selection: &sshOnboardingSelection{
			LocalStage: filepath.Join(f.dir, "local-stage"),
			RemoteStage: deployment.SSHStageSelection{Directory: filepath.Join(f.dir, "remote-stage"), Selection: deployment.Selection{
				Component: "nodrix", Version: "example", Members: []deployment.Member{
					{Name: "nodrix", Identity: f.input.Artifact, Executable: true},
					{Name: "install-plan.json", Identity: installIdentity(rawInstall)},
					{Name: "enrollment.json", Identity: installIdentity(rawEnrollment)},
				},
			}},
			Executable: "nodrix", InstallPlan: "install-plan.json", EnrollmentPlan: "enrollment.json", Node: "fixture-node", ControllerEpoch: "fixture-epoch",
			TargetPeer: deployment.SSHPeer{Address: "127.0.0.1:22", User: "fixture", HostKeySHA256: "SHA256:" + base64.RawStdEncoding.EncodeToString(make([]byte, 32))},
		},
		Sources: map[string]string{"nodrix": f.artifactSource, "install-plan.json": ip, "enrollment.json": ep},
	}
	path := filepath.Join(f.dir, "publish.json")
	publish := func() error {
		raw, err := json.Marshal(p)
		if err != nil {
			return err
		}
		f.write(path, raw, 0600)
		var out bytes.Buffer
		return runLocalLifecycle(context.Background(), []string{"-action", "ssh-onboarding-stage", "-plan", path}, &out)
	}
	if err := publish(); err != nil {
		t.Fatal(err)
	}
	_, revision, err := loadOnboardingSelection(p.Catalog, p.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := publish(); err != nil {
		t.Fatal("exact publication replay", err)
	}
	p.Selection.Node = "different-node"
	if err := publish(); err == nil {
		t.Fatal("changed catalog identity replaced")
	}
	got, after, err := loadOnboardingSelection(p.Catalog, p.ID)
	if err != nil || after != revision || got.Node != "fixture-node" {
		t.Fatal("original catalog entry lost", err)
	}
	f.absent(f.input.Store, f.fragment, f.reloadLog, p.Selection.RemoteStage.Directory)
	if st, err := os.Stat(filepath.Join(p.Catalog, p.ID, "selection.json")); err != nil || st.Mode().Perm() != 0600 {
		t.Fatal("catalog metadata permissions", err)
	}
}

func TestPreparedOnboardingBundlePublication(t *testing.T) {
	for _, stageConfig := range []bool{false, true} {
		t.Run(map[bool]string{false: "existing-config", true: "staged-config"}[stageConfig], func(t *testing.T) {
			f := newInstallFixture(t)
			remote := filepath.Join(f.dir, "remote-stage")
			binding := f.input.Activation.Binding
			if stageConfig {
				binding.Config = filepath.Join(remote, "agent.json")
				f.write(f.unitSource, bytes.ReplaceAll(f.rawUnit, []byte(f.config), []byte(binding.Config)), 0600)
			}
			bundle := localOnboardingBundle{
				LocalStage: filepath.Join(f.dir, "stage"), RemoteDirectory: remote, Version: "fixture-build",
				BinarySource: f.artifactSource, BinaryIdentity: f.input.Artifact, ConfigurationSource: f.config,
				StageConfiguration: stageConfig, UnitSource: f.unitSource, UnitPath: f.fragment, Store: f.input.Store,
				Operation: "first-install", Binding: binding, RegistrationExpiresAt: time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
				TargetPeer: deployment.SSHPeer{Address: "127.0.0.1:22", User: "fixture", HostKeySHA256: "SHA256:" + base64.RawStdEncoding.EncodeToString(make([]byte, 32))},
			}
			p := localOnboardingPublishPlan{Catalog: filepath.Join(f.dir, "catalog"), ID: "example", Prepared: &bundle}
			path := filepath.Join(f.dir, "publish.json")
			publish := func() error {
				raw, err := json.Marshal(p)
				if err != nil {
					return err
				}
				f.write(path, raw, 0600)
				var out bytes.Buffer
				return runLocalLifecycle(context.Background(), []string{"-action", "ssh-onboarding-stage", "-plan", path}, &out)
			}
			if err := publish(); err != nil {
				t.Fatal(err)
			}
			selected, revision, err := loadOnboardingSelection(p.Catalog, p.ID)
			if err != nil {
				t.Fatal(err)
			}
			o, err := newSSHOnboarding(context.Background(), selected)
			if err != nil {
				t.Fatal(err)
			}
			if selected.Node != "fixture-node" || selected.ControllerEpoch != "fixture-epoch" || o.worker.Worker != bundle.BinaryIdentity ||
				o.install.ExpectedConfiguration != installIdentity(f.rawConfig) || o.install.ExpectedConfiguration != o.enroll.ExpectedConfiguration ||
				o.install.Activation.Binding.Config != binding.Config || o.enroll.Binding.Config != binding.Config ||
				o.enroll.RegistrationExpiresAt != bundle.RegistrationExpiresAt || !o.install.RetainWorkerPlan {
				t.Fatal("derived exact binding differs")
			}
			if stageConfig {
				raw, err := os.ReadFile(filepath.Join(bundle.LocalStage, "agent.json"))
				if err != nil || !bytes.Equal(raw, f.rawConfig) {
					t.Fatal("staged configuration differs", err)
				}
			} else {
				f.absent(filepath.Join(bundle.LocalStage, "agent.json"))
			}
			// Identical inputs yield the same immutable selection and can
			// be replayed without creating a different local bundle.
			if err := publish(); err != nil {
				t.Fatal("exact publication replay", err)
			}
			_, again, err := loadOnboardingSelection(p.Catalog, p.ID)
			if err != nil || again != revision {
				t.Fatal("changed revision", err)
			}
			originalStage := bundle.LocalStage
			bundle.LocalStage = filepath.Join(f.dir, "changed-stage")
			if err := publish(); err == nil {
				t.Fatal("changed selection replaced existing ID")
			}
			f.absent(bundle.LocalStage)
			bundle.LocalStage = originalStage
			// An independently selected but wrong executable digest cannot
			// be replaced by the source's locally calculated identity.
			p.ID = "different-entry"
			bundle.LocalStage = filepath.Join(f.dir, "wrong-digest-stage")
			bundle.BinaryIdentity.SHA256 = installIdentity([]byte("different bytes")).SHA256
			if err := publish(); err == nil {
				t.Fatal("unverified binary accepted")
			}
			f.absent(bundle.LocalStage, filepath.Join(p.Catalog, p.ID), bundle.RemoteDirectory, bundle.Store, bundle.UnitPath)
		})
	}
}

// Compile the local bundle and consume its generated plan using the
// established native-manager fixture. This tests the local installer
// contract, not an SSH/browser workflow or a real host manager.
func TestCompiledBundleNativeLocalPreparation(t *testing.T) {
	f := newInstallFixture(t)
	stage := filepath.Join(f.dir, "selected-stage")
	bundle := localOnboardingBundle{
		LocalStage: stage, RemoteDirectory: stage, Version: "fixture",
		BinarySource: f.artifactSource, BinaryIdentity: f.input.Artifact, ConfigurationSource: f.config,
		UnitSource: f.unitSource, UnitPath: f.fragment, Store: f.input.Store,
		Operation: f.input.Activation.Operation, Binding: f.input.Activation.Binding,
		RegistrationExpiresAt: time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
		TargetPeer:            deployment.SSHPeer{Address: "127.0.0.1:22", User: "fixture", HostKeySHA256: "SHA256:" + base64.RawStdEncoding.EncodeToString(make([]byte, 32))},
	}
	p := localOnboardingPublishPlan{Catalog: filepath.Join(f.dir, "catalog"), ID: "fixture", Prepared: &bundle}
	raw, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(f.dir, "publish.json")
	f.write(path, raw, 0600)
	var out bytes.Buffer
	if err = runLocalLifecycle(context.Background(), []string{"-action", "ssh-onboarding-stage", "-plan", path}, &out); err != nil {
		t.Fatal(err)
	}
	selected, _, err := loadOnboardingSelection(p.Catalog, p.ID)
	if err != nil {
		t.Fatal(err)
	}
	o, err := newSSHOnboarding(context.Background(), selected)
	if err != nil {
		t.Fatal(err)
	}
	run := func(action string) (v localInstallationPreparation, err error) {
		out.Reset()
		err = runLocalLifecycle(context.Background(), []string{"-action", action, "-plan", filepath.Join(stage, selected.InstallPlan)}, &out)
		if err != nil {
			return v, err
		}
		err = decodeConfig(&out, &v)
		return
	}
	preview, err := run("install-preview")
	if err != nil || preview.Inspection.StoreState != "absent" || preview.Update.Plan != nil {
		t.Fatal("generated plan preview", err)
	}
	f.absent(f.input.Store, f.fragment, f.reloadLog)
	prepared, err := run("install-prepare")
	if err != nil {
		t.Fatal("generated plan preparation", err)
	}
	f.assertPrepared(prepared)
	if err = o.validatePreparation(prepared); err != nil {
		t.Fatal("generated plan composed preparation", err)
	}
	again, err := run("install-prepare")
	if err != nil || again.Worker == nil || prepared.Worker == nil || *again.Worker != *prepared.Worker {
		t.Fatal("exact generated native preparation replay", err)
	}
}
