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
		Selection: sshOnboardingSelection{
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
