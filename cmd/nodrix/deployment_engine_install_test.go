package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/AChWorks/nodrix/internal/artifact"
	"github.com/AChWorks/nodrix/internal/deployment"
)

func nativeInstallFixture(t *testing.T) (*installFixture, localEngineInstallPlan) {
	t.Helper()
	f := newInstallFixture(t)
	initial := json.RawMessage(`{"root":"/var/lib/selected","credentials":"/var/lib/selected-credentials","engine_uid":65534,"engine_gid":65534,"observe_interval":"100ms","systemctl":"/usr/bin/systemctl","ss":"/usr/bin/ss"}`)
	return f, localEngineInstallPlan{
		Store: f.input.Store, Source: f.config, ExpectedConfiguration: installIdentity(f.rawConfig), Directory: filepath.Join(f.dir, "prepared"),
		Artifact: installIdentity(f.payload), ArtifactSource: f.artifactSource,
		Targets: []localEngineInstallTarget{{Component: "backhaul", Template: filepath.Join(f.dir, "selected-backhaul@.service"), InitialProfile: initial}},
	}
}

func TestNativeEngineInstallRejectsInvalidSelectionsBeforeEffects(t *testing.T) {
	for name, alter := range map[string]func(*localEngineInstallPlan){
		"stale":                     func(p *localEngineInstallPlan) { p.ExpectedConfiguration = installIdentity([]byte("stale")) },
		"relative_template":         func(p *localEngineInstallPlan) { p.Targets[0].Template = "engine@.service" },
		"non_template":              func(p *localEngineInstallPlan) { p.Targets[0].Template = filepath.Join(p.Store, "engine.service") },
		"invalid_role":              func(p *localEngineInstallPlan) { p.Targets[0].Component = "stl" },
		"absent_profile":            func(p *localEngineInstallPlan) { p.Targets[0].InitialProfile = nil },
		"archive_with_local_binary": func(p *localEngineInstallPlan) { p.Targets[0].Member = "backhaul" },
		"two_sources": func(p *localEngineInstallPlan) {
			p.Release = &deployment.ReleaseExecutable{Component: "backhaul", Version: "next", OS: runtime.GOOS, Arch: runtime.GOARCH, Identity: p.Artifact}
		},
		"duplicate_unit": func(p *localEngineInstallPlan) {
			n := p.Targets[0]
			n.Component = "frps"
			p.Targets = append(p.Targets, n)
		},
		"wrong_platform": func(p *localEngineInstallPlan) {
			p.Release = &deployment.ReleaseExecutable{Component: "backhaul", Version: "next", OS: "different", Arch: runtime.GOARCH, Identity: p.Artifact}
			p.Artifact = artifact.Identity{}
			p.ArtifactSource = ""
		},
	} {
		t.Run(name, func(t *testing.T) {
			f, p := nativeInstallFixture(t)
			alter(&p)
			if _, err := prepareLocalEngineInstall(context.Background(), p); err == nil {
				t.Fatal("accepted invalid plan")
			}
			f.absent(p.Store, p.Directory, f.reloadLog)
			for _, target := range p.Targets {
				if filepath.IsAbs(target.Template) {
					f.absent(target.Template)
				}
			}
			raw, err := os.ReadFile(f.config)
			if err != nil || !bytes.Equal(raw, f.rawConfig) {
				t.Fatal("source changed", err)
			}
		})
	}
}

func TestNativeEngineInstallArchiveRoleMapping(t *testing.T) {
	f, p := nativeInstallFixture(t)
	p.Release = &deployment.ReleaseExecutable{Component: "frp", Version: "future-release-label", OS: runtime.GOOS, Arch: runtime.GOARCH, Identity: p.Artifact}
	p.Artifact = artifact.Identity{}
	p.ArtifactSource = ""
	p.Targets[0].Component = "frpc"
	p.Targets[0].Member = "release/frpc"
	p.Targets[0].Template = filepath.Join(f.dir, "frpc@.service")
	server := p.Targets[0]
	server.Component = "frps"
	server.Member = "release/frps"
	server.Template = filepath.Join(f.dir, "frps@.service")
	server.ExpectedIdentity = installIdentity([]byte("exact server bytes"))
	p.Targets = append(p.Targets, server)
	profiles, members, err := validateEngineInstall(p, f.rawConfig)
	if err != nil || len(profiles) != 2 || len(members) != 2 || members[0].Name != "release/frpc" || members[1].Name != "release/frps" || members[1].ExpectedIdentity != server.ExpectedIdentity {
		t.Fatal(profiles, members, err)
	}
	if profiles[0].EngineUID != 65534 || profiles[1].Root != "/var/lib/selected" {
		t.Fatal(profiles)
	}
	p.Targets[1].Member = ""
	if _, _, err = validateEngineInstall(p, f.rawConfig); err == nil {
		t.Fatal("accepted mixed raw and archive selection")
	}
	p.Targets[1].Member = p.Targets[0].Member
	if _, _, err = validateEngineInstall(p, f.rawConfig); err == nil {
		t.Fatal("ambiguous duplicate archive selection accepted")
	}
}

func TestNativeEngineInstallFailureReceiptsAndNoUnitPublication(t *testing.T) {
	f, p := nativeInstallFixture(t)
	p.Release = &deployment.ReleaseExecutable{Component: "backhaul", Version: "arbitrary-next", OS: runtime.GOOS, Arch: runtime.GOARCH, Identity: p.Artifact}
	p.Artifact = artifact.Identity{}
	p.ArtifactSource = ""
	p.Sources = []deployment.ArtifactSource{{Kind: deployment.LocalSource, Locator: filepath.Join(f.dir, "unavailable")}}
	path := filepath.Join(f.dir, "engine-install-plan.json")
	raw, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	f.write(path, raw, 0600)
	var out bytes.Buffer
	err = runLocalLifecycle(context.Background(), []string{"-plan", path, "-action", "native-engine-install-prepare"}, &out)
	var receipt localEngineInstallResult
	if err == nil || json.Unmarshal(out.Bytes(), &receipt) != nil || receipt.Acquisition == nil || len(receipt.Acquisition.Attempts) != 1 || receipt.Acquisition.Attempts[0].State != "failed" || receipt.Configuration != nil {
		t.Fatal(err, out.String())
	}
	f.absent(p.Targets[0].Template, p.Directory, f.reloadLog)
	// Existing destination is never overwritten or treated as success.
	if err = os.Mkdir(p.Directory, 0700); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(p.Directory, "foreign")
	f.write(marker, []byte("preserve"), 0600)
	if _, err = prepareLocalEngineInstall(context.Background(), p); err == nil {
		t.Fatal("accepted occupied destination")
	}
	data, err := os.ReadFile(marker)
	if err != nil || string(data) != "preserve" {
		t.Fatal("changed foreign destination", err)
	}
	f.absent(p.Targets[0].Template, f.reloadLog)
}

func TestNativeEngineInstallUsesExistingRoleSettings(t *testing.T) {
	f, p := nativeInstallFixture(t)
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(f.rawConfig, &obj); err != nil {
		t.Fatal(err)
	}
	obj["backhaul"] = engineProfile(t, engineTuple("previous"))
	raw, err := json.Marshal(obj)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = validateEngineInstall(p, raw); err == nil {
		t.Fatal("initial profile silently replaced an existing role")
	}
	p.Targets[0].InitialProfile = nil
	profiles, _, err := validateEngineInstall(p, raw)
	if err != nil || profiles[0].Binary != engineTuple("previous").Binary || profiles[0].Root != "/var/lib/engine" || profiles[0].EngineUID != 998 {
		t.Fatal(profiles, err)
	}
}
