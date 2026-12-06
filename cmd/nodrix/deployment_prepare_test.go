package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/AChWorks/nodrix/internal/artifact"
	"github.com/AChWorks/nodrix/internal/deployment"
	"github.com/AChWorks/nodrix/internal/protocol"
)

func TestLocalUpdatePreparationJoinsS2AndNativePreflight(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	storePath := filepath.Join(dir, "store")
	store, err := deployment.CreateVersionStore(ctx, storePath)
	if err != nil {
		t.Fatal(err)
	}
	config := filepath.Join(dir, "agent.json")
	rawConfig, err := json.Marshal(map[string]string{"node": "test-node", "epoch": "test-epoch", "socket": filepath.Join(dir, "socket"), "journal": filepath.Join(dir, "journal"), "effect_timeout": "1s"})
	if err != nil {
		t.Fatal(err)
	}
	write := func(path string, raw []byte, mode os.FileMode) {
		t.Helper()
		if err := os.WriteFile(path, raw, mode); err != nil {
			t.Fatal(err)
		}
	}
	write(config, rawConfig, 0600)
	unit := "fixture.service"
	effective := "[Service]\n# selected fixture unit\n"
	systemctl := filepath.Join(dir, "systemctl")
	busctl := filepath.Join(dir, "busctl")
	// A synthetic read-only manager fixture, not an installed systemd
	// acceptance result. Fail every action other than exact observation.
	write(systemctl, []byte(fmt.Sprintf(`#!/bin/sh
case "$4" in
show)
cat <<'NODRIX_FIXTURE'
Id=%s
LoadState=loaded
ActiveState=inactive
SubState=dead
MainPID=0
Job=
NeedDaemonReload=no
User=%d
Group=%d
NODRIX_FIXTURE
;;
cat)
cat <<'NODRIX_FIXTURE'
%sNODRIX_FIXTURE
;;
*) exit 97;;
esac
`, unit, os.Getuid(), os.Getgid(), effective)), 0700)
	exe, err := store.Executable(deployment.AgentRole)
	if err != nil {
		t.Fatal(err)
	}
	entry := []any{exe, []string{exe, "agent", "-config", config}, false, 0, 0, 0, 0, 0, 0, 0}
	argv, err := json.Marshal(map[string]any{"type": "a(sasbttttuii)", "data": [][]any{entry}})
	if err != nil {
		t.Fatal(err)
	}
	write(busctl, []byte(fmt.Sprintf(`#!/bin/sh
case "$3" in
call) printf '%%s\n' '{"type":"o","data":["/org/freedesktop/systemd1/unit/fixture_2eservice"]}';;
get-property) cat <<'NODRIX_FIXTURE'
%s
NODRIX_FIXTURE
;;
*) exit 98;;
esac
`, argv)), 0700)
	payload := []byte("selected independently verified artifact")
	id := artifact.Identity{SHA256: protocol.Digest(payload), Bytes: int64(len(payload))}
	source := filepath.Join(dir, "candidate")
	write(source, payload, 0700)
	metadata := filepath.Join(dir, "metadata")
	write(metadata, []byte(fmt.Sprintf(`{"tag_name":"tag","draft":false,"prerelease":false,"assets":[{"name":"asset","state":"uploaded","size":%d,"digest":"sha256:%s","browser_download_url":"https://invalid.example/private?secret=fixture"}]}`, id.Bytes, id.SHA256)), 0600)
	p := localLifecyclePlan{Store: storePath, Activation: &localDeploymentPlan{
		Operation: "prepare", Binding: deployment.SystemdBinding{Role: deployment.AgentRole, Unit: unit, Config: config, EffectiveUnit: artifact.Identity{SHA256: protocol.Digest([]byte(effective)), Bytes: int64(len(effective))}, UID: uint32(os.Getuid()), GID: uint32(os.Getgid()), Systemctl: systemctl, Busctl: busctl},
	}, ReleaseInstall: &deployment.ReleaseInstallPlan{
		Request: deployment.ReleaseRequest{Component: "nodrix", Version: "tag", OS: "linux", Arch: "amd64", Asset: "asset"}, Channel: "stable",
		MetadataSources: []deployment.ArtifactSource{{Kind: deployment.LocalSource, Locator: metadata}},
		Sources:         []deployment.ReleaseAssetSource{{ArtifactSource: deployment.ArtifactSource{Kind: deployment.LocalSource, Locator: source}}},
	}}
	run := func(input localLifecyclePlan) (localUpdatePreparation, error) {
		t.Helper()
		raw, err := json.Marshal(input)
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, "plan")
		write(path, raw, 0600)
		var out bytes.Buffer
		err = runLocalLifecycle(ctx, []string{"-plan", path, "-action", "update-prepare"}, &out)
		if strings.Contains(out.String(), "secret=fixture") {
			t.Fatal("source secret exposed")
		}
		var result localUpdatePreparation
		if out.Len() != 0 {
			if decode := json.Unmarshal(out.Bytes(), &result); decode != nil {
				t.Fatal(out.String(), decode)
			}
		}
		return result, err
	}
	first, err := run(p)
	if err != nil || first.Plan == nil || first.Preview == nil || first.Preview.State != "preflight_passed" || first.Preview.Observation == nil ||
		first.Preview.Observation.Running != nil || first.Plan.Target != id || first.Plan.ExpectedRequest == nil ||
		first.Release == nil || first.Release.Acquisition == nil || !first.Release.Acquisition.Installed.Durable {
		t.Fatal(first, err)
	}
	if selected, err := store.Selected(ctx, deployment.AgentRole); err != nil || selected != "" {
		t.Fatal("preview changed selector", selected, err)
	}
	if _, err := store.ActivationStatus(ctx, "prepare"); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("preview admitted operation", err)
	}
	// A locally selected activation target must bind the metadata identity
	// before any artifact source is contacted or a different version cached.
	other := []byte("different verified release payload")
	otherID := artifact.Identity{Bytes: int64(len(other)), SHA256: protocol.Digest(other)}
	var metadataCalls, assetCalls atomic.Int32
	mirror := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/metadata":
			metadataCalls.Add(1)
			fmt.Fprintf(w, `{"tag_name":"tag","draft":false,"prerelease":false,"assets":[{"name":"asset","state":"uploaded","size":%d,"digest":"sha256:%s","browser_download_url":%q}]}`, otherID.Bytes, otherID.SHA256, "https://invalid.example/not-selected")
		case "/asset":
			assetCalls.Add(1)
			_, _ = w.Write(other)
		default:
			http.NotFound(w, r)
		}
	}))
	defer mirror.Close()
	conflict := p
	conflict.Activation = first.Plan
	selection := *p.ReleaseInstall
	selection.MetadataSources = []deployment.ArtifactSource{{Kind: deployment.MirrorSource, Locator: mirror.URL + "/metadata"}}
	selection.Sources = []deployment.ReleaseAssetSource{{ArtifactSource: deployment.ArtifactSource{Kind: deployment.MirrorSource, Locator: mirror.URL + "/asset"}}}
	conflict.ReleaseInstall = &selection
	got, err := run(conflict)
	if err == nil || got.Plan != nil || metadataCalls.Load() != 1 || assetCalls.Load() != 0 ||
		got.Release == nil || got.Release.Acquisition != nil || len(got.Release.MetadataAttempts) != 1 || got.Release.MetadataAttempts[0].Failure != "conflict" {
		t.Fatalf("mismatched target must not acquire another artifact: metadata=%d asset=%d err=%v result=%+v", metadataCalls.Load(), assetCalls.Load(), err, got)
	}
	if _, err := store.VerifiedExecutable(ctx, otherID); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("unselected artifact cached or unexpected read failure: %v", err)
	}
	selection.ExpectedIdentity = otherID
	got, err = run(conflict)
	if err == nil || got.Plan != nil || metadataCalls.Load() != 1 || assetCalls.Load() != 0 {
		t.Fatal("two conflicting explicit identities must fail before contacting sources", got, err)
	}
	// The original plan must remain reusable without the source bytes.
	if err := os.Remove(source); err != nil {
		t.Fatal(err)
	}
	p.Release = &first.Release.Acquisition.Release
	p.ReleaseInstall = nil
	p.Activation = first.Plan
	reused, err := run(p)
	if err != nil || reused.Acquisition == nil || !reused.Acquisition.Installed.Reused || !reflect.DeepEqual(reused.Plan, first.Plan) {
		t.Fatal(reused, err)
	}
	// An already prepared plan cannot be rebound to another config or
	// artifact, even though the exact candidate is retained locally.
	bad := *p.Release
	bad.Identity = artifact.Identity{Bytes: 1, SHA256: protocol.Digest([]byte("wrong"))}
	p.Release = &bad
	if got, err := run(p); err == nil || got.Plan != nil {
		t.Fatal("conflicting target accepted", got, err)
	}
	p.Release = &first.Release.Acquisition.Release
	write(config, append(append([]byte(nil), rawConfig...), '\n'), 0600)
	if got, err := run(p); err == nil || got.Plan != nil {
		t.Fatal("changed config accepted", got, err)
	}
}
