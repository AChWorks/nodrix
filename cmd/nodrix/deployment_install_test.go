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
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/artifact"
	"github.com/AChWorks/nodrix/internal/deployment"
	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// Real private files, the real structured local consumer, and an isolated
// native-manager fixture. The fixture rejects start/stop/enable/restart;
// tests here cannot change a real host service.
type installFixture struct {
	binary                                                       string // optional exact clean candidate for CLI acceptance
	t                                                            *testing.T
	dir, fragment, reloadLog, config, unitSource, artifactSource string
	input                                                        localLifecyclePlan
	rawUnit, rawConfig, payload                                  []byte
}

func newInstallFixture(t *testing.T) *installFixture {
	t.Helper()
	f := &installFixture{t: t, dir: t.TempDir()}
	f.fragment = filepath.Join(f.dir, "fixture-agent.service")
	f.reloadLog = filepath.Join(f.dir, "reloads")
	f.config = filepath.Join(f.dir, "agent.json")
	f.unitSource = filepath.Join(f.dir, "unit.source")
	f.artifactSource = filepath.Join(f.dir, "artifact")
	store := filepath.Join(f.dir, "store")
	systemctl, busctl := filepath.Join(f.dir, "systemctl"), filepath.Join(f.dir, "busctl")
	exe := filepath.Join(store, "agent", "nodrix")
	f.rawConfig = []byte(fmt.Sprintf(`{"node":"fixture-node","epoch":"fixture-epoch","socket":%q,"journal":%q,"effect_timeout":"1s","request_bytes":100000}`, filepath.Join(f.dir, "agent.sock"), filepath.Join(f.dir, "journal")))
	f.rawUnit = []byte(fmt.Sprintf("[Service]\nUser=%d\nGroup=%d\nExecStart=%s agent -config %s\n", os.Getuid(), os.Getgid(), exe, f.config))
	f.payload = []byte("selected independently verified fixture artifact")
	f.write(f.config, f.rawConfig, 0600)
	f.write(f.unitSource, f.rawUnit, 0600)
	f.write(f.artifactSource, f.payload, 0700)
	// Native readback is missing until a fixture-owned reload succeeds.
	// No command uses the actual systemctl or busctl on the host.
	f.write(systemctl, []byte(fmt.Sprintf(`#!/bin/sh
unit=%q
reload=%q
case "$4" in
show)
  if [ -f "$unit" ] && [ -f "$reload" ]; then
    load=loaded; fragment="$unit"; filestate=disabled
  else
    load=not-found; fragment=; filestate=
  fi
  printf 'Id=fixture-agent.service\nLoadState=%%s\nActiveState=inactive\nSubState=dead\nMainPID=0\nJob=\nNeedDaemonReload=no\nFragmentPath=%%s\nUnitFileState=%%s\nDropInPaths=\nUser=%d\nGroup=%d\n' "$load" "$fragment" "$filestate"
  ;;
cat)
  [ -f "$unit" ] && [ -f "$reload" ] || exit 96
  printf '# %%s\n' "$unit"
  cat "$unit"
  ;;
daemon-reload)
  [ ! -e %q ] || exit 95
  printf 'reload\n' >> "$reload"
  ;;
*) exit 97;;
esac
`, f.fragment, f.reloadLog, os.Getuid(), os.Getgid(), filepath.Join(f.dir, "fail-reload"))), 0700)
	entry := []any{exe, []string{exe, "agent", "-config", f.config}, false, 0, 0, 0, 0, 0, 0, 0}
	argv, e := json.Marshal(map[string]any{"type": "a(sasbttttuii)", "data": [][]any{entry}})
	if e != nil {
		t.Fatal(e)
	}
	f.write(busctl, []byte(fmt.Sprintf(`#!/bin/sh
case "$3" in
call) printf '%%s\n' '{"type":"o","data":["/org/freedesktop/systemd1/unit/fixture_2dagent_2eservice"]}';;
get-property) cat <<'NODRIX_FIXTURE'
%s
NODRIX_FIXTURE
;;
*) exit 98;;
esac
`, argv)), 0700)
	f.input = localLifecyclePlan{Store: store, Unit: &deployment.NativeUnitPlan{Fragment: deployment.UnitFragment{Role: deployment.AgentRole, Path: f.fragment, Identity: installIdentity(f.rawUnit)}, Systemctl: systemctl},
		UnitSource: f.unitSource, Artifact: installIdentity(f.payload), Source: f.artifactSource,
		Activation: &localDeploymentPlan{Operation: "first-install", Binding: deployment.SystemdBinding{Role: deployment.AgentRole, Unit: "fixture-agent.service", Config: f.config, UID: uint32(os.Getuid()), GID: uint32(os.Getgid()), Systemctl: systemctl, Busctl: busctl}}}
	return f
}
func installIdentity(b []byte) artifact.Identity {
	return artifact.Identity{Bytes: int64(len(b)), SHA256: protocol.Digest(b)}
}
func (f *installFixture) write(path string, raw []byte, mode os.FileMode) {
	f.t.Helper()
	if err := os.WriteFile(path, raw, mode); err != nil {
		f.t.Fatal(err)
	}
}
func (f *installFixture) absent(paths ...string) {
	f.t.Helper()
	for _, path := range paths {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			f.t.Fatalf("unexpected state at %s: %v", path, err)
		}
	}
}
func (f *installFixture) run(p localLifecyclePlan, action string) (localInstallationPreparation, error) {
	f.t.Helper()
	data, err := json.Marshal(p)
	if err != nil {
		f.t.Fatal(err)
	}
	path := filepath.Join(f.dir, "plan.json")
	f.write(path, data, 0600)
	var out bytes.Buffer
	if f.binary == "" {
		err = runLocalLifecycle(context.Background(), []string{"-plan", path, "-action", action}, &out)
	} else {
		cmd := exec.Command(f.binary, "deployment-local", "-plan", path, "-action", action)
		cmd.Stdout = &out
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		err = cmd.Run()
		if err != nil {
			f.t.Log("selected candidate diagnostic:", stderr.String())
		}
	}
	if strings.Contains(out.String(), "fixture-source-secret") {
		f.t.Fatal("private source locator exposed")
	}
	var v localInstallationPreparation
	if e := json.Unmarshal(out.Bytes(), &v); e != nil {
		f.t.Fatalf("invalid result %s: %v; error: %v", out.String(), e, err)
	}
	return v, err
}
func (f *installFixture) assertPrepared(v localInstallationPreparation) {
	f.t.Helper()
	if v.Inspection.StoreState != "owned" || v.Inspection.ArtifactState != "verified_retained" || v.Inspection.UnitState != "retained" ||
		v.Unit == nil || v.Unit.Ownership == nil || v.Update.Plan == nil || v.Update.Plan.ExpectedRequest == nil ||
		v.Update.Preview == nil || v.Update.Preview.State != "preflight_passed" || v.Update.Preview.Observation == nil || v.Update.Preview.Observation.Running != nil ||
		v.Update.Plan.Target != f.input.Artifact || v.Update.Plan.OwnedUnit == nil {
		f.t.Fatalf("not an exact local preparation: %+v", v)
	}
	s, err := deployment.OpenVersionStore(context.Background(), f.input.Store)
	if err != nil {
		f.t.Fatal(err)
	}
	if got, err := s.Selected(context.Background(), deployment.AgentRole); err != nil || got != "" {
		f.t.Fatal("preparation changed role selector", got, err)
	}
	if _, err := s.ActivationStatus(context.Background(), f.input.Activation.Operation); !errors.Is(err, os.ErrNotExist) {
		f.t.Fatal("preparation admitted activation", err)
	}
	f.absent(filepath.Join(f.dir, "journal"), filepath.Join(f.dir, "agent.sock"))
}

func TestLocalInstallPreviewPrepareAndRetainedReuse(t *testing.T) {
	f := newInstallFixture(t)
	preview, err := f.run(f.input, "install-preview")
	if err != nil || preview.Inspection.StoreState != "absent" || preview.Inspection.ArtifactState != "not_retained" ||
		preview.Inspection.UnitState != "available" || preview.LocalArtifact == nil || preview.Update.Plan != nil {
		t.Fatal(preview, err)
	}
	f.absent(f.input.Store, f.fragment, f.reloadLog)
	prepared, err := f.run(f.input, "install-prepare")
	if err != nil {
		t.Fatal(prepared, err)
	}
	f.assertPrepared(prepared)
	if prepared.Installed == nil || prepared.Installed.Reused {
		t.Fatal(prepared)
	}
	reloads, err := os.ReadFile(f.reloadLog)
	if err != nil || string(reloads) != "reload\n" {
		t.Fatal(string(reloads), err)
	}
	for _, p := range []string{f.unitSource, f.artifactSource} {
		if err = os.Remove(p); err != nil {
			t.Fatal(err)
		}
	}
	retry := f.input
	retry.Activation = prepared.Update.Plan
	again, err := f.run(retry, "install-prepare")
	if err != nil {
		t.Fatal(again, err)
	}
	f.assertPrepared(again)
	if again.Installed == nil || !again.Installed.Reused || !reflect.DeepEqual(prepared.Update.Plan, again.Update.Plan) || *prepared.Unit.Ownership != *again.Unit.Ownership {
		t.Fatal("exact preparation not reused", again)
	}
	after, err := os.ReadFile(f.reloadLog)
	if err != nil || !bytes.Equal(after, reloads) {
		t.Fatal("unnecessary reload", err)
	}
}

func TestLocalInstallConflictAndExplicitAdoption(t *testing.T) {
	f := newInstallFixture(t)
	f.write(f.fragment, f.rawUnit, 0644)
	f.write(f.reloadLog, []byte("existing unit\n"), 0600)
	got, err := f.run(f.input, "install-prepare")
	if err == nil || got.Inspection.UnitState != "unmanaged" || got.Update.Plan != nil {
		t.Fatal(got, err)
	}
	f.absent(f.input.Store)
	p := f.input
	p.AdoptUnit = true
	preview, err := f.run(p, "install-preview")
	if err != nil || preview.Inspection.UnitState != "adoption_candidate" {
		t.Fatal(preview, err)
	}
	f.absent(f.input.Store)
	prepared, err := f.run(p, "install-prepare")
	if err != nil {
		t.Fatal(prepared, err)
	}
	f.assertPrepared(prepared)
	if prepared.Unit.Ownership.Origin != "adopted" {
		t.Fatal(prepared)
	}
	raw, err := os.ReadFile(f.reloadLog)
	if err != nil || string(raw) != "existing unit\n" {
		t.Fatal("adoption changed native unit", err)
	}
	// Other explicitly selected bytes must never overwrite adopted content.
	p.AdoptUnit = false
	got, err = f.run(p, "install-prepare")
	if err == nil || got.Update.Plan != nil {
		t.Fatal(got, err)
	}
	raw, err = os.ReadFile(f.fragment)
	if err != nil || !bytes.Equal(raw, f.rawUnit) {
		t.Fatal("foreign content changed", err)
	}
}

func TestLocalInstallReconcilesRetainedUnitPublication(t *testing.T) {
	f := newInstallFixture(t)
	fail := filepath.Join(f.dir, "fail-reload")
	f.write(fail, []byte("fixture"), 0600)
	first, err := f.run(f.input, "install-prepare")
	if err == nil || first.Unit == nil || first.Unit.Ownership == nil || first.Update.Plan != nil {
		t.Fatal(first, err)
	}
	f.absent(f.reloadLog)
	for _, path := range []string{fail, f.unitSource, f.artifactSource} {
		if err = os.Remove(path); err != nil {
			t.Fatal(err)
		}
	}
	second, err := f.run(f.input, "install-prepare")
	if err != nil {
		t.Fatal(second, err)
	}
	f.assertPrepared(second)
	if *first.Unit.Ownership != *second.Unit.Ownership || second.Installed == nil || !second.Installed.Reused {
		t.Fatal("retained admission not recovered", second)
	}
}

func TestLocalInstallMetadataFallbackAndDrift(t *testing.T) {
	for _, change := range []bool{false, true} {
		t.Run(fmt.Sprint("config_changed_", change), func(t *testing.T) {
			f := newInstallFixture(t)
			p := f.input
			p.Artifact = artifact.Identity{}
			p.Source = ""
			var blocked, metadata, asset atomic.Int32
			origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				blocked.Add(1)
				w.WriteHeader(http.StatusUnavailableForLegalReasons)
			}))
			defer origin.Close()
			id := installIdentity(f.payload)
			mirror := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/meta":
					metadata.Add(1)
					fmt.Fprintf(w, `{"tag_name":"v1","draft":false,"prerelease":false,"assets":[{"name":"selected","state":"uploaded","size":%d,"digest":"sha256:%s"}]}`, id.Bytes, id.SHA256)
				case "/asset":
					asset.Add(1)
					if change {
						if err := os.WriteFile(f.config, append(append([]byte(nil), f.rawConfig...), '\n'), 0600); err != nil {
							http.Error(w, "fixture failure", 500)
							return
						}
					}
					_, _ = w.Write(f.payload)
				default:
					http.NotFound(w, r)
				}
			}))
			defer mirror.Close()
			p.ReleaseInstall = &deployment.ReleaseInstallPlan{Request: deployment.ReleaseRequest{Component: "nodrix", Version: "v1", OS: runtime.GOOS, Arch: runtime.GOARCH, Asset: "selected"}, Channel: "stable",
				MetadataSources: []deployment.ArtifactSource{{Kind: deployment.OfficialSource, Locator: origin.URL + "/meta?fixture-source-secret"}, {Kind: deployment.MirrorSource, Locator: mirror.URL + "/meta"}},
				Sources:         []deployment.ReleaseAssetSource{{ArtifactSource: deployment.ArtifactSource{Kind: deployment.OfficialSource, Locator: origin.URL + "/asset?fixture-source-secret"}}, {ArtifactSource: deployment.ArtifactSource{Kind: deployment.MirrorSource, Locator: mirror.URL + "/asset"}}}}
			preview, err := f.run(p, "install-preview")
			if err != nil || preview.Inspection.ArtifactState != "unresolved" || blocked.Load() != 0 || metadata.Load() != 0 || asset.Load() != 0 {
				t.Fatal(preview, err)
			}
			f.absent(p.Store, f.fragment, f.reloadLog)
			out, err := f.run(p, "install-prepare")
			if blocked.Load() != 2 || metadata.Load() != 1 || asset.Load() != 1 {
				t.Fatal("unexpected acquisition attempts", blocked.Load(), metadata.Load(), asset.Load())
			}
			if change {
				if err == nil || out.Update.Plan != nil {
					t.Fatal("drift became a plan", out, err)
				}
				f.absent(f.fragment, f.reloadLog)
				return
			}
			if err != nil {
				t.Fatal(out, err)
			}
			f.assertPrepared(out)
			if out.Update.Release == nil || out.Update.Release.Acquisition == nil || !out.Update.Release.Acquisition.Installed.Durable {
				t.Fatal(out)
			}
		})
	}
}

func TestLocalInstallInvalidArtifactAndNativePrerequisiteAreReadOnly(t *testing.T) {
	f := newInstallFixture(t)
	bad := f.input
	bad.Artifact = installIdentity([]byte("other selected bytes"))
	out, err := f.run(bad, "install-prepare")
	if err == nil || out.Update.Plan != nil {
		t.Fatal(out, err)
	}
	f.absent(f.input.Store, f.fragment, f.reloadLog)
	bad = f.input
	a := *bad.Activation
	a.Binding.Busctl = filepath.Join(f.dir, "missing-busctl")
	bad.Activation = &a
	out, err = f.run(bad, "install-prepare")
	if err == nil || out.Update.Plan != nil {
		t.Fatal(out, err)
	}
	f.absent(f.input.Store, f.fragment, f.reloadLog)
}

func TestLocalInstallPreviewExistingStoreAndConflicts(t *testing.T) {
	f := newInstallFixture(t)
	ctx := context.Background()
	if err := os.Mkdir(f.input.Store, 0700); err != nil {
		t.Fatal(err)
	}
	got, err := f.run(f.input, "install-preview")
	if err == nil || got.Inspection.StoreState != "unqualified" {
		t.Fatal(got, err)
	}
	entries, err := os.ReadDir(f.input.Store)
	if err != nil || len(entries) != 0 {
		t.Fatal("foreign store changed", entries, err)
	}
	f.absent(f.fragment, f.reloadLog)
	if err = os.Remove(f.input.Store); err != nil {
		t.Fatal(err)
	}
	store, err := deployment.CreateVersionStore(ctx, f.input.Store)
	if err != nil {
		t.Fatal(err)
	}
	id := f.input.Artifact
	if _, err = store.Install(ctx, id, f.artifactSource); err != nil {
		t.Fatal(err)
	}
	if err = os.Remove(f.artifactSource); err != nil {
		t.Fatal(err)
	}
	names := func() []string {
		t.Helper()
		entries, e := os.ReadDir(f.input.Store)
		if e != nil {
			t.Fatal(e)
		}
		var out []string
		for _, entry := range entries {
			out = append(out, entry.Name())
		}
		return out
	}
	before := names()
	got, err = f.run(f.input, "install-preview")
	if err != nil || got.Inspection.ArtifactState != "verified_retained" || got.LocalArtifact != nil ||
		!reflect.DeepEqual(before, names()) {
		t.Fatal("preview was not observational", got, err, names())
	}
	f.absent(f.fragment, f.reloadLog)
	// A separate explicit role selection is never silently replaced.
	if _, err = store.Select(ctx, deployment.AgentRole, "", id); err != nil {
		t.Fatal(err)
	}
	got, err = f.run(f.input, "install-prepare")
	if err == nil || got.Update.Plan != nil || got.Inspection.Selected != id.SHA256 {
		t.Fatal(got, err)
	}
	f.absent(f.fragment, f.reloadLog)
	p := f.input
	a := *p.Activation
	a.Previous = id
	p.Activation = &a
	got, err = f.run(p, "install-prepare")
	if err != nil || got.Update.Plan == nil || got.Update.Plan.Previous != id || got.Update.Plan.Target != id ||
		got.Installed == nil || !got.Installed.Reused {
		t.Fatal(got, err)
	}
	if selected, err := store.Selected(ctx, deployment.AgentRole); err != nil || selected != id.SHA256 {
		t.Fatal(selected, err)
	}
}

// Opt-in: execute the independently selected actual packaged candidate,
// with both actual read-only native-manager preview and the controlled
// fixture manager for preparation. Never install a real host service.
func TestLocalInstallCandidateCLI(t *testing.T) {
	binary := os.Getenv("NODRIX_TEST_INSTALL_BINARY")
	digest := os.Getenv("NODRIX_TEST_INSTALL_SHA256")
	if binary == "" && digest == "" {
		t.Skip("select exact private candidate executable")
	}
	if !filepath.IsAbs(binary) || !protocol.ValidDigest(digest) {
		t.Fatal("exact private candidate selection required")
	}
	observation, err := deployment.Observe(context.Background(), binary, nil)
	if err != nil || observation.Disk.State != "observed" || observation.Disk.File == nil || observation.Disk.File.SHA256 != digest {
		t.Fatal("candidate identity differs", err)
	}
	f := newInstallFixture(t)
	f.binary = binary
	f.input.Artifact, f.input.Source = observation.Disk.File.Identity, binary
	// New unused name and a private fragment path; only read-only show
	// may be performed against the actual system manager.
	p := f.input
	unit := *p.Unit
	a := *p.Activation
	name := "nodrix-preview-" + diagnostic.NewRequestID() + ".service"
	unit.Fragment.Path = filepath.Join(f.dir, name)
	unit.Systemctl = ""
	a.Binding.Unit, a.Binding.Systemctl, a.Binding.Busctl = name, "", ""
	p.Unit, p.Activation = &unit, &a
	got, err := f.run(p, "install-preview")
	if err != nil || got.Inspection.Native.LoadState != "not-found" || got.Inspection.UnitState != "available" ||
		got.Inspection.Native.MainPID != 0 || got.Update.Plan != nil || got.LocalArtifact == nil ||
		got.LocalArtifact.Disk.File == nil || got.LocalArtifact.Disk.File.SHA256 != digest {
		t.Fatal(got, err)
	}
	f.absent(p.Store, unit.Fragment.Path, f.reloadLog)
	t.Log("ACTUAL_NATIVE_INSTALL_PREVIEW_PASS", got.Inspection.OS, got.Inspection.Arch, got.Inspection.Systemctl, got.Inspection.Busctl, digest)
	got, err = f.run(f.input, "install-prepare")
	if err != nil {
		t.Fatal(got, err)
	}
	f.assertPrepared(got)
	if got.Installed == nil || got.Installed.Identity.SHA256 != digest {
		t.Fatal(got)
	}
	t.Log("ACTUAL_CANDIDATE_INSTALL_PREPARE_PASS", digest, got.Installed.Identity.Bytes)
}

// The explicit installation handoff uses the existing durable worker
// record, not a new installer state machine. Recover the private plan
// without acquisition, a role selector, a manager submission or activation.
func TestLocalInstallRetainsExactWorkerPlan(t *testing.T) {
	f := newInstallFixture(t)
	ctx := context.Background()
	p := f.input
	p.RetainWorkerPlan = true
	before, err := f.run(p, "install-preview")
	if err != nil || before.Worker != nil {
		t.Fatal(before, err)
	}
	f.absent(p.Store, f.fragment, f.reloadLog)
	got, err := f.run(p, "install-prepare")
	if err != nil || got.Worker == nil || got.Worker.State != "not_submitted" {
		t.Fatal(got, err)
	}
	f.assertPrepared(got)
	worker := got.Worker
	if worker.Worker != p.Artifact || worker.Operation != p.Activation.Operation || worker.Job != "" {
		t.Fatal(worker)
	}
	raw, err := os.ReadFile(worker.Plan)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := json.Marshal(got.Update.Plan)
	if err != nil || !bytes.Equal(raw, plan) {
		t.Fatal("retained worker plan differs", err)
	}
	// No source is needed to recover the already prepared intent.
	if err = os.Remove(f.artifactSource); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	args := []string{"-store", p.Store, "-prepared", p.Activation.Operation}
	if err = runDeploymentWorker(ctx, args, &out); err != nil {
		t.Fatal(err)
	}
	var observed deployment.WorkerSubmission
	if err = json.Unmarshal(out.Bytes(), &observed); err != nil || observed.State != "plan_retained" ||
		observed.Plan != worker.Plan || observed.Worker != worker.Worker || observed.Job != "" {
		t.Fatal(observed, err)
	}
	// The same install preparation reuses its exact private worker plan.
	replay, err := f.run(p, "install-prepare")
	if err != nil || replay.Worker == nil || *replay.Worker != *worker {
		t.Fatal(replay, err)
	}
	f.assertPrepared(replay)
	// Changed plan for the same operation cannot replace retained intent.
	changed := p
	next := *changed.Activation
	next.Preparation.ReadinessTimeout = 2 * time.Second
	changed.Activation = &next
	if _, err = f.run(changed, "install-prepare"); err == nil {
		t.Fatal("changed worker plan accepted")
	}
	retained, err := os.ReadFile(worker.Plan)
	if err != nil || !bytes.Equal(retained, raw) {
		t.Fatal("retained plan changed", err)
	}
	// The two read surfaces are distinct; an invalid combination is not
	// silently interpreted as execution or submission.
	if err = runDeploymentWorker(ctx, append(args, "-status", worker.Operation), &out); err == nil {
		t.Fatal("ambiguous observation accepted")
	}
	if err = os.WriteFile(worker.Plan, []byte("modified fixture intent"), 0600); err != nil {
		t.Fatal(err)
	}
	if err = runDeploymentWorker(ctx, args, &out); err == nil {
		t.Fatal("modified worker plan reported valid")
	}
}

func TestLocalInstallationExpectedConfiguration(t *testing.T) {
	f := newInstallFixture(t)
	p := f.input
	p.ExpectedConfiguration = installIdentity([]byte("different configuration"))
	for _, action := range []string{"install-preview", "install-prepare"} {
		if got, err := f.run(p, action); err == nil || got.Update.Plan != nil || got.Worker != nil {
			t.Fatal("different configuration qualified", action, err)
		}
		f.absent(p.Store, f.fragment, f.reloadLog)
	}
	p.ExpectedConfiguration = installIdentity(f.rawConfig)
	got, err := f.run(p, "install-prepare")
	if err != nil {
		t.Fatal(err)
	}
	f.assertPrepared(got)
}
