package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/agent"
	"github.com/AChWorks/nodrix/internal/artifact"
	"github.com/AChWorks/nodrix/internal/deployment"
	"github.com/AChWorks/nodrix/internal/protocol"
)

func guidedAgentFixture() (protocol.AgentUpdateRequest, protocol.AgentRuntimeIdentity) {
	old := artifact.Identity{Bytes: 3, SHA256: protocol.Digest([]byte("old"))}
	live := protocol.AgentRuntimeIdentity{Artifact: old, PID: os.Getpid(), BootID: "boot", StartTicks: "100", OS: runtime.GOOS, Arch: runtime.GOARCH}
	req := protocol.AgentUpdateRequest{Version: protocol.Version, Epoch: "epoch", Actor: "test",
		AgentUpdateSelection: protocol.AgentUpdateSelection{ID: "op", Node: "n1", Source: "offline", OS: live.OS, Arch: live.Arch,
			Release: "v1.0.0-dev.123", Artifact: artifact.Identity{Bytes: 3, SHA256: protocol.Digest([]byte("new"))}},
		Guided: &protocol.GuidedAgentUpdate{Previous: old, Generation: deployment.UpdateGeneration(), Channel: "preview"}}
	return req, live
}

func writeGuidedJSON(t *testing.T, path string, value any) {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
}

func TestGuidedAgentAuthority(t *testing.T) {
	req, live := guidedAgentFixture()
	dir := t.TempDir()
	path := filepath.Join(dir, "agent.json")
	writeGuidedJSON(t, path, map[string]string{"node": req.Node, "epoch": req.Epoch})
	if err := checkGuidedAgent(path, req, live); err != nil {
		t.Fatal(err)
	}
	d := updateDirectory(filepath.Join(dir, "updates"))
	ordinary, err := readAgentAuthority(path, d, true)
	if err != nil || !slices.Equal(ordinary.names(), []string{officialProfile}) {
		t.Fatal(ordinary, err)
	}
	if _, err = os.Stat(string(d)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("idle observation wrote local update state", err)
	}
	if _, err = readAgentAuthority(path, d, false); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("advanced operation inherited implicit authority", err)
	}
	if _, err = openUpdateDirectory(string(d)); err != nil {
		t.Fatal(err)
	}
	p := updateProfiles{req.Source: {Kind: deployment.LocalSource, Locator: dir}}
	if err = d.write("sources.json", p); err != nil {
		t.Fatal(err)
	}
	a, err := readAgentAuthority(path, d, true)
	if err != nil || !slices.Equal(a.names(), []string{"github", "offline"}) {
		t.Fatal(a, err)
	}
	if err = a.recheck(path, d, req, live); err != nil {
		t.Fatal(err)
	}
	p[req.Source] = deployment.ArtifactSource{Kind: deployment.LocalSource, Locator: t.TempDir()}
	if err = d.write("sources.json", p); err != nil {
		t.Fatal(err)
	}
	if err = a.recheck(path, d, req, live); err == nil {
		t.Fatal("changed local profile accepted")
	}
	companion := path + ".remote-update.json"
	release := deployment.ReleaseExecutable{Component: "nodrix", Version: req.Release, OS: req.OS, Arch: req.Arch, Identity: req.Artifact}
	local := remoteUpdateLocal{Sources: map[string]remoteUpdateSource{"custom": {Release: &release}, "https://invalid.example/": {}}}
	writeGuidedJSON(t, companion, local)
	_, _, sources := observeAgentUpdates(path)()
	if !slices.Equal(sources, []string{"custom"}) {
		t.Fatal("custom authority extended or locator exposed", sources)
	}
	if err = a.recheck(path, d, req, live); err == nil {
		t.Fatal("new companion ignored")
	}
	custom, err := readAgentAuthority(path, d, true)
	if err != nil || custom.profiles != nil {
		t.Fatal("replacement authority", err)
	}
	local.Store = "changed"
	writeGuidedJSON(t, companion, local)
	if err = custom.recheck(path, d, req, live); err == nil {
		t.Fatal("changed companion accepted")
	}
	writeGuidedJSON(t, companion, 42)
	if _, _, sources = observeAgentUpdates(path)(); len(sources) != 0 {
		t.Fatal("invalid companion restored implicit authority", sources)
	}
	bad := live
	bad.Artifact.Bytes++
	if checkGuidedAgent(path, req, bad) == nil {
		t.Fatal("different running predecessor accepted")
	}
	bad = live
	bad.Arch = "other"
	if checkGuidedAgent(path, req, bad) == nil {
		t.Fatal("different platform accepted")
	}
	writeGuidedJSON(t, path, map[string]string{"node": "other", "epoch": req.Epoch})
	if checkGuidedAgent(path, req, live) == nil {
		t.Fatal("different installed Agent accepted")
	}
}

func TestGuidedAgentCatalog(t *testing.T) {
	ctx := t.Context()
	req, _ := guidedAgentFixture()
	source := deployment.ArtifactSource{Kind: deployment.LocalSource, Locator: t.TempDir()}
	name := "nodrix-" + req.OS + "-" + req.Arch
	asset := filepath.Join(source.Locator, name)
	release := deployment.ReleaseExecutable{Component: "nodrix", Version: req.Release, OS: req.OS, Arch: req.Arch, Identity: req.Artifact}
	manifest := map[string]any{"asset": name, "release": release, "update_generation": req.Guided.Generation,
		"intended_channel": "preview", "artifacts": map[string]artifact.Identity{name: req.Artifact}}
	file := filepath.Join(source.Locator, "candidate.json")
	writeGuidedJSON(t, file, manifest)
	if err := os.WriteFile(asset, []byte("new"), 0600); err != nil {
		t.Fatal(err)
	}
	input, err := guidedAgentSelection(ctx, source, req, nil)
	if err != nil || input.Release == nil || *input.Release != release {
		t.Fatal(input, err)
	}
	store, err := deployment.CreateVersionStore(ctx, filepath.Join(t.TempDir(), "store"))
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(asset, []byte("bad"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = acquireLocalUpdateTarget(ctx, store, input, req.Artifact, nil, &localUpdatePreparation{}); err == nil {
		t.Fatal("tampered asset accepted")
	}
	if err = os.WriteFile(asset, []byte("new"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = acquireLocalUpdateTarget(ctx, store, input, req.Artifact, nil, &localUpdatePreparation{}); err != nil {
		t.Fatal(err)
	}
	if selected, e := store.Selected(ctx, deployment.AgentRole); e != nil || selected != "" {
		t.Fatal("acquisition changed selector", selected, e)
	}
	changed := req
	changed.Artifact.Bytes++
	if _, err = guidedAgentSelection(ctx, source, changed, nil); err == nil {
		t.Fatal("foreign digest accepted")
	}
	manifest["update_generation"] = "other"
	writeGuidedJSON(t, file, manifest)
	if _, err = guidedAgentSelection(ctx, source, req, nil); err == nil {
		t.Fatal("foreign generation accepted")
	}
	profile := remoteUpdateSource{ReleaseInstall: &deployment.ReleaseInstallPlan{
		Request: deployment.ReleaseRequest{Component: "nodrix", OS: req.OS, Arch: req.Arch}, Channel: "stable"}}
	if _, err = remoteUpdateSelection(profile, req); err == nil {
		t.Fatal("custom channel overridden")
	}
}

func TestGuidedAgentInterruptedAndRecovered(t *testing.T) {
	ctx := t.Context()
	req, live := guidedAgentFixture()
	dir := t.TempDir()
	path := filepath.Join(dir, "store")
	store, err := deployment.CreateVersionStore(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	worker := filepath.Join(dir, "old")
	if err = os.WriteFile(worker, []byte("old"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = store.Install(ctx, live.Artifact, worker); err != nil {
		t.Fatal(err)
	}
	j, err := agent.Open(ctx, filepath.Join(dir, "journal.db"), req.Node, req.Epoch, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	want := deployment.ActivationRequest{ID: req.NativeOperation(), Role: deployment.AgentRole, Service: protocol.Digest([]byte("binding")),
		Previous: live.Artifact, ExpectedRunning: live.Artifact, Target: req.Artifact, Preparation: protocol.Digest([]byte("preparation")), Quiesce: true}
	plan := localDeploymentPlan{GuidedAgent: true, Store: path, Operation: want.ID, ExpectedRequest: &want, Binding: deployment.SystemdBinding{Role: deployment.AgentRole},
		Previous: live.Artifact, Target: req.Artifact, ExpectedRunning: live.Artifact, Quiesce: true, RemoteRequestSHA256: req.Fingerprint()}
	raw, err := json.Marshal(plan)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = store.PrepareWorkerPlan(ctx, want.ID, live.Artifact, raw); err != nil {
		t.Fatal(err)
	}
	if first, e := j.AdmitUpdate(ctx, req, path, protocol.Digest(raw)); e != nil || !first {
		t.Fatal(first, e)
	}
	// No companion or service exists. A retry must only observe the
	// retained plan, including after interrupted submission.
	handle := makeRemoteUpdateHandler(j, filepath.Join(dir, "missing"))
	check := func(phase, failure string) protocol.AgentUpdateReport {
		t.Helper()
		got, e := handle(ctx, req, live)
		if e != nil || got.Phase != phase || got.Failure != failure || got.ValidateFor(req) != nil {
			t.Fatal(got, e)
		}
		return got
	}
	check(protocol.UpdateUnconfirmed, "")
	check(protocol.UpdateUnconfirmed, "")
	save := func(record deployment.ActivationRecord) {
		t.Helper()
		writeGuidedJSON(t, filepath.Join(path, ".nodrix-activation-"+protocol.Digest([]byte(record.Request.ID))+".json"), record)
	}
	now := time.Now().UTC()
	before := deployment.ProcessEvidence{State: "observed", PID: live.PID, BootID: live.BootID, StartTicks: live.StartTicks, File: &deployment.FileEvidence{Identity: live.Artifact}}
	primary := deployment.ActivationRecord{Request: want, Phase: "preparing", PreparedAt: now, StopRequested: true, PreviousProcess: &before}
	save(primary)
	check(protocol.UpdatePreparing, "")
	undo, ok := deployment.GuidedRollbackRequest(primary)
	if !ok || undo.Previous != live.Artifact || undo.Preparation != "" || undo.Quiesce {
		t.Fatal("invalid stopped-binary recovery", undo)
	}
	reverse := deployment.ActivationRecord{Request: undo, Phase: "restart_requested", RestartRequested: true, PreparedAt: now}
	save(reverse)
	check(protocol.UpdateUnconfirmed, "recovery_unconfirmed")
	restored := before
	restored.PID++
	restored.StartTicks = "200"
	reverse.Phase, reverse.VerifiedAt, reverse.VerifiedProcess = "verified", &now, &restored
	save(reverse)
	report := check(protocol.UpdateRolledBack, "")
	if report.Reconnect(req, &live, "", "") != "" || report.Reconnect(req, report.Activated, "", "") != "activation_incarnation" {
		t.Fatal("stale or missing reconnect", report)
	}
	next := *report.Activated
	next.StartTicks = "301"
	if report.Reconnect(req, &next, "", "") != "subsequent_incarnation" {
		t.Fatal("later exact predecessor missing")
	}
	next.Artifact = req.Artifact
	if report.Reconnect(req, &next, "", "") != "" {
		t.Fatal("failed target reconnected as predecessor")
	}
	primary.Phase, primary.RestartRequested = "restart_requested", true
	primary.Backup = &deployment.StatePreparation{Kind: "fixture", Identity: live.Artifact, Path: worker}
	save(primary)
	check(protocol.UpdateUnconfirmed, "recovery_conflict")
	reverse.Request, ok = deployment.GuidedRollbackRequest(primary)
	if !ok || !reverse.Request.Quiesce || reverse.Request.Previous != req.Artifact || reverse.Request.Target != live.Artifact {
		t.Fatal("invalid reverse request", reverse)
	}
	reverse.Backup = primary.Backup
	save(reverse)
	report = check(protocol.UpdateRolledBack, "")
	report.Activated.Artifact = req.Artifact
	if report.ValidateFor(req) == nil {
		t.Fatal("failed bytes accepted as a rollback receipt")
	}
	reverse.Request.Service = "other"
	save(reverse)
	check(protocol.UpdateUnconfirmed, "recovery_conflict")
}
