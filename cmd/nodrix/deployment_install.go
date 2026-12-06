package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"runtime"

	"github.com/AChWorks/nodrix/internal/artifact"
	"github.com/AChWorks/nodrix/internal/deployment"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// Compose the already selected local install/adopt and activation
// contracts. The result is a protected local preparation, not a running
// service, grant, registration, or a second durable executor.
type localInstallationPreparation struct {
	Inspection    deployment.InstallationInspection `json:"inspection"`
	Prerequisites *installationPrerequisites        `json:"prerequisites,omitempty"`
	LocalArtifact *deployment.Observation           `json:"local_artifact,omitempty"`
	Installed     *deployment.InstalledVersion      `json:"installed,omitempty"`
	Unit          *deployment.NativeUnitStatus      `json:"unit,omitempty"`
	Update        localUpdatePreparation            `json:"activation"`
	Worker        *deployment.WorkerSubmission      `json:"worker,omitempty"`
}

func openOrCreateLocalStore(ctx context.Context, path string) (store deployment.VersionStore, created bool, err error) {
	store, err = deployment.CreateVersionStore(ctx, path)
	created = err == nil
	if errors.Is(err, os.ErrExist) {
		store, err = deployment.OpenVersionStore(ctx, path)
	}
	return
}

func readLocalUnitSource(path string) ([]byte, error) {
	if path == "" {
		return nil, nil
	}
	if !filepath.IsAbs(path) {
		return nil, lifecycleArgument("select an absolute unit source")
	}
	f, err := openConfig(path)
	if errors.Is(err, os.ErrNotExist) {
		// The native admission verifies retained exact bytes on recovery.
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	raw, err := io.ReadAll(f)
	return raw, errors.Join(err, f.Close())
}

// Accept a single explicitly selected existing artifact, retained exact
// release, or release metadata selection. No metadata or bytes are
// contacted at preview. Platform labels are not native readiness evidence.
func installationSelection(input localLifecyclePlan, p localDeploymentPlan) (artifact.Identity, error) {
	count := 0
	var selected artifact.Identity
	if input.Artifact != (artifact.Identity{}) {
		count++
		selected = input.Artifact
		if !filepath.IsAbs(input.Source) {
			return selected, lifecycleArgument("select an absolute existing artifact source")
		}
	}
	if input.Release != nil {
		count++
		selected = input.Release.Identity
		if input.Release.Component != "nodrix" || input.Release.Version == "" || input.Release.OS != runtime.GOOS || input.Release.Arch != runtime.GOARCH {
			return selected, lifecycleArgument("select a NODRIX release for this host platform")
		}
	}
	if input.ReleaseInstall != nil {
		count++
		selected = input.ReleaseInstall.ExpectedIdentity
		req := input.ReleaseInstall.Request
		if req.Component != "nodrix" || req.Version == "" || req.Asset == "" || req.OS != runtime.GOOS || req.Arch != runtime.GOARCH ||
			(input.ReleaseInstall.Channel != "stable" && input.ReleaseInstall.Channel != "preview") {
			return selected, lifecycleArgument("select an exact NODRIX release and channel for this host platform")
		}
	}
	if count != 1 {
		return selected, lifecycleArgument("select exactly one local artifact, exact release or metadata selection")
	}
	if p.Target != (artifact.Identity{}) {
		if selected != (artifact.Identity{}) && selected != p.Target {
			return selected, lifecycleArgument("activation target differs from selected artifact identity")
		}
		selected = p.Target
	}
	if input.ReleaseInstall == nil && (selected.Bytes <= 0 || !protocol.ValidDigest(selected.SHA256)) {
		return selected, lifecycleArgument("select exact executable bytes and digest")
	}
	// This consumer prepares first install or an existing same-version
	// start; actual version changes use the existing update preparation
	// and compatible native state capture. Do not infer an upgrade.
	if p.Previous != (artifact.Identity{}) {
		if selected != (artifact.Identity{}) && selected != p.Previous {
			return selected, lifecycleArgument("use update-prepare for a selected version change")
		}
		selected = p.Previous
	}
	return selected, nil
}

func prepareLocalInstallation(ctx context.Context, input localLifecyclePlan, client *http.Client, previewOnly bool) (out localInstallationPreparation, err error) {
	if input.Unit == nil || input.Activation == nil {
		return out, lifecycleArgument("select one local application unit and activation plan")
	}
	p := *input.Activation
	u := *input.Unit
	if !protocol.ValidID(p.Operation) || (p.Store != "" && p.Store != input.Store) ||
		(p.OwnedUnit != nil && p.OwnedUnit.Fragment != u.Fragment) {
		return out, lifecycleArgument("select one exact local installation operation, store and unit")
	}
	p.Store = input.Store
	// Normalize the explicitly selected native client across both consumers.
	if p.Binding.Systemctl == "" {
		p.Binding.Systemctl = u.Systemctl
		if p.Binding.Systemctl == "" && p.OwnedUnit != nil {
			p.Binding.Systemctl = p.OwnedUnit.Systemctl
		}
	}
	if u.Systemctl == "" {
		u.Systemctl = p.Binding.Systemctl
	}
	if p.OwnedUnit != nil && p.OwnedUnit.Systemctl != "" && p.OwnedUnit.Systemctl != u.Systemctl {
		return out, lifecycleArgument("selected native manager differs from owned unit")
	}
	if p.Previous != (artifact.Identity{}) && (p.Previous.Bytes <= 0 || !protocol.ValidDigest(p.Previous.SHA256)) {
		return out, lifecycleArgument("select exact existing predecessor identity")
	}
	target, err := installationSelection(input, p)
	if err != nil {
		return out, err
	}
	var raw []byte
	if !input.AdoptUnit {
		raw, err = readLocalUnitSource(input.UnitSource)
		if err != nil {
			return out, err
		}
	}
	inspect := func(target artifact.Identity) (deployment.InstallationInspection, error) {
		return deployment.InspectInstallation(ctx, p.Store, u, p.Binding, p.Preparation, target, raw, input.AdoptUnit)
	}
	before, err := inspect(target)
	out.Inspection = before
	// Report independent prerequisites even when the selected native
	// manager is unavailable. Discovery remains advisory and uses no
	// new package installation, account creation or service authority.
	prerequisites := inspectInstallationPrerequisites(ctx, p)
	out.Prerequisites = &prerequisites
	if before.Configuration != (artifact.Identity{}) && prerequisites.Configuration != before.Configuration {
		return out, lifecycleArgument("selected configuration changed during prerequisite discovery; inspect again")
	}
	if err != nil {
		return out, err
	}
	if input.ExpectedConfiguration != (artifact.Identity{}) && before.Configuration != input.ExpectedConfiguration {
		return out, lifecycleArgument("selected configuration differs from independently accepted identity")
	}
	if before.Selected != p.Previous.SHA256 || (p.Previous == (artifact.Identity{}) && before.Native.MainPID != 0) {
		return out, lifecycleArgument("existing role selection or running process differs; inspect and explicitly reconcile it before first installation")
	}
	if input.Artifact != (artifact.Identity{}) && before.ArtifactState != "verified_retained" {
		o, e := deployment.Observe(ctx, input.Source, nil)
		out.LocalArtifact = &o
		if e != nil {
			return out, e
		}
		if o.Disk.State != "observed" || o.Disk.File == nil || o.Disk.File.Identity != target {
			return out, lifecycleArgument("selected existing artifact is absent or differs from accepted bytes")
		}
	}
	// Retain the actual selected native clients in the prepared worker plan.
	p.Binding.Systemctl, p.Binding.Busctl, u.Systemctl = before.Systemctl, before.Busctl, before.Systemctl
	// An observation-only preview never acquires the native ownership
	// lock (which can create a lock file). Exact prior-plan admission is
	// checked only when preparing the selected installation.
	if previewOnly {
		return out, nil
	}
	// A previously emitted worker plan may only resume its exact native
	// binding. A different config/ownership cannot be newly admitted.
	if p.ExpectedRequest != nil {
		if _, _, _, err = bindLocalDeployment(ctx, p); err != nil {
			return out, err
		}
	}
	var store deployment.VersionStore
	if before.StoreState == "owned" {
		store, err = deployment.OpenVersionStore(ctx, p.Store)
	} else {
		store, err = deployment.CreateVersionStore(ctx, p.Store)
	}
	if err != nil {
		return out, err
	}
	if input.Artifact != (artifact.Identity{}) {
		v, e := store.Install(ctx, target, input.Source)
		out.Installed = &v
		if e != nil {
			return out, e
		}
		if !v.Durable || v.Identity != target {
			return out, lifecycleArgument("exact durable existing artifact not established")
		}
	} else {
		target, err = acquireLocalUpdateTarget(ctx, store, input, target, client, &out.Update)
		if err != nil {
			return out, err
		}
	}
	p.Target = target

	// Reobserve after source acquisition before creating or admitting the
	// unit. An explicitly coordinated external administrator may change
	// the system; never turn that drift into an accepted installation.
	again, err := inspect(target)
	out.Inspection = again
	if err != nil {
		return out, err
	}
	if again.Selected != before.Selected || again.Configuration != before.Configuration ||
		again.UnitState != before.UnitState || again.EffectiveUnit != before.EffectiveUnit ||
		!reflect.DeepEqual(again.Native, before.Native) ||
		again.ArtifactState != "verified_retained" {
		return out, lifecycleArgument("local installation binding changed during acquisition; inspect before continuing")
	}
	status, err := store.InstallSystemdUnit(ctx, u, raw, input.AdoptUnit)
	out.Unit = &status
	if err != nil {
		return out, err
	}
	after, err := inspect(target)
	out.Inspection = after
	if err != nil {
		return out, err
	}
	if after.Selected != before.Selected || after.Configuration != before.Configuration ||
		after.Native.Ownership == nil || status.Ownership == nil ||
		*after.Native.Ownership != *status.Ownership ||
		after.ArtifactState != "verified_retained" || after.EffectiveUnit == (artifact.Identity{}) ||
		(before.EffectiveUnit != (artifact.Identity{}) && before.EffectiveUnit != after.EffectiveUnit) {
		return out, lifecycleArgument("installed unit or configuration differs from selected preparation; reconcile before activation")
	}
	p.Binding.EffectiveUnit = after.EffectiveUnit
	p.OwnedUnit = &u
	_, native, request, err := bindLocalDeployment(ctx, p)
	if err != nil {
		return out, err
	}
	if native.ConfigurationIdentity != after.Configuration || native.UnitGeneration != after.Native.Ownership.Generation {
		return out, lifecycleArgument("selected application configuration or native ownership changed during binding")
	}
	v, err := store.PreviewActivation(ctx, request, native)
	out.Update.Preview = &v
	if err != nil {
		return out, err
	}
	p.ExpectedRequest = &request
	out.Update.Plan = &p
	if input.RetainWorkerPlan {
		// An explicitly selected target worker uses the same exact durable
		// plan consumed by deployment-worker. Do not create another receipt,
		// selector, service admission or scheduler.
		raw, err := json.Marshal(p)
		if err != nil {
			return out, err
		}
		worker, err := store.PrepareWorkerPlan(ctx, p.Operation, p.Target, raw)
		if err != nil {
			return out, err
		}
		out.Worker = &worker
	}
	return out, nil
}
