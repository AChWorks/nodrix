package main

import (
	"context"
	"errors"
	"flag"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/AChWorks/nodrix/internal/artifact"
	"github.com/AChWorks/nodrix/internal/deployment"
	"github.com/AChWorks/nodrix/internal/diagnostic"
)

// Private structured local installation consumer. The trusted local
// administrator selects source trust, existing native dependencies,
// protected config and OS service identities. It does not accept
// Controller/Agent network requests or arbitrary native commands.
type localLifecyclePlan struct {
	Store          string                         `json:"store"`
	Unit           *deployment.NativeUnitPlan     `json:"unit,omitempty"`
	UnitSource     string                         `json:"unit_source,omitempty"`
	Binding        *deployment.SystemdBinding     `json:"binding,omitempty"`
	Artifact       artifact.Identity              `json:"artifact,omitzero"`
	Source         string                         `json:"source,omitempty"`
	Release        *deployment.ReleaseExecutable  `json:"release,omitempty"`
	Sources        []deployment.ArtifactSource    `json:"sources,omitempty"`
	ReleaseRequest *deployment.ReleaseRequest     `json:"release_request,omitempty"`
	Metadata       *deployment.ArtifactSource     `json:"metadata,omitempty"`
	ReleaseInstall *deployment.ReleaseInstallPlan `json:"release_install,omitempty"`
	Activation     *localDeploymentPlan           `json:"activation,omitempty"`
	// Optional operator-selected per-source request budget, including
	// download time; zero retains the native HTTP client defaults.
	SourceTimeout duration `json:"source_timeout,omitempty"`
}

func lifecycleArgument(detail string) error {
	return diagnostic.Known("deployment.local.arguments", "validation", errors.New(detail))
}

func runLocalLifecycle(ctx context.Context, args []string, out io.Writer) error {
	f := flag.NewFlagSet("deployment-local", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	plan := f.String("plan", "", "")
	action := f.String("action", "", "")
	if err := f.Parse(args); err != nil || f.NArg() != 0 || *plan == "" || *action == "" {
		return lifecycleArgument("select one protected local lifecycle plan and action")
	}
	var p localLifecyclePlan
	if err := readSelectedConfig(*plan, &p); err != nil {
		return err
	}
	if !filepath.IsAbs(p.Store) {
		return lifecycleArgument("select an absolute version store path")
	}
	if *action == "store-init" {
		_, err := deployment.CreateVersionStore(ctx, p.Store)
		created := err == nil
		if errors.Is(err, os.ErrExist) {
			_, err = deployment.OpenVersionStore(ctx, p.Store)
		}
		if err != nil {
			return err
		}
		return emitRecovery(out, map[string]any{"store": p.Store, "created": created})
	}
	store, err := deployment.OpenVersionStore(ctx, p.Store)
	if err != nil {
		return err
	}
	emit := func(v any, err error) error { return errors.Join(err, emitRecovery(out, v)) }
	if p.SourceTimeout < 0 {
		return lifecycleArgument("source timeout must be nonnegative")
	}
	var client *http.Client
	if p.SourceTimeout > 0 {
		client = &http.Client{Timeout: time.Duration(p.SourceTimeout)}
	}

	switch *action {
	case "artifact-observe":
		observed, e := deployment.Observe(ctx, p.Source, nil)
		return emit(observed, e)
	case "artifact-adopt":
		// Exact selected compatible existing binary, copied into immutable
		// storage without altering its original installation or package.
		installed, e := store.Install(ctx, p.Artifact, p.Source)
		return emit(installed, e)
	case "release-resolve":
		if p.ReleaseRequest == nil || p.Metadata == nil {
			return lifecycleArgument("select exact release request and accepted metadata source")
		}
		resolved, e := deployment.ResolveGitHubRelease(ctx, *p.ReleaseRequest, *p.Metadata, client)
		return emit(resolved, e)
	case "release-install":
		if p.ReleaseInstall == nil {
			return lifecycleArgument("select exact release installation plan")
		}
		result, e := store.ResolveAndInstallRelease(ctx, *p.ReleaseInstall, client)
		return emit(result, e)
	case "update-prepare":
		result, e := prepareLocalUpdate(ctx, store, p, client)
		return emit(result, e)
	case "release-acquire":
		if p.Release == nil {
			return lifecycleArgument("select exact release artifact and accepted sources")
		}
		installed, e := store.InstallRelease(ctx, *p.Release, p.Sources, client)
		return emit(installed, e)
	}
	if p.Unit == nil {
		return lifecycleArgument("select one native unit fragment")
	}
	switch *action {
	case "unit-install", "unit-adopt":
		var raw []byte
		if *action == "unit-install" && p.UnitSource != "" {
			// A lost source after a partially published admission is not a
			// reason to download again; the store rechecks retained bytes.
			if !filepath.IsAbs(p.UnitSource) {
				return lifecycleArgument("select an absolute unit source")
			}
			source, e := openConfig(p.UnitSource)
			if e == nil {
				raw, e = io.ReadAll(source)
				e = errors.Join(e, source.Close())
			}
			if e != nil && !errors.Is(e, os.ErrNotExist) {
				return e
			}
		}
		status, e := store.InstallSystemdUnit(ctx, *p.Unit, raw, *action == "unit-adopt")
		return emit(status, e)
	case "unit-status":
		status, e := store.InspectSystemdUnit(ctx, *p.Unit)
		return emit(status, e)
	case "unit-effective-identity":
		identity, e := deployment.ObserveSystemdUnitIdentity(ctx, p.Unit.Systemctl, filepath.Base(p.Unit.Fragment.Path))
		return emit(identity, e)
	case "unit-detach":
		if e := store.DetachSystemdUnit(ctx, *p.Unit); e != nil {
			return e
		}
		return emitRecovery(out, map[string]any{"fragment": p.Unit.Fragment, "detached": true})
	case "unit-remove":
		status, e := store.RemoveSystemdUnit(ctx, *p.Unit)
		return emit(status, e)
	case "unit-stop", "unit-enable", "unit-disable":
		if p.Binding == nil {
			return lifecycleArgument("select exact application service binding")
		}
		status, e := store.ManageSystemdApplication(ctx, *p.Unit, *p.Binding, (*action)[5:])
		return emit(status, e)
	default:
		return lifecycleArgument("unknown local deployment lifecycle action")
	}
}
