package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/AChWorks/nodrix/internal/artifact"
	"github.com/AChWorks/nodrix/internal/certificates"
	"github.com/AChWorks/nodrix/internal/deployment"
	"github.com/AChWorks/nodrix/internal/diagnostic"
)

// Private structured local installation consumer. The trusted local
// administrator selects source trust, existing native dependencies,
// protected config and OS service identities. It does not accept
// Controller/Agent network requests or arbitrary native commands.
type localLifecyclePlan struct {
	Store          string                              `json:"store"`
	Unit           *deployment.NativeUnitPlan          `json:"unit,omitempty"`
	UnitSource     string                              `json:"unit_source,omitempty"`
	AdoptUnit      bool                                `json:"adopt_unit,omitempty"`
	Binding        *deployment.SystemdBinding          `json:"binding,omitempty"`
	Artifact       artifact.Identity                   `json:"artifact,omitzero"`
	Source         string                              `json:"source,omitempty"`
	Release        *deployment.ReleaseExecutable       `json:"release,omitempty"`
	Sources        []deployment.ArtifactSource         `json:"sources,omitempty"`
	ReleaseRequest *deployment.ReleaseRequest          `json:"release_request,omitempty"`
	Metadata       *deployment.ArtifactSource          `json:"metadata,omitempty"`
	ReleaseInstall *deployment.ReleaseInstallPlan      `json:"release_install,omitempty"`
	ArchiveMembers []deployment.ArchiveMemberSelection `json:"archive_members,omitempty"`
	Activation     *localDeploymentPlan                `json:"activation,omitempty"`
	// Explicitly retain the prepared installation's target executable as
	// its worker, using the existing immutable worker plan. No scheduling.
	RetainWorkerPlan bool `json:"retain_worker_plan,omitempty"`
	// Selected ordinary boot enablement for the composed install-run action.
	EnableOnBoot bool `json:"enable_on_boot,omitempty"`
	// Caller-selected ordinary enrollment expiry; this action emits only
	// the existing registration document, without contacting a Controller.
	RegistrationExpiresAt string `json:"registration_expires_at,omitempty"`
	// Optional expected Controller epoch for an explicitly bound enrollment.
	RegistrationEpoch string `json:"registration_epoch,omitempty"`

	// Optional independently selected exact configuration identity. The
	// composed SSH install and enrollment use the same selection; the
	// ordinary local/manual consumer can still inspect an existing config.
	ExpectedConfiguration artifact.Identity `json:"expected_configuration,omitzero"`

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
	switch *action {
	case "certificate-provision", "certificate-inspect", "certificate-list":
		var selection localCertificatePlan
		if err := readSelectedConfig(*plan, &selection); err != nil {
			return err
		}
		if *action == "certificate-list" {
			if selection.Generation != "" || selection.Method != "" || selection.Certificate != "" || selection.Key != "" || selection.Validity != 0 || len(selection.Names) != 0 {
				return lifecycleArgument("certificate listing selects only the local store")
			}
			entries, err := certificates.Inventory(ctx, selection.Store, uint32(os.Geteuid()))
			if err != nil {
				return diagnostic.Wrap("certificates.inventory", err)
			}
			return emitRecovery(out, entries)
		}
		result, err := runLocalCertificate(ctx, *action, selection)
		if result.Generation == "" {
			return err
		}
		return errors.Join(err, emitRecovery(out, result))
	case "controller-trust-prepare":
		var selection localControllerTrustPlan
		if err := readSelectedConfig(*plan, &selection); err != nil {
			return err
		}
		result, err := prepareControllerTrust(ctx, selection)
		if err != nil {
			return err
		}
		return emitRecovery(out, result)
	case "native-package-preview", "native-package-apply":
		var selection localNativePackagePlan
		if err := readSelectedConfig(*plan, &selection); err != nil {
			return err
		}
		if *action == "native-package-preview" {
			result, err := previewNativePackage(ctx, selection)
			return errors.Join(err, emitRecovery(out, result))
		}
		result, err := applyNativePackage(ctx, selection, os.Stdin, os.Stderr)
		return errors.Join(err, emitRecovery(out, result))
	case "stl-release-prepare":
		var selection localSTLReleasePlan
		if err := readSelectedConfig(*plan, &selection); err != nil {
			return err
		}
		result, err := prepareSTLRelease(ctx, selection, os.Stderr)
		return errors.Join(err, emitRecovery(out, result))
	case "stl-native-operation":
		var selection localSTLNativePlan
		if err := readSelectedConfig(*plan, &selection); err != nil {
			return err
		}
		result, err := applyLocalSTLNative(ctx, selection, os.Stderr)
		return errors.Join(err, emitRecovery(out, result))
	case "native-engine-install-prepare":
		var selection localEngineInstallPlan
		if err := readSelectedConfig(*plan, &selection); err != nil {
			return err
		}
		result, err := prepareLocalEngineInstall(ctx, selection)
		return errors.Join(err, emitRecovery(out, result))
	case "native-engine-prepare":
		var selection localEngineConfigurationPlan
		if err := readSelectedConfig(*plan, &selection); err != nil {
			return err
		}
		result, err := prepareLocalEngineConfiguration(ctx, selection)
		return errors.Join(err, emitRecovery(out, result))
	case "configuration-prepare":
		var selection localConfigurationPlan
		if err := readSelectedConfig(*plan, &selection); err != nil {
			return err
		}
		raw, err := readIdentityPrivate(selection.Source)
		if err != nil {
			return err
		}
		result, err := prepareLocalConfiguration(ctx, selection.Role, selection.Mode, raw, selection.Directory)
		return errors.Join(err, emitRecovery(out, result))
	case "node-identity-prepare":
		var selection localNodeIdentityPlan
		if err := readSelectedConfig(*plan, &selection); err != nil {
			return err
		}
		result, err := prepareNodeIdentity(ctx, selection)
		if err != nil {
			return err
		}
		return emitRecovery(out, result)
	case "node-client-issue":
		var selection localClientIssuePlan
		if err := readSelectedConfig(*plan, &selection); err != nil {
			return err
		}
		result, err := issueLocalNodeClient(ctx, selection)
		if err != nil {
			return err
		}
		return emitRecovery(out, result)
	case "node-identity-finalize":
		var selection localNodeFinalizePlan
		if err := readSelectedConfig(*plan, &selection); err != nil {
			return err
		}
		result, err := finalizeLocalNodeIdentity(ctx, selection)
		if err != nil {
			return err
		}
		return emitRecovery(out, result)
	case "controller-setup-prepare":
		var selection localControllerSetupPlan
		if err := readSelectedConfig(*plan, &selection); err != nil {
			return err
		}
		result, err := prepareControllerSetup(ctx, selection)
		return errors.Join(err, emitRecovery(out, result))
	case "controller-onboarding-prepare":
		var selection localControllerOnboardingPlan
		if err := readSelectedConfig(*plan, &selection); err != nil {
			return err
		}
		result, err := prepareControllerOnboarding(ctx, selection)
		if err != nil {
			return err
		}
		return emitRecovery(out, result)
	case "ssh-onboarding-stage":
		return publishLocalOnboarding(ctx, *plan, out)
	case "ssh-credential-key-provision":
		var selection struct {
			Directory string `json:"directory"`
		}
		if err := readSelectedConfig(*plan, &selection); err != nil {
			return err
		}
		key, err := deployment.ProvisionSSHCredentialKey(ctx, selection.Directory)
		if err != nil {
			return err
		}
		return emitRecovery(out, map[string]string{"key_file": key})
	}
	var p localLifecyclePlan
	if err := readSelectedConfig(*plan, &p); err != nil {
		return err
	}
	return runLocalLifecyclePlan(ctx, p, *action, out)
}

func runLocalLifecyclePlan(ctx context.Context, p localLifecyclePlan, action string, out io.Writer) error {
	if action == "enrollment-prepare" {
		registration, err := prepareLocalEnrollment(ctx, p)
		if err != nil {
			return err
		}
		return emitRecovery(out, registration)
	}
	if action != "release-discover" {
		if !filepath.IsAbs(p.Store) {
			return lifecycleArgument("select an absolute version store path")
		}
		if action == "store-init" {
			_, created, err := openOrCreateLocalStore(ctx, p.Store)
			if err != nil {
				return err
			}
			return emitRecovery(out, map[string]any{"store": p.Store, "created": created})
		}
	}
	emit := func(v any, err error) error { return errors.Join(err, emitRecovery(out, v)) }
	if p.SourceTimeout < 0 {
		return lifecycleArgument("source timeout must be nonnegative")
	}
	var client *http.Client
	if p.SourceTimeout > 0 {
		client = &http.Client{Timeout: time.Duration(p.SourceTimeout)}
	}
	if action == "release-discover" {
		if p.Metadata == nil {
			return lifecycleArgument("select accepted release metadata source")
		}
		result, err := deployment.DiscoverGitHubRelease(ctx, *p.Metadata, client)
		return emit(result, err)
	}

	switch action {
	case "install-run":
		result, e := runPreparedLocalInstallation(ctx, p, client)
		return emit(result, e)
	case "install-preview", "install-prepare":
		result, e := prepareLocalInstallation(ctx, p, client, action == "install-preview")
		return emit(result, e)
	}
	store, err := deployment.OpenVersionStore(ctx, p.Store)
	if err != nil {
		return err
	}
	switch action {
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
	case "release-archive-acquire":
		result, e := store.AcquireReleaseArchive(ctx, deployment.ReleaseArchivePlan{Release: p.Release, Sources: p.Sources, ReleaseInstall: p.ReleaseInstall, Members: p.ArchiveMembers}, client)
		return emit(result, e)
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
	switch action {
	case "unit-install", "unit-adopt":
		var raw []byte
		if action == "unit-install" {
			raw, err = readLocalUnitSource(p.UnitSource)
			if err != nil {
				return err
			}
		}
		status, e := store.InstallSystemdUnit(ctx, *p.Unit, raw, action == "unit-adopt")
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
		if deployment.IsOrdinaryApplication(p.Store, p.Unit.Fragment) {
			status := deployment.ReconcileOrdinaryCommand(ctx)
			if status.State == "unconfirmed" {
				fmt.Fprintln(os.Stderr, "Local operator command:", status.State, status.Detail)
			}
		}
		return emitRecovery(out, map[string]any{"fragment": p.Unit.Fragment, "detached": true})
	case "unit-remove":
		status, e := store.RemoveSystemdUnit(ctx, *p.Unit)
		if e == nil && deployment.IsOrdinaryApplication(p.Store, p.Unit.Fragment) {
			command := deployment.ReconcileOrdinaryCommand(ctx)
			if command.State == "unconfirmed" {
				fmt.Fprintln(os.Stderr, "Local operator command:", command.State, command.Detail)
			}
		}
		return emit(status, e)
	case "unit-stop", "unit-enable", "unit-disable":
		if p.Binding == nil {
			return lifecycleArgument("select exact application service binding")
		}
		status, e := store.ManageSystemdApplication(ctx, *p.Unit, *p.Binding, action[5:])
		return emit(status, e)
	default:
		return lifecycleArgument("unknown local deployment lifecycle action")
	}
}
