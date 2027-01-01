package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"

	"github.com/AChWorks/nodrix/internal/artifact"
	"github.com/AChWorks/nodrix/internal/deployment"
	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// Private native one-shot input. A trusted local owner selects the existing
// unit, exact verified versions and recovery storage. This is a machine
// execution boundary, not a public installer, a remote effect endpoint,
// a new grant model or the final operator UX.
type localDeploymentPlan struct {
	Store           string                            `json:"store"`
	Operation       string                            `json:"operation"`
	Binding         deployment.SystemdBinding         `json:"binding"`
	Previous        artifact.Identity                 `json:"previous"`
	Target          artifact.Identity                 `json:"target"`
	ExpectedRunning artifact.Identity                 `json:"expected_running,omitzero"`
	Preparation     deployment.ApplicationPreparation `json:"preparation"`
	// Optional exact effective Agent route selection for an ordinary restart.
	ManagementChange             *protocol.ManagementPathChange         `json:"management_change,omitempty"`
	ManagementPathsSHA256        string                                 `json:"management_paths_sha256,omitempty"`
	TelemetryChange              *protocol.TelemetryConfigurationChange `json:"telemetry_change,omitempty"`
	TelemetryConfigurationSHA256 string                                 `json:"telemetry_configuration_sha256,omitempty"`
	Restart                      bool                                   `json:"restart,omitempty"`
	Quiesce                      bool                                   `json:"quiesce,omitempty"`
	EnableOnBoot                 bool                                   `json:"enable_on_boot,omitempty"`
	ExpectedRequest              *deployment.ActivationRequest          `json:"expected_request,omitempty"`
	OwnedUnit                    *deployment.NativeUnitPlan             `json:"owned_unit,omitempty"`
	GuidedAgent                  bool                                   `json:"guided_agent,omitempty"`
	RemoteRequestSHA256          string                                 `json:"remote_request_sha256,omitempty"`
}

func bindLocalDeployment(ctx context.Context, p localDeploymentPlan) (deployment.VersionStore, deployment.ActivationRuntime, deployment.ActivationRequest, error) {
	store, err := deployment.OpenVersionStore(ctx, p.Store)
	if err != nil {
		return store, deployment.ActivationRuntime{}, deployment.ActivationRequest{}, err
	}
	var generation string
	if p.OwnedUnit != nil {
		if p.OwnedUnit.Fragment.Role != p.Binding.Role || filepath.Base(p.OwnedUnit.Fragment.Path) != p.Binding.Unit {
			return store, deployment.ActivationRuntime{}, deployment.ActivationRequest{}, diagnostic.Known("deployment.worker.owned_unit", "conflict", errors.New("owned fragment does not match selected application role and unit"))
		}
		if p.Binding.Systemctl != "" && p.OwnedUnit.Systemctl != "" && p.Binding.Systemctl != p.OwnedUnit.Systemctl {
			return store, deployment.ActivationRuntime{}, deployment.ActivationRequest{}, diagnostic.Known("deployment.worker.owned_unit", "conflict", errors.New("native manager selection differs"))
		}
		if p.OwnedUnit.Systemctl != "" {
			p.Binding.Systemctl = p.OwnedUnit.Systemctl
		} else {
			p.OwnedUnit.Systemctl = p.Binding.Systemctl
		}
		status, e := store.InspectSystemdUnit(ctx, *p.OwnedUnit)
		if e != nil {
			return store, deployment.ActivationRuntime{}, deployment.ActivationRequest{}, e
		}
		generation = status.Ownership.Generation
	}
	runtime, err := store.BindSystemdRuntime(p.Binding, nil, nil)
	if err != nil {
		return store, runtime, deployment.ActivationRequest{}, err
	}
	if p.OwnedUnit != nil {
		// The activation role lock also covers native ownership lifecycle.
		// Recheck the selected ownership for every live manager observation
		// rather than relying on the earlier scheduling-time observation.
		original := runtime.MainPID
		runtime.MainPID = func(ctx context.Context) (int, error) {
			status, err := store.InspectSystemdUnit(ctx, *p.OwnedUnit)
			if err != nil {
				return 0, err
			}
			if status.Ownership.Generation != generation {
				return 0, diagnostic.Known("deployment.worker.owned_unit", "conflict", errors.New("native ownership incarnation changed"))
			}
			return original(ctx)
		}
		selected, err := json.Marshal(struct {
			Service    string
			Fragment   deployment.UnitFragment
			Generation string
		}{runtime.Service, p.OwnedUnit.Fragment, generation})
		if err != nil {
			return store, runtime, deployment.ActivationRequest{}, err
		}
		runtime.Service = protocol.Digest(selected)
		runtime.UnitGeneration = generation
	}

	runtime, err = store.BindApplicationPreparation(ctx, runtime, p.Preparation)
	if err != nil {
		return store, runtime, deployment.ActivationRequest{}, err
	}
	if p.ManagementPathsSHA256 != "" || p.ManagementChange != nil {
		runtime, err = bindManagementPathsActivation(ctx, p, runtime)
		if err != nil {
			return store, runtime, deployment.ActivationRequest{}, err
		}
	}
	if p.TelemetryConfigurationSHA256 != "" || p.TelemetryChange != nil {
		if p.ManagementChange != nil || p.ManagementPathsSHA256 != "" {
			return store, runtime, deployment.ActivationRequest{}, lifecycleArgument("select one Agent configuration transition")
		}
		runtime, err = bindTelemetryConfigurationActivation(ctx, p, runtime)
		if err != nil {
			return store, runtime, deployment.ActivationRequest{}, err
		}
	}
	if p.EnableOnBoot {
		if p.OwnedUnit == nil {
			return store, runtime, deployment.ActivationRequest{}, lifecycleArgument("boot enablement requires the selected owned application unit")
		}
		runtime, err = store.BindActivationBootEnablement(*p.OwnedUnit, runtime)
		if err != nil {
			return store, runtime, deployment.ActivationRequest{}, err
		}
	}
	request := deployment.ActivationRequest{
		ID: p.Operation, Role: p.Binding.Role, Service: runtime.Service,
		Previous: p.Previous, Target: p.Target, ExpectedRunning: p.ExpectedRunning,
		Preparation: runtime.Preparation, Quiesce: p.Quiesce, Restart: p.Restart, EnableOnBoot: p.EnableOnBoot,
	}
	if p.ExpectedRequest != nil && *p.ExpectedRequest != request {
		return store, runtime, request, diagnostic.Known("deployment.worker.binding", "conflict", errors.New("scheduled activation binding changed; inspect the selected service and configuration"))
	}
	return store, runtime, request, nil
}

func executeLocalDeployment(ctx context.Context, p localDeploymentPlan) (deployment.ActivationRecord, error) {
	var lock *managementPathsLock
	if p.ManagementChange != nil || p.TelemetryChange != nil {
		var err error
		lock, err = lockManagementPaths(ctx, p.Binding.Config, syscall.LOCK_EX)
		if err != nil {
			return deployment.ActivationRecord{}, err
		}
		defer lock.Close()
	}
	store, runtime, request, err := bindLocalDeployment(ctx, p)
	if err != nil {
		return deployment.ActivationRecord{}, err
	}
	if p.ManagementChange != nil {
		restart := runtime.Restart
		runtime.Restart = func(ctx context.Context, expected *deployment.ProcessEvidence) error {
			var c agentConfig
			if err := config(p.Binding.Config, &c); err != nil {
				return err
			}
			// Publication is inside the existing persisted restart-intent
			// boundary and the role + local settings locks. A lost worker
			// reply is reconciled, never an implicit second publication.
			if _, err := saveLocalManagementPathsLocked(ctx, p.Binding.Config, c, &p.ManagementChange.Desired, p.ManagementChange.ExpectedSHA256(), lock); err != nil {
				return err
			}
			return restart(ctx, expected)
		}
	}
	if p.TelemetryChange != nil {
		restart := runtime.Restart
		runtime.Restart = func(ctx context.Context, expected *deployment.ProcessEvidence) error {
			if err := saveTelemetryConfigurationLocked(ctx, p.Binding.Config, p.TelemetryChange.Desired, p.TelemetryChange.Previous.Fingerprint(), lock); err != nil {
				return err
			}
			return restart(ctx, expected)
		}
	}
	var record deployment.ActivationRecord
	if p.GuidedAgent {
		if p.Binding.Role != deployment.AgentRole || p.ExpectedRequest == nil || !protocol.ValidDigest(p.RemoteRequestSHA256) ||
			p.ManagementChange != nil || p.TelemetryChange != nil {
			return record, lifecycleArgument("guided recovery requires an admitted Agent release")
		}
		result, e := store.ActivateWithRecovery(ctx, request, runtime, nil)
		record, err = result.Update, e
	} else {
		record, err = store.Activate(ctx, request, runtime)
	}
	// PATH publication is separate from the historical activation receipt.
	// Repair it on successful native updates, including upgrades from an
	// older installation that had no command link.
	if err == nil && record.Phase == "verified" && p.OwnedUnit != nil &&
		deployment.IsOrdinaryApplication(p.Store, p.OwnedUnit.Fragment) {
		status := deployment.ReconcileOrdinaryCommand(ctx)
		if status.State != "available" {
			fmt.Fprintln(os.Stderr, "Local operator command:", status.State, status.Detail)
		}
	}
	return record, err
}

// Prepare the exact native binding at scheduling time, without performing
// the activation. The independently started worker recomputes it and must
// match the protected scheduled request before any native effect.
func scheduleLocalDeployment(ctx context.Context, p localDeploymentPlan, worker artifact.Identity, out io.Writer) error {
	store, _, request, err := bindLocalDeployment(ctx, p)
	if err != nil {
		return err
	}
	if record, e := store.ActivationStatus(ctx, p.Operation); e == nil {
		if record.Request != request {
			return diagnostic.Known("deployment.worker.operation", "conflict", errors.New("operation belongs to a different activation"))
		}
		if record.Phase == "verified" {
			return emitRecovery(out, record)
		}
	} else if !errors.Is(e, os.ErrNotExist) {
		return e
	}
	if _, err = store.VerifiedExecutable(ctx, p.Target); err != nil {
		return err
	}
	p.ExpectedRequest = &request
	raw, err := json.Marshal(p)
	if err != nil {
		return err
	}
	submitted, err := store.ScheduleWorker(ctx, p.Operation, worker, raw, p.Binding.Busctl)
	if submitted.Unit != "" {
		return errors.Join(err, emitRecovery(out, submitted))
	}
	return err
}

func readLocalDeploymentPlan(path, digest string) (p localDeploymentPlan, err error) {
	if digest == "" {
		err = readSelectedConfig(path, &p)
		return
	}
	// Scheduled native argv binds the exact bytes of the local snapshot.
	// Decode that same opened file, not a second lookup of mutable input.
	if !protocol.ValidDigest(digest) {
		return p, errors.New("exact scheduled plan digest required")
	}
	absolute, err := filepath.Abs(path)
	if err != nil {
		return p, err
	}
	f, err := openConfig(absolute)
	if err != nil {
		return p, err
	}
	defer f.Close()
	raw, err := io.ReadAll(f)
	if err != nil {
		return p, err
	}
	if protocol.Digest(raw) != digest {
		return p, diagnostic.Known("deployment.worker.plan", "integrity", errors.New("scheduled deployment plan differs from admitted bytes"))
	}
	if err = decodeConfig(bytes.NewReader(raw), &p); err != nil {
		return p, err
	}
	if p.ExpectedRequest == nil {
		return p, errors.New("scheduled deployment plan lacks its admitted request")
	}
	return p, nil
}

func runDeploymentWorker(ctx context.Context, args []string, out io.Writer) error {
	f := flag.NewFlagSet("deployment-worker", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	plan := f.String("plan", "", "")
	storePath := f.String("store", "", "")
	status := f.String("status", "", "")
	prepared := f.String("prepared", "", "")
	schedule := f.Bool("schedule", false, "")
	workerSHA := f.String("worker-sha256", "", "")
	workerBytes := f.Int64("worker-bytes", 0, "")
	planSHA := f.String("plan-sha256", "", "")
	if err := f.Parse(args); err != nil || f.NArg() != 0 {
		return diagnostic.Known("deployment.worker.arguments", "validation", errors.New("select one local plan or a store and operation identity"))
	}
	if (*status != "") != (*prepared != "") && *storePath != "" && *plan == "" && !*schedule && *workerSHA == "" && *workerBytes == 0 && *planSHA == "" {
		store, err := deployment.OpenVersionStore(ctx, *storePath)
		if err != nil {
			return err
		}
		if *prepared != "" {
			observed, err := store.ObserveWorkerPlan(ctx, *prepared)
			if err != nil {
				return err
			}
			return emitRecovery(out, observed)
		}
		record, err := store.ActivationStatus(ctx, *status)
		if err != nil {
			return err
		}
		return emitRecovery(out, record)
	}
	if *plan == "" || *status != "" || *prepared != "" || *storePath != "" {
		return diagnostic.Known("deployment.worker.arguments", "validation", errors.New("select one protected local deployment plan"))
	}
	if (*schedule && (!protocol.ValidDigest(*workerSHA) || *workerBytes <= 0)) ||
		(!*schedule && (*workerSHA != "" || *workerBytes != 0)) {
		return diagnostic.Known("deployment.worker.arguments", "validation", errors.New("select the exact installed worker for scheduling, or the admitted plan for execution"))
	}
	p, err := readLocalDeploymentPlan(*plan, *planSHA)
	if err != nil {
		return err
	}
	if *schedule {
		return scheduleLocalDeployment(ctx, p, artifact.Identity{SHA256: *workerSHA, Bytes: *workerBytes}, out)
	}
	record, err := executeLocalDeployment(ctx, p)
	if record.Request.ID != "" {
		// Preserve structured partial outcome even when a native operation
		// is unresolved. A later worker can inspect its durable state.
		return errors.Join(err, emitRecovery(out, record))
	}
	return err
}
