package main

import (
	"context"
	"errors"
	"flag"
	"io"

	"github.com/AChWorks/nodrix/internal/artifact"
	"github.com/AChWorks/nodrix/internal/deployment"
	"github.com/AChWorks/nodrix/internal/diagnostic"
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
	Quiesce         bool                              `json:"quiesce,omitempty"`
}

func executeLocalDeployment(ctx context.Context, p localDeploymentPlan) (deployment.ActivationRecord, error) {
	store, err := deployment.OpenVersionStore(ctx, p.Store)
	if err != nil {
		return deployment.ActivationRecord{}, err
	}
	runtime, err := store.BindSystemdRuntime(p.Binding, nil, nil)
	if err != nil {
		return deployment.ActivationRecord{}, err
	}
	runtime, err = store.BindApplicationPreparation(ctx, runtime, p.Preparation)
	if err != nil {
		return deployment.ActivationRecord{}, err
	}
	request := deployment.ActivationRequest{
		ID: p.Operation, Role: p.Binding.Role, Service: runtime.Service,
		Previous: p.Previous, Target: p.Target, ExpectedRunning: p.ExpectedRunning,
		Preparation: runtime.Preparation, Quiesce: p.Quiesce,
	}
	return store.Activate(ctx, request, runtime)
}

func runDeploymentWorker(ctx context.Context, args []string, out io.Writer) error {
	f := flag.NewFlagSet("deployment-worker", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	plan := f.String("plan", "", "")
	storePath := f.String("store", "", "")
	status := f.String("status", "", "")
	if err := f.Parse(args); err != nil || f.NArg() != 0 {
		return diagnostic.Known("deployment.worker.arguments", "validation", errors.New("select one local plan or a store and operation identity"))
	}
	if *status != "" && *storePath != "" && *plan == "" {
		store, err := deployment.OpenVersionStore(ctx, *storePath)
		if err != nil {
			return err
		}
		record, err := store.ActivationStatus(ctx, *status)
		if err != nil {
			return err
		}
		return emitRecovery(out, record)
	}
	if *plan == "" || *status != "" || *storePath != "" {
		return diagnostic.Known("deployment.worker.arguments", "validation", errors.New("select one protected local deployment plan"))
	}
	var p localDeploymentPlan
	if err := readSelectedConfig(*plan, &p); err != nil {
		return err
	}
	record, err := executeLocalDeployment(ctx, p)
	if record.Request.ID != "" {
		// Preserve structured partial outcome even when a native operation
		// is unresolved. A later worker can inspect its durable state.
		return errors.Join(err, emitRecovery(out, record))
	}
	return err
}
