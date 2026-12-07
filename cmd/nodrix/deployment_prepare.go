package main

import (
	"context"
	"net/http"

	"github.com/AChWorks/nodrix/internal/artifact"
	"github.com/AChWorks/nodrix/internal/deployment"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// Local preparation joins the accepted source selection to the exact native
// activation contract. Only local owner-selected inputs are consumed. The
// output contains no source locators or credentials and is not a grant or
// a scheduled manager request. A later worker rechecks the exact binding.
type localUpdatePreparation struct {
	Release     *deployment.ReleaseInstallResult `json:"release,omitempty"`
	Acquisition *deployment.AcquisitionResult    `json:"acquisition,omitempty"`
	Preview     *deployment.ActivationPreview    `json:"preview,omitempty"`
	Plan        *localDeploymentPlan             `json:"plan,omitempty"`
}

func prepareLocalUpdate(ctx context.Context, store deployment.VersionStore, input localLifecyclePlan, client *http.Client) (out localUpdatePreparation, err error) {
	if input.Activation == nil || (input.Release == nil) == (input.ReleaseInstall == nil) {
		return out, lifecycleArgument("select one protected local activation and one exact release or metadata selection")
	}
	p := *input.Activation
	if !protocol.ValidID(p.Operation) {
		return out, lifecycleArgument("select an exact activation operation")
	}
	if p.Store != "" && p.Store != input.Store {
		return out, lifecycleArgument("activation store differs from selected acquisition store")
	}
	p.Store = input.Store
	// Resolve the native binding before acquiring anything. This verifies
	// local configuration and ownership, not the selected service state or
	// future compatibility of native recovery data.
	_, _, req, err := bindLocalDeployment(ctx, p)
	if err != nil {
		return out, err
	}
	target, err := acquireLocalUpdateTarget(ctx, store, input, p.Target, client, &out)
	if err != nil {
		return out, err
	}
	p.Target = target
	req.Target = p.Target
	// A previously admitted plan must still match, including the target.
	if p.ExpectedRequest != nil && *p.ExpectedRequest != req {
		return out, lifecycleArgument("prepared release differs from admitted activation")
	}
	// Rebind after acquisition; never bless a configuration/ownership change
	// that happened while selecting the artifact.
	_, runtime, request, err := bindLocalDeployment(ctx, p)
	if err != nil {
		return out, err
	}
	if req != request {
		return out, lifecycleArgument("local activation binding changed during acquisition")
	}
	preview, err := store.PreviewActivation(ctx, request, runtime)
	out.Preview = &preview
	if err != nil {
		return out, err
	}
	p.ExpectedRequest = &request
	out.Plan = &p
	return out, nil
}

// Shared exact S2 acquisition for update and first-install preparation.
func acquireLocalUpdateTarget(ctx context.Context, store deployment.VersionStore, input localLifecyclePlan, target artifact.Identity, client *http.Client, result *localUpdatePreparation) (artifact.Identity, error) {
	var err error
	var acquired deployment.AcquisitionResult
	if input.Release != nil {
		if target != (artifact.Identity{}) && target != input.Release.Identity {
			return artifact.Identity{}, lifecycleArgument("activation target differs from selected release")
		}
		acquired, err = store.InstallRelease(ctx, *input.Release, input.Sources, client)
		result.Acquisition = &acquired
	} else {
		// The activation's explicit target is already an accepted identity.
		// Bind it to metadata resolution before any asset acquisition, just
		// as the direct release path does. Never mutate the caller's profile.
		selection := *input.ReleaseInstall
		if target != (artifact.Identity{}) {
			if selection.ExpectedIdentity != (artifact.Identity{}) && selection.ExpectedIdentity != target {
				return artifact.Identity{}, lifecycleArgument("activation target differs from selected metadata identity")
			}
			selection.ExpectedIdentity = target
		}
		r, e := store.ResolveAndInstallRelease(ctx, selection, client)
		result.Release = &r
		err = e
		if r.Acquisition != nil {
			acquired = *r.Acquisition
		}
	}
	if err != nil {
		return artifact.Identity{}, err
	}
	if !acquired.Installed.Durable || acquired.Installed.Identity != acquired.Release.Identity ||
		(target != (artifact.Identity{}) && target != acquired.Installed.Identity) {
		return artifact.Identity{}, lifecycleArgument("exact durable activation target not established")
	}
	return acquired.Installed.Identity, nil
}
