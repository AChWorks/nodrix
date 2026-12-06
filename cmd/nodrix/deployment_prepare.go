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
	var acquired deployment.AcquisitionResult
	if input.Release != nil {
		if p.Target != (artifact.Identity{}) && p.Target != input.Release.Identity {
			return out, lifecycleArgument("activation target differs from selected release")
		}
		acquired, err = store.InstallRelease(ctx, *input.Release, input.Sources, client)
		out.Acquisition = &acquired
	} else {
		// The activation's explicit target is already an accepted identity.
		// Bind it to metadata resolution before any asset acquisition, just
		// as the direct release path does. Never mutate the caller's profile.
		selection := *input.ReleaseInstall
		if p.Target != (artifact.Identity{}) {
			if selection.ExpectedIdentity != (artifact.Identity{}) && selection.ExpectedIdentity != p.Target {
				return out, lifecycleArgument("activation target differs from selected metadata identity")
			}
			selection.ExpectedIdentity = p.Target
		}
		r, e := store.ResolveAndInstallRelease(ctx, selection, client)
		out.Release = &r
		err = e
		if r.Acquisition != nil {
			acquired = *r.Acquisition
		}
	}
	if err != nil {
		return out, err
	}
	if !acquired.Installed.Durable || acquired.Installed.Identity != acquired.Release.Identity ||
		(p.Target != (artifact.Identity{}) && p.Target != acquired.Installed.Identity) {
		return out, lifecycleArgument("exact durable activation target not established")
	}
	p.Target = acquired.Installed.Identity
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
