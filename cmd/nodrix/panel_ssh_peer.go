package main

import (
	"context"
	"encoding/json"
	"net/http"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/deployment"
	"github.com/AChWorks/nodrix/internal/diagnostic"
)

// An explicit owner-only observation of a selected SSH peer. The
// observed key is not an admission or saved trust record. The actual
// installation still authenticates using the independently selected pin.
type onboardingPeerResult struct {
	Observation *deployment.SSHHostKeyObservation   `json:"observation,omitempty"`
	Credentials []controller.SSHCredentialSelection `json:"credentials,omitempty"`
	Error       string                              `json:"error,omitempty"`
}

func (p *panel) onboardingPeerAction(w http.ResponseWriter, r *http.Request, s panelSession) {
	if !panelForm(w, r, s) {
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	emit := func(v onboardingPeerResult, err error) {
		if err != nil {
			v = onboardingPeerResult{Error: diagnostic.Describe(err).String()}
			w.WriteHeader(http.StatusBadRequest)
		}
		_ = json.NewEncoder(w).Encode(v)
	}
	if p.backup == nil || p.backup.store == nil {
		emit(onboardingPeerResult{}, onboardingError("peer", "active Controller required"))
		return
	}
	form := onboardingCreateForm(r)
	var peer deployment.SSHPeer
	switch r.PostForm.Get("peer") {
	case "target":
		peer = form.Target
	case "jump":
		peer = form.Jump
	default:
		emit(onboardingPeerResult{}, onboardingError("peer", "select the target or jump host"))
		return
	}
	ctx, cancel := p.operationContext(r)
	defer cancel()
	switch r.PostForm.Get("action") {
	case "credentials":
		if p.cfg.SSHCredentialKey == "" {
			emit(onboardingPeerResult{}, onboardingError("credential_key", "saved credentials are not configured; use operation-only authentication"))
			return
		}
		choices, err := p.backup.store.ListSSHCredentialsForPeer(ctx, peer)
		emit(onboardingPeerResult{Credentials: choices}, err)
	case "observe":
		var jump *deployment.SSHLogin
		if r.PostForm.Get("peer") == "target" && form.JumpEnabled == "yes" {
			// Only the explicitly pinned jump authenticates. No save,
			// replacement, target authentication or install is performed.
			input, err := parseOnboardingAuth(r, "jump", form.Jump)
			if err != nil {
				emit(onboardingPeerResult{}, err)
				return
			}
			key, err := p.onboardingKey(input.Login.Saved != nil)
			if err != nil {
				emit(onboardingPeerResult{}, err)
				return
			}
			login, err := p.backup.store.ResolveSSHBootstrapLogin(ctx, key, input.Login.Peer, input.Login.Saved, input.Login.Supplied)
			if err != nil {
				emit(onboardingPeerResult{}, err)
				return
			}
			jump = &login
		}
		observed, err := deployment.ObserveSSHHostKey(ctx, peer, jump)
		emit(onboardingPeerResult{Observation: &observed}, err)
	default:
		emit(onboardingPeerResult{}, onboardingError("peer", "select host-key observation or saved credential lookup"))
	}
}

// Saved choices are optional metadata. If their lookup fails, keep the
// operation-only path and the actual installation/registration receipt
// available; explain the missing optional list instead of hiding the page.
func (p *panel) fillIndependentSSHChoices(ctx context.Context, v *panelOnboardingView, target deployment.SSHPeer, jump *deployment.SSHPeer) {
	if !v.KeyConfigured {
		return
	}
	v.TargetChoices, v.JumpChoices = nil, nil
	v.SSHChoicesUnavailable = false
	var err error
	v.TargetChoices, err = p.backup.store.ListSSHCredentialsForPeer(ctx, target)
	if err != nil {
		v.SSHChoicesUnavailable = true
	}
	if jump != nil {
		v.JumpChoices, err = p.backup.store.ListSSHCredentialsForPeer(ctx, *jump)
		if err != nil {
			v.SSHChoicesUnavailable = true
		}
	}
}
