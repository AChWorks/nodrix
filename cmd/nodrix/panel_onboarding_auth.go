package main

import (
	"context"
	"crypto/sha256"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/deployment"
	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// Operation-only credentials are opaque and memory-only, scoped to the
// existing owner session and exact catalog revision. Saved selections
// are resolved afresh; no persistent SSH session or raw secret readback.
type panelOnboardingAuth struct {
	Selection controller.SSHBootstrapAccessSelection
}

func onboardingSessionKey(id, manifest string) string { return id + ":" + manifest }

func (p *panel) setOnboardingAuth(r *http.Request, s panelSession, key string, selected *panelOnboardingAuth) {
	cookie, err := r.Cookie("nodrix-session")
	if err != nil {
		return
	}
	hash := sha256.Sum256([]byte(cookie.Value))
	p.mu.Lock()
	defer p.mu.Unlock()
	current, ok := p.sessions[hash]
	if !ok || current.CSRF != s.CSRF || !current.Expires.After(time.Now()) {
		return
	}
	// A session is read as a value outside the mutex. Copy the map
	// rather than modifying an already observed session's references.
	next := make(map[string]panelOnboardingAuth, len(current.OnboardingAuth)+1)
	for id, auth := range current.OnboardingAuth {
		if id != key {
			next[id] = auth
		}
	}
	if selected != nil {
		next[key] = *selected
	}
	current.OnboardingAuth = next
	p.sessions[hash] = current
}

type onboardingAuthInput struct {
	Login                    controller.SSHBootstrapLoginSelection
	SaveID, ExpectedRevision string
}

func parseCredentialSelection(value string, peer deployment.SSHPeer) (controller.SSHCredentialSelection, error) {
	id, revision, ok := strings.Cut(value, ":")
	if !ok || !protocol.ValidID(id) || !diagnostic.ValidRequestID(revision) {
		return controller.SSHCredentialSelection{}, onboardingError("credential", "select the exact saved credential revision")
	}
	return controller.SSHCredentialSelection{ID: id, Revision: revision, Peer: peer}, nil
}

func parseOnboardingAuth(r *http.Request, prefix string, peer deployment.SSHPeer) (out onboardingAuthInput, err error) {
	out.Login.Peer = peer
	get := func(key string) string { return r.PostForm.Get(prefix + "_" + key) }
	mode := get("mode")
	if mode == "saved" {
		if get("save_id") != "" || get("replace") != "" {
			return out, onboardingError("credential", "choose a saved credential or new authentication to store")
		}
		saved, err := parseCredentialSelection(get("saved"), peer)
		if err != nil {
			return out, err
		}
		out.Login.Saved = &saved
		return out, nil
	}
	var auth deployment.SSHAuthentication
	switch mode {
	case "password":
		auth, err = deployment.SSHPassword(get("password"))
	case "key":
		auth, err = deployment.SSHPrivateKey([]byte(get("key")), []byte(get("passphrase")))
	default:
		return out, onboardingError("credential", "select password, private key or saved credential")
	}
	if err != nil {
		return out, err
	}
	out.Login.Supplied = &auth
	if id := get("save_id"); id != "" {
		if !protocol.ValidID(id) || get("replace") != "" {
			return out, onboardingError("credential", "select a new credential ID or an exact replacement")
		}
		out.SaveID = id
	} else if value := get("replace"); value != "" {
		old, err := parseCredentialSelection(value, peer)
		if err != nil {
			return out, err
		}
		out.SaveID, out.ExpectedRevision = old.ID, old.Revision
	}
	return out, nil
}

func (p *panel) onboardingKey(needed bool) (deployment.SSHCredentialKey, error) {
	if !needed {
		return deployment.SSHCredentialKey{}, nil
	}
	if p.cfg.SSHCredentialKey == "" {
		return deployment.SSHCredentialKey{}, onboardingError("credential_key", "configure the protected local SSH credential key or use operation-only authentication")
	}
	return deployment.LoadSSHCredentialKey(p.cfg.SSHCredentialKey)
}

func (p *panel) resolveOnboardingAccess(ctx context.Context, auth panelOnboardingAuth) (deployment.SSHAccess, error) {
	v := auth.Selection
	key, err := p.onboardingKey(v.Target.Saved != nil || (v.Jump != nil && v.Jump.Saved != nil))
	if err != nil {
		return deployment.SSHAccess{}, err
	}
	return p.backup.store.ResolveSSHBootstrapAccess(ctx, key, v)
}

func (p *panel) connectOnboarding(ctx context.Context, r *http.Request, o sshOnboarding) (panelOnboardingAuth, error) {
	return p.connectOnboardingPeers(ctx, r, o.selected.TargetPeer, o.selected.JumpPeer)
}

// Both the prepared-bundle recovery path and the ordinary shared
// Installer use the exact same peer/credential selection.
func (p *panel) connectOnboardingPeers(ctx context.Context, r *http.Request, targetPeer deployment.SSHPeer, jumpPeer *deployment.SSHPeer) (panelOnboardingAuth, error) {
	var out panelOnboardingAuth
	target, err := parseOnboardingAuth(r, "target", targetPeer)
	if err != nil {
		return out, err
	}
	var jump *onboardingAuthInput
	v := controller.SSHBootstrapAccessSelection{Target: target.Login}
	if jumpPeer != nil {
		input, err := parseOnboardingAuth(r, "jump", *jumpPeer)
		if err != nil {
			return out, err
		}
		jump, v.Jump = &input, &input.Login
	}
	saving := target.SaveID != "" || (jump != nil && jump.SaveID != "")
	if jump != nil && target.SaveID != "" && target.SaveID == jump.SaveID {
		return out, onboardingError("credential", "target and jump saves need distinct credential identities")
	}
	key, err := p.onboardingKey(saving || v.Target.Saved != nil || (v.Jump != nil && v.Jump.Saved != nil))
	if err != nil {
		return out, err
	}
	store := p.backup.store
	if saving {
		// A wrong/missing recovery key must not create a second group
		// of ciphertext encrypted under an unrelated key.
		if _, err = store.VerifySSHCredentialKey(ctx, key); err != nil {
			return out, err
		}
	}
	// Validate exact existing metadata before replacing; the Store
	// still checks CAS at the actual effect.
	for _, input := range []*onboardingAuthInput{&target, jump} {
		if input == nil || input.ExpectedRevision == "" {
			continue
		}
		old, err := store.InspectSSHCredential(ctx, input.SaveID)
		if err != nil {
			return out, err
		}
		if old.Revision != input.ExpectedRevision || old.Peer != input.Login.Peer {
			return out, onboardingError("credential", "saved credential selection changed")
		}
	}
	access, err := store.ResolveSSHBootstrapAccess(ctx, key, v)
	if err != nil {
		return out, err
	}
	if access.Target.Peer() != targetPeer || (access.Jump == nil) != (jumpPeer == nil) ||
		(access.Jump != nil && access.Jump.Peer() != *jumpPeer) {
		return out, onboardingError("selection", "SSH endpoint or jump differs from selected onboarding peer")
	}
	if err = deployment.VerifySSHAccess(ctx, access); err != nil {
		return out, err
	}
	// Each optional save is independently exact and confirmed by the
	// form. If the second fails, the first may already be saved;
	// refresh metadata rather than automatically retrying a create.
	save := func(input onboardingAuthInput) (controller.SSHBootstrapLoginSelection, error) {
		if input.SaveID == "" {
			return input.Login, nil
		}
		saved, err := store.SaveSSHCredential(ctx, key, input.SaveID, input.ExpectedRevision, input.Login.Peer, *input.Login.Supplied)
		if err != nil {
			return controller.SSHBootstrapLoginSelection{}, err
		}
		return controller.SSHBootstrapLoginSelection{Peer: input.Login.Peer, Saved: &saved}, nil
	}
	v.Target, err = save(target)
	if err != nil {
		return out, err
	}
	if jump != nil {
		j, err := save(*jump)
		if err != nil {
			return out, err
		}
		v.Jump = &j
	}
	return panelOnboardingAuth{Selection: v}, nil
}

func (p *panel) removeOnboardingCredential(ctx context.Context, r *http.Request, o sshOnboarding) error {
	peer := o.selected.TargetPeer
	switch r.PostForm.Get("peer") {
	case "target":
	case "jump":
		if o.selected.JumpPeer == nil {
			return errors.New("no selected jump")
		}
		peer = *o.selected.JumpPeer
	default:
		return onboardingError("credential", "select target or jump credential")
	}
	v, err := parseCredentialSelection(r.PostForm.Get("credential"), peer)
	if err != nil {
		return err
	}
	return p.backup.store.DeleteSSHCredential(ctx, v)
}
