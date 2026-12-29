package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"time"
)

// Only a token digest is used as a filename. The browser secret is needed
// to verify the proof. CSRF keys, drafts and SSH secrets stay process-local.
type browserLogin struct {
	ID      string
	Human   bool
	Expires time.Time
	Proof   []byte
}

func (p *panel) sessionDir() string { return filepath.Join(p.cfg.State, "web-sessions") }
func (p *panel) sessionPath(k [32]byte) string {
	return filepath.Join(p.sessionDir(), hex.EncodeToString(k[:]))
}
func (p *panel) challenge(token string, v browserLogin) [32]byte {
	writer := "offline"
	if p.backup != nil && p.backup.store != nil {
		writer = p.backup.store.WriterGeneration()
	}
	h := sha256.New()
	_ = json.NewEncoder(h).Encode([]any{"nodrix-web-v1", token, v.ID, v.Human, v.Expires, p.cfg.PublicURL, p.cfg.Owner, p.secure, writer})
	var sum [32]byte
	copy(sum[:], h.Sum(nil))
	return sum
}
func (p *panel) ownerProof(challenge [32]byte) []byte {
	m := hmac.New(sha256.New, []byte(p.cfg.PasswordHash))
	m.Write(challenge[:])
	return m.Sum(nil)
}
func (p *panel) writeSessionState(name string, v any) error {
	d, err := os.Open(p.sessionDir())
	if err != nil {
		return err
	}
	defer d.Close()
	return writePanelJSON(d, name, v)
}

type sessionPolicy struct{ Base, Lifetime time.Duration }

func (p *panel) initSessions() error {
	if err := panelPrivateDir(p.cfg.State, false); err != nil {
		return err
	}
	if err := panelPrivateDir(p.sessionDir(), true); err != nil {
		return err
	}
	raw, err := os.ReadFile(filepath.Join(p.sessionDir(), "policy.json"))
	if err == nil {
		var policy sessionPolicy
		if json.Unmarshal(raw, &policy) != nil || policy.Lifetime <= 0 {
			return panelError("session", "Invalid panel session lifetime state.")
		}
		if policy.Base == p.lifetime {
			p.lifetime = policy.Lifetime
		} else {
			// A changed deployment setting supersedes the old override,
			// even if the operator later restores the previous default.
			if err := p.writeSessionState("policy.json", sessionPolicy{p.lifetime, p.lifetime}); err != nil {
				return err
			}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	p.pruneLogins(time.Now())
	return nil
}
func (p *panel) pruneLogins(now time.Time) {
	if now.Before(p.nextPrune) {
		return
	}
	p.nextPrune = now.Add(time.Hour)
	entries, err := os.ReadDir(p.sessionDir())
	if err != nil {
		return
	}
	for _, e := range entries {
		if len(e.Name()) != 64 || !e.Type().IsRegular() {
			continue
		}
		if _, err := hex.DecodeString(e.Name()); err != nil {
			continue
		}
		path := filepath.Join(p.sessionDir(), e.Name())
		raw, err := os.ReadFile(path)
		var v browserLogin
		if err == nil && json.Unmarshal(raw, &v) == nil && !v.Expires.After(now) {
			_ = os.Remove(path)
		}
	}
}

// Caller holds mu. Sync the directory before acknowledging logout.
func (p *panel) revokeLogin(k [32]byte) error {
	delete(p.sessions, k)
	if err := os.Remove(p.sessionPath(k)); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	d, err := os.Open(p.sessionDir())
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
func (p *panel) startLogin(r *http.Request, token string, s panelSession) error {
	v := browserLogin{ID: s.HumanID, Human: s.Human != nil, Expires: s.Expires}
	challenge := p.challenge(token, v)
	if s.Human != nil {
		ctx, cancel := p.operationContext(r)
		defer cancel()
		proof, err := p.backup.store.HumanWebProof(ctx, *s.Human, challenge)
		if err != nil {
			return err
		}
		v.Proof = proof
	} else {
		v.Proof = p.ownerProof(challenge)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	now := time.Now()
	p.pruneLogins(now)
	for k, old := range p.sessions {
		if !old.Expires.After(now) {
			delete(p.sessions, k)
		}
	}
	if c, e := r.Cookie("nodrix-session"); e == nil {
		if err := p.revokeLogin(sha256.Sum256([]byte(c.Value))); err != nil {
			return err
		}
	}
	k := sha256.Sum256([]byte(token))
	if err := p.writeSessionState(hex.EncodeToString(k[:]), v); err != nil {
		return err
	}
	p.sessions[k] = s
	return nil
}

func (p *panel) resumeLogin(r *http.Request, token string, k [32]byte) (panelSession, bool) {
	raw, err := os.ReadFile(p.sessionPath(k))
	var v browserLogin
	if err != nil || json.Unmarshal(raw, &v) != nil || !v.Expires.After(time.Now()) {
		return panelSession{}, false
	}
	challenge := p.challenge(token, v)
	s := panelSession{HumanID: v.ID, Expires: v.Expires, CSRF: panelToken(), ViewKey: panelToken()}
	if v.Human {
		if p.backup == nil || p.backup.store == nil {
			return panelSession{}, false
		}
		ctx, cancel := p.operationContext(r)
		defer cancel()
		h, e := p.backup.store.ResumeHumanWeb(ctx, v.ID, challenge, v.Proof)
		if e != nil {
			return panelSession{}, false
		}
		s.Human = &h
	} else if v.ID != p.cfg.Owner || !hmac.Equal(v.Proof, p.ownerProof(challenge)) {
		return panelSession{}, false
	}
	// Never hold the session lock across a database call. A parallel request
	// may have restored the session or removed it while authorization ran.
	p.mu.Lock()
	defer p.mu.Unlock()
	if !v.Expires.After(time.Now()) {
		return panelSession{}, false
	}
	if current, ok := p.sessions[k]; ok {
		return current, true
	}
	if _, err = os.Stat(p.sessionPath(k)); err != nil {
		return panelSession{}, false
	}
	p.sessions[k] = s
	return s, true
}
func (p *panel) loginLifetime() time.Duration { p.mu.Lock(); defer p.mu.Unlock(); return p.lifetime }
func (p *panel) saveSessionPolicy(w http.ResponseWriter, r *http.Request, s panelSession) {
	if !panelForm(w, r, s) {
		return
	}
	value := r.PostForm.Get("lifetime")
	if value == "custom" {
		value = r.PostForm.Get("custom_lifetime")
	}
	life, err := time.ParseDuration(value)
	if err != nil || life <= 0 {
		p.showSettings(w, r, s, true)
		return
	}
	base, _ := p.cfg.lifetime()
	p.mu.Lock()
	err = p.writeSessionState("policy.json", sessionPolicy{base, life})
	if err == nil {
		p.lifetime = life
	}
	p.mu.Unlock()
	if err != nil {
		http.Error(w, "Could not save the session lifetime.", 503)
		return
	}
	p.flash(r, "settings", "sessions_saved", "")
	p.redirect(w, r, "/settings#sessions")
}
