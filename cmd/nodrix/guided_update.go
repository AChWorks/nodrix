package main

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/AChWorks/nodrix/internal/artifact"
	"github.com/AChWorks/nodrix/internal/deployment"
	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/privatefs"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// Only the local host owner can change acquisition authority. The Controller
// and CLI exchange names and exact identities, never locators or worker plans.
const updateHome = "/var/lib/nodrix-updates"
const officialProfile = "github"

type updateDirectory string

func openUpdateDirectory(path string) (updateDirectory, error) {
	if err := os.Mkdir(path, 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return "", err
	}
	if err := privatefs.TrustedDirectory(path, uint32(os.Geteuid())); err != nil {
		return "", err
	}
	st, err := os.Stat(path)
	if err != nil {
		return "", err
	}
	if st.Mode().Perm()&0077 != 0 {
		return "", errors.New("the local update directory must be private")
	}
	return updateDirectory(path), nil
}

func (d updateDirectory) read(name string, dst any) error {
	err := config(filepath.Join(string(d), name), dst)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

// Each write replaces one complete document under the same host lock.
// Readers can observe progress while the independent worker owns the lock.
func (d updateDirectory) write(name string, value any) error {
	f, err := os.CreateTemp(string(d), ".update-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err = json.NewEncoder(f).Encode(value); err == nil {
		err = f.Sync()
	}
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	if err = os.Rename(f.Name(), filepath.Join(string(d), name)); err != nil {
		return err
	}
	dir, err := os.Open(string(d))
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}
func (d updateDirectory) lock() (*os.File, error) {
	f, err := os.Open(string(d))
	if err != nil {
		return nil, err
	}
	if err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

type updateProfiles map[string]deployment.ArtifactSource

func (d updateDirectory) profiles() (updateProfiles, error) {
	p := updateProfiles{}
	if err := d.read("sources.json", &p); err != nil {
		return nil, err
	}
	if p == nil {
		return nil, errors.New("invalid local update profiles")
	}
	p[officialProfile] = deployment.ArtifactSource{Kind: deployment.OfficialSource}
	return p, nil
}

type updatePreference struct {
	Source, Channel string
	Auto            bool
}
type updateCatalog struct {
	updatePreference
	Checked time.Time
	Release deployment.UpdateRelease
	Failure string
}
type updateChoice struct {
	Operation, Source, Channel string
	Previous                   artifact.Identity
	Target                     deployment.ReleaseExecutable
}
type updateReceipt struct {
	updateChoice
	FromVersion, State, Reason, Backup, RecoveryOperation string
	Phase                                                 string
	Started, Updated                                      time.Time
}

// A terminal result alone does not identify the step that failed.
func controllerPhase(state string) string {
	switch state {
	case "verify", "backup":
		return state
	case "activating":
		return "activate"
	case "reconnecting":
		return "reconnect"
	case "checking", "verified":
		return "health"
	}
	return ""
}

type updateCall struct {
	Action, Operation string
	Preference        updatePreference
	Choice            updateChoice
}
type updateSnapshot struct {
	Current artifact.Identity
	Version string
	Catalog updateCatalog
	Sources []string
	Local   []string
	History []updateReceipt
	Error   string
}

func (d updateDirectory) snapshot(profiles updateProfiles) (s updateSnapshot, err error) {
	s.Catalog.updatePreference = updatePreference{Source: officialProfile, Channel: deployment.UpdateChannel(), Auto: true}
	if err = d.read("catalog.json", &s.Catalog); err != nil {
		return
	}
	if err = d.read("controller.json", &s.History); err != nil {
		return
	}
	s.Sources = []string{officialProfile}
	for name, profile := range profiles {
		if name != officialProfile {
			s.Sources = append(s.Sources, name)
		}
		if profile.Kind == deployment.LocalSource {
			s.Local = append(s.Local, name)
		}
	}
	slices.Sort(s.Sources[1:])
	return
}

func (s updateSnapshot) receipt(id string) (updateReceipt, bool) {
	for _, r := range s.History {
		if r.Operation == id {
			return r, true
		}
	}
	return updateReceipt{}, false
}
func (r updateReceipt) pending() bool {
	switch r.State {
	case "verified", "rejected", "rolled_back":
		return false
	default:
		return true
	}
}
func (c updateCatalog) choice(current artifact.Identity) updateChoice {
	return updateChoice{Operation: "controller-" + diagnostic.NewRequestID(), Source: c.Source, Channel: c.Channel, Previous: current, Target: c.Release.Release}
}

func (c updateCatalog) matches(q updateChoice) bool {
	return c.Failure == "" && c.Source == q.Source && c.Channel == q.Channel && c.Release.Channel == q.Channel && c.Release.Release == q.Target &&
		c.Release.State(deployment.UpdateVersion(), q.Previous) == "available" && validControllerOperation(q.Operation)
}
func validControllerOperation(id string) bool {
	suffix, ok := strings.CutPrefix(id, "controller-")
	return ok && diagnostic.ValidRequestID(suffix)
}

// Source checks have no path to installation. Retain the last useful
// release on a failed refresh of the same source, but never authorize it.
func (d updateDirectory) check(ctx context.Context, s *updateSnapshot, profiles updateProfiles, q updateCall) error {
	c := s.Catalog
	if q.Action == "preferences" {
		if q.Preference != c.updatePreference {
			c = updateCatalog{updatePreference: q.Preference}
		}
	}
	src, ok := profiles[c.Source]
	if !ok || !protocol.ValidID(c.Source) || (c.Channel != "stable" && c.Channel != "preview") {
		s.Error = "source_profile"
		return nil
	}
	if src.Kind == deployment.LocalSource {
		c.Auto = false
	}
	if q.Action == "auto" && (!c.Auto || (!c.Checked.IsZero() && time.Since(c.Checked) < updateInterval())) {
		return nil
	}
	check, err := deployment.CheckUpdate(ctx, src, c.Channel, runtime.GOOS, runtime.GOARCH, updateHTTPClient())
	c.Checked = time.Now().UTC()
	c.Failure = ""
	if err != nil {
		c.Failure = "source_unavailable"
		slog.Warn("update discovery unavailable", "profile", c.Source, "class", diagnostic.Describe(err).Class)
	} else {
		c.Release = check
		if check.Release.Version == "" {
			c.Failure = "no_release"
		}
	}
	s.Catalog = c
	return d.write("catalog.json", c)
}

func updateHTTPClient() *http.Client {
	return &http.Client{Timeout: updateDuration("NODRIX_UPDATE_SOURCE_TIMEOUT", 2*time.Minute)}
}
func updateDuration(name string, fallback time.Duration) time.Duration {
	if dur, err := time.ParseDuration(os.Getenv(name)); err == nil && dur > 0 {
		return dur
	}
	return fallback
}
func updateInterval() time.Duration { return updateDuration("NODRIX_UPDATE_INTERVAL", 24*time.Hour) }

func (d updateDirectory) handle(ctx context.Context, q updateCall, respond func(updateSnapshot)) error {
	var lock *os.File
	if q.Action != "status" {
		var err error
		lock, err = d.lock()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			respond(updateSnapshot{Error: "busy"})
			return nil
		}
		if err != nil {
			return err
		}
		defer lock.Close()
	}
	profiles, err := d.profiles()
	if err != nil {
		return err
	}
	s, err := d.snapshot(profiles)
	if err != nil {
		return err
	}
	switch q.Action {
	case "status":
		if len(s.History) > 0 && s.History[0].pending() {
			// An abandoned attempt must be explicitly reconciled, not replayed.
			if guard, e := d.lock(); e == nil {
				current, e := d.snapshot(profiles)
				guard.Close()
				if e != nil {
					return e
				}
				s = current
				if len(s.History) > 0 && s.History[0].pending() {
					if s.History[0].Phase == "" {
						s.History[0].Phase = controllerPhase(s.History[0].State)
					}
					s.History[0].State = "recovery_required"
				}
			}
		}
	case "check", "preferences", "auto":
		if q.Action != "auto" {
			s.Version = deployment.UpdateVersion()
			s.Current, _ = guidedControllerIdentity(ctx)
		}
		if err = d.check(ctx, &s, profiles, q); err != nil {
			return err
		}
	case "apply", "reconcile":
		return d.admit(ctx, q, &s, profiles, respond)
	default:
		s.Error = "rejected"
	}
	respond(s)
	return nil
}

func (d updateDirectory) admit(ctx context.Context, q updateCall, s *updateSnapshot, profiles updateProfiles, respond func(updateSnapshot)) error {
	fail := func(code string) error { s.Error = code; respond(*s); return nil }
	if q.Action == "reconcile" {
		if len(s.History) == 0 || !validControllerOperation(q.Operation) || s.History[0].Operation != q.Operation || !s.History[0].pending() {
			return fail("stale_selection")
		}
	} else {
		if prior, ok := s.receipt(q.Choice.Operation); ok {
			if prior.updateChoice != q.Choice {
				return fail("stale_selection")
			}
			respond(*s)
			return nil
		}
		if len(s.History) > 0 && s.History[0].pending() {
			return fail("busy")
		}
		if !s.Catalog.matches(q.Choice) {
			return fail("stale_selection")
		}
		id, err := guidedControllerIdentity(ctx)
		if err != nil || id != q.Choice.Previous {
			return fail("version_conflict")
		}
		now := time.Now().UTC()
		s.History = append([]updateReceipt{{updateChoice: q.Choice, FromVersion: deployment.UpdateVersion(), State: "verify", Phase: "verify", Started: now, Updated: now}}, s.History...)
		if err = d.write("controller.json", s.History); err != nil {
			return err
		}
	}
	// Acknowledge durable admission before acquisition and restart. The
	// socket service is independent of both the browser and the Controller.
	respond(*s)
	r := &s.History[0]
	save := func(phase string) error {
		r.State = phase
		if next := controllerPhase(phase); next != "" {
			r.Phase = next
		}
		r.Updated = time.Now().UTC()
		return d.write("controller.json", s.History)
	}
	if r.State == "verify" {
		src, ok := profiles[r.Source]
		if !ok || !s.Catalog.matches(r.updateChoice) {
			r.Reason = "stale_selection"
			return save("rejected")
		}
		if err := acquireGuided(ctx, src, s.Catalog.Release); err != nil {
			slog.Error("Controller update acquisition stopped", "operation", r.Operation, "class", diagnostic.Describe(err).Class)
			r.Reason = "verification_failed"
			return save("rejected")
		}
		if err := save("backup"); err != nil {
			return err
		}
	}
	result, activationErr := activateGuidedController(ctx, r.Operation, r.Previous, r.Target.Identity, func(phase string) {
		if e := save(phase); e != nil {
			slog.Error("Controller progress checkpoint failed", "operation", r.Operation)
		}
	})
	if activationErr != nil {
		slog.Warn("Controller update needs attention", "operation", r.Operation, "class", diagnostic.Describe(activationErr).Class, "stage", diagnostic.Describe(activationErr).Stage)
	}
	r.Backup = result.Backup
	r.RecoveryOperation = result.RecoveryOperation
	r.Reason = ""
	switch result.State {
	case "verified":
	case "rolled_back", "rejected":
		r.Reason = result.State
	default:
		result.State = "recovery_required"
		r.Reason = result.State
	}
	return save(result.State)
}

func acquireGuided(ctx context.Context, src deployment.ArtifactSource, release deployment.UpdateRelease) error {
	client := updateHTTPClient()
	sources, err := deployment.ResolveUpdate(ctx, src, release, client)
	if err != nil {
		return err
	}
	store, err := deployment.OpenVersionStore(ctx, deployment.OrdinaryStore)
	if err != nil {
		return err
	}
	_, err = store.InstallRelease(ctx, release.Release, sources, deployment.UpdateClient(client))
	return err
}
