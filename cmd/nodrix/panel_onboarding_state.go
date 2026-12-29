package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"

	"github.com/AChWorks/nodrix/internal/deployment"
	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
	"golang.org/x/sys/unix"
)

// This is a private operator evidence record, not a job queue or a grant.
// Native stage/worker and ordinary Controller registration own the effects.
// A receipt survives browser/session/restart, but contains no SSH auth.
type panelOnboardingRecord struct {
	Manifest     string                         `json:"manifest"`
	Revision     string                         `json:"revision"`
	Phase        string                         `json:"phase"`
	Preview      *localInstallationPreparation  `json:"preview,omitempty"`
	Prepared     *localInstallationPreparation  `json:"prepared,omitempty"`
	Registration *protocol.NodeRegistration     `json:"registration,omitempty"`
	Submission   *sshOnboardingSubmission       `json:"submission,omitempty"`
	Activation   *deployment.ActivationRecord   `json:"activation,omitempty"`
	Identity     *panelOnboardingIdentityRecord `json:"identity,omitempty"`
}

func (p *panel) onboardingRecordDir(id string) string {
	return filepath.Join(p.cfg.State, "onboarding-"+id)
}

func (p *panel) readOnboardingRecord(id, manifest string) (out panelOnboardingRecord, err error) {
	out = panelOnboardingRecord{Manifest: manifest, Phase: "onboarding_new"}
	if !protocol.ValidID(id) || !protocol.ValidDigest(manifest) {
		return out, onboardingError("record", "select the exact catalog revision")
	}
	dir := p.onboardingRecordDir(id)
	if err = panelPrivateDir(dir, false); errors.Is(err, os.ErrNotExist) {
		return out, nil
	} else if err != nil {
		return out, err
	}
	raw, err := readConfigBytes(filepath.Join(dir, "receipt.json"))
	if errors.Is(err, os.ErrNotExist) {
		return out, nil
	}
	if err != nil {
		return out, err
	}
	var saved panelOnboardingRecord
	if err := decodeConfig(bytes.NewReader(raw), &saved); err != nil {
		return out, diagnostic.Wrap("panel.onboarding.record", err)
	}
	if saved.Manifest != manifest || !diagnostic.ValidRequestID(saved.Revision) {
		return out, onboardingError("record", "catalog selection changed; retain and reconcile the earlier receipt locally")
	}
	switch saved.Phase {
	case "onboarding_identity_preparing", "onboarding_identity_requested", "onboarding_identity_finalizing", "onboarding_identity_finalized",
		"onboarding_staging", "onboarding_previewed", "onboarding_preparing", "onboarding_prepared",
		"onboarding_submitting", "onboarding_submitted", "onboarding_observed", "onboarding_observation_unconfirmed", "onboarding_native_verified":
	default:
		return out, onboardingError("record", "invalid retained onboarding phase")
	}
	if (saved.Phase == "onboarding_prepared" || saved.Phase == "onboarding_submitting" || saved.Phase == "onboarding_submitted" || saved.Phase == "onboarding_observed" || saved.Phase == "onboarding_observation_unconfirmed" || saved.Phase == "onboarding_native_verified") &&
		(saved.Prepared == nil || saved.Registration == nil) {
		return out, onboardingError("record", "retained preparation or registration is incomplete")
	}
	if saved.Phase == "onboarding_native_verified" && (saved.Activation == nil || !verifiedOnboardingProcess(*saved.Activation)) {
		return out, onboardingError("record", "retained verified activation evidence is incomplete")
	}
	return saved, nil
}

// Serialize only actions for the exact local catalog entry. A process
// exit releases the kernel lock. No global queue or unrelated node lock.
func (p *panel) lockOnboardingRecord(id string) (*os.File, error) {
	if !protocol.ValidID(id) {
		return nil, onboardingError("record", "select a valid catalog entry")
	}
	if err := panelPrivateDir(p.cfg.State, false); err != nil {
		return nil, err
	}
	dir := p.onboardingRecordDir(id)
	if err := os.Mkdir(dir, 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return nil, diagnostic.Wrap("panel.onboarding.directory", err)
	}
	if err := panelPrivateDir(dir, false); err != nil {
		return nil, err
	}
	parent, err := os.Open(p.cfg.State)
	if err != nil {
		return nil, err
	}
	if err = errors.Join(parent.Sync(), parent.Close()); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(dir, os.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	if err = unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		f.Close()
		return nil, diagnostic.WithDetail("panel.onboarding.lock", "conflict", "another action is using this exact selection; refresh its receipt", err)
	}
	return f, nil
}

// Called with the selection lock held. Persist pre-effect intent before
// contacting the host; atomically publish readback after effects. A lost
// result leaves an honest pending phase and the exact selection.
func saveOnboardingRecord(dir *os.File, record *panelOnboardingRecord) error {
	record.Revision = diagnostic.NewRequestID()
	return writeOnboardingJSON(dir, "receipt.json", record)
}

func writeOnboardingJSON(dir *os.File, name string, record any) error {
	return diagnostic.Wrap("panel.onboarding.receipt_sync", writePanelJSON(dir, name, record))
}

func writePanelJSON(dir *os.File, name string, record any) error {
	raw, err := json.Marshal(record)
	if err != nil {
		return err
	}
	path := dir.Name()
	f, err := os.CreateTemp(path, ".receipt-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(raw); err == nil {
		err = f.Sync()
	}
	err = errors.Join(err, f.Close())
	if err != nil {
		return err
	}
	if err = os.Rename(f.Name(), filepath.Join(path, name)); err != nil {
		return err
	}
	return dir.Sync()
}

// Bind the selected registration before any native preparation effects.
// A crash/lost reply preserves this intent without admitting the node.
// Re-observation can prove equality, never replace the earlier selection.
func retainOnboardingRegistration(dir *os.File, record *panelOnboardingRecord, selected protocol.NodeRegistration) error {
	if record.Registration != nil {
		if *record.Registration != selected {
			return onboardingError("registration", "selected node-local identity changed; reconcile the original preparation")
		}
		return nil
	}
	record.Registration = &selected
	return saveOnboardingRecord(dir, record)
}
