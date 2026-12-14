package main

import (
	"bytes"
	"context"
	"crypto/subtle"
	"errors"
	"os"
	"path/filepath"
	"time"

	"github.com/AChWorks/nodrix/internal/deployment"
	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
	releasepackaging "github.com/AChWorks/nodrix/packaging"
)

// An SSH invocation is separate evidence from enrollment, which must be
// free to acquire its own identity lock while the remote installer runs.
// Only non-secret, typed outcome data is retained, not remote output.
type independentSSHReceipt struct {
	State                      string
	Attempt                    int
	StartedAt, FinishedAt      string
	FailureStage, FailureClass string
}

// Elapsed is presentation derived from retained observed timestamps.
// An unfinished or invalid interval is not an elapsed-time estimate.
func (r independentSSHReceipt) Elapsed() string {
	start, e1 := time.Parse(time.RFC3339Nano, r.StartedAt)
	finish, e2 := time.Parse(time.RFC3339Nano, r.FinishedAt)
	if e1 != nil || e2 != nil || finish.Before(start) {
		return ""
	}
	return finish.Sub(start).Round(time.Millisecond).String()
}

func (p *panel) readIndependentSSHReceipt(id string) (*independentSSHReceipt, error) {
	raw, err := readIdentityPrivate(filepath.Join(p.onboardingRecordDir("ssh-execution-"+id), "receipt.json"))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var receipt independentSSHReceipt
	if err = decodeConfig(bytes.NewReader(raw), &receipt); err != nil {
		return nil, err
	}
	switch receipt.State {
	case "onboarding_ssh_unconfirmed", "onboarding_ssh_completed", "onboarding_ssh_failed":
		return &receipt, nil
	default:
		return nil, onboardingError("record", "invalid retained SSH invocation state")
	}
}

func (p *panel) checkIndependentSSHInvitation(record independentOnboardingRecord, invitation string) error {
	code, err := decodeIndependentJoinCode(invitation)
	if err != nil || record.Mode != "ssh" || code.ID != record.Profile.ID ||
		code.DialAddress != record.EnrollmentDialAddress ||
		subtle.ConstantTimeCompare([]byte(protocol.Digest([]byte(code.Secret))), []byte(record.TokenSHA256)) != 1 {
		return onboardingError("ssh", "select the exact retained enrollment invitation")
	}
	origin, err := p.cfg.origin()
	if err != nil || origin == nil || code.Origin != origin.String() || !p.secure {
		return onboardingError("ssh", "selected enrollment authority differs from the current Controller")
	}
	pin, err := independentJoinPin(p.cfg, origin)
	if err != nil || code.Pin != pin {
		return onboardingError("ssh", "selected enrollment trust differs from the current Controller")
	}
	cancelled, err := independentCancelled(p.independentDir(record.Profile.ID))
	if err != nil || cancelled {
		return onboardingError("ssh", "selected enrollment is cancelled or unavailable")
	}
	return nil
}

func (p *panel) executeIndependentSSH(ctx context.Context, record independentOnboardingRecord, auth panelOnboardingAuth, invitation string) error {
	if err := p.checkIndependentSSHInvitation(record, invitation); err != nil {
		return err
	}
	plan, err := releasepackaging.NewAgentInstallPlan(record.Profile.Version, "linux", record.LauncherArch, record.Profile.Artifact, record.MirrorURL)
	if err != nil {
		return diagnostic.Wrap("panel.independent.ssh.plan", err)
	}
	lock, err := p.lockOnboardingRecord("ssh-execution-" + record.Profile.ID)
	if err != nil {
		return err
	}
	defer lock.Close()
	previous, err := p.readIndependentSSHReceipt(record.Profile.ID)
	if err != nil {
		return err
	}
	// Recheck after acquiring the invocation lock. The enrollment
	// endpoint independently enforces cancellation and expiration.
	if err = p.checkIndependentSSHInvitation(record, invitation); err != nil {
		return err
	}
	_, cfg, err := record.Profile.validate(record.Profile.Directory)
	if err != nil {
		return err
	}
	if err = p.backup.store.VerifyOnboardingController(ctx, cfg.Epoch); err != nil {
		return err
	}
	access, err := p.resolveOnboardingAccess(ctx, auth)
	if err != nil {
		return err
	}
	if record.Target == nil || access.Target.Peer() != *record.Target ||
		(access.Jump == nil) != (record.Jump == nil) ||
		(access.Jump != nil && access.Jump.Peer() != *record.Jump) {
		return onboardingError("selection", "SSH endpoint or jump differs from retained installation")
	}
	receipt := independentSSHReceipt{State: "onboarding_ssh_unconfirmed", Attempt: 1, StartedAt: time.Now().UTC().Format(time.RFC3339Nano)}
	if previous != nil {
		receipt.Attempt = previous.Attempt + 1
	}
	if err = writeOnboardingJSON(lock, "receipt.json", receipt); err != nil {
		return err
	}
	err = deployment.RunSSHAgentInstall(ctx, access, plan, invitation)
	receipt.FinishedAt = time.Now().UTC().Format(time.RFC3339Nano)
	if err == nil {
		receipt.State = "onboarding_ssh_completed"
	} else {
		d := diagnostic.Describe(err)
		receipt.FailureStage, receipt.FailureClass = d.Stage, d.Class
		if d.Class != "outcome_unknown" {
			receipt.State = "onboarding_ssh_failed"
		}
	}
	return errors.Join(err, writeOnboardingJSON(lock, "receipt.json", receipt))
}
