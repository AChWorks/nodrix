package main

import (
	"bytes"
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/AChWorks/nodrix/internal/deployment"
	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/localapi"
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
	Progress                   deployment.SSHInstallProgress
	ObservedAt                 string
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

func (r independentSSHReceipt) IdentityFailureReason() string {
	if r.State != "onboarding_ssh_failed" {
		return ""
	}
	return deployment.SSHInstallIdentityFailureReason(r.FailureStage, r.FailureClass)
}

func (r independentSSHReceipt) LauncherProgress() string {
	return observedInstallBytes(r.Progress.LauncherBytes, r.Progress.ExpectedLauncherBytes)
}

func (r independentSSHReceipt) ArtifactProgress() string {
	return observedInstallBytes(r.Progress.ArtifactBytes, r.Progress.ExpectedArtifactBytes)
}

func observedInstallBytes(observed *int64, expected int64) string {
	if observed == nil {
		return ""
	}
	return fmt.Sprintf("%d / %d B", *observed, expected)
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
	// Update the same private receipt, not a parallel job store. A
	// read-only poll does not acquire the invocation lock or contact the
	// SSH host. Persist stage changes immediately; sample byte-only
	// updates at a presentation cadence to avoid excessive disk writes.
	var progressErr error
	var lastSaved time.Time
	report, err := deployment.RunSSHAgentInstallObserved(ctx, access, plan, invitation, record.LocalArtifactSource, func(progress deployment.SSHInstallProgress) {
		now := time.Now().UTC()
		stageChanged := receipt.Progress.Stage != progress.Stage || receipt.Progress.Source != progress.Source ||
			receipt.Progress.AcquisitionExit != progress.AcquisitionExit
		receipt.Progress = progress
		receipt.ObservedAt = now.Format(time.RFC3339Nano)
		if stageChanged || lastSaved.IsZero() || now.Sub(lastSaved) >= time.Second {
			if e := writeOnboardingJSON(lock, "receipt.json", receipt); e != nil {
				if progressErr == nil {
					progressErr = e
				}
			} else {
				lastSaved = now
			}
		}
	})
	receipt.Progress = report
	receipt.ObservedAt = time.Now().UTC().Format(time.RFC3339Nano)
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
	if progressErr != nil {
		// A lost intermediate observation must not transform a known
		// native success into a failed installation. The final receipt
		// still has its normal persistence/error boundary.
		slog.Warn("SSH installation progress persistence incomplete", append([]any{"operation", record.Profile.ID}, diagnostic.Describe(progressErr).Attrs()...)...)
	}
	return errors.Join(err, writeOnboardingJSON(lock, "receipt.json", receipt))
}

// No SSH connection, credential retrieval or mutation. Only the
// already-authorized Owner may inspect the exact retained selection.
func (p *panel) independentSSHProgress(w http.ResponseWriter, r *http.Request, _ panelSession) {
	id := r.PathValue("id")
	record, err := p.loadIndependentRecord(id)
	if err != nil || record.Mode != "ssh" {
		http.NotFound(w, r)
		return
	}
	receipt, err := p.readIndependentSSHReceipt(id)
	if err != nil {
		http.Error(w, "Installation receipt unavailable", http.StatusUnprocessableEntity)
		return
	}
	if receipt == nil {
		localapi.JSON(w, http.StatusOK, map[string]string{"state": "not_started"})
		return
	}
	lang := panelLang(r)
	// The stage and failure text use only fixed codes, not target output.
	stage := ""
	if receipt.Progress.Stage != "" {
		stage = panelText(lang, "onboarding_progress_"+receipt.Progress.Stage)
	}
	elapsed := receipt.Elapsed()
	if elapsed == "" {
		start, e1 := time.Parse(time.RFC3339Nano, receipt.StartedAt)
		end, e2 := time.Parse(time.RFC3339Nano, receipt.ObservedAt)
		if e1 == nil && e2 == nil && !end.Before(start) {
			elapsed = end.Sub(start).Round(time.Millisecond).String()
		}
	}
	failure := strings.TrimSpace(receipt.FailureStage + " " + receipt.FailureClass)
	if reason := receipt.IdentityFailureReason(); reason != "" {
		failure += " — " + panelText(lang, "onboarding_ssh_"+reason)
	}
	source, unavailableSource := "", ""
	if receipt.Progress.Source != "" {
		source = panelText(lang, "onboarding_source_"+receipt.Progress.Source)
	}
	if receipt.Progress.UnavailableSource != "" {
		unavailableSource = fmt.Sprintf("%s · %s (%d)", panelText(lang, "onboarding_source_"+receipt.Progress.UnavailableSource), panelText(lang, "onboarding_progress_"+receipt.Progress.UnavailableStage), receipt.Progress.AcquisitionExit)
	}
	localapi.JSON(w, http.StatusOK, struct {
		State, Stage, Elapsed, Failure, ObservedAt string
		Source, UnavailableSource                  string
		Attempt                                    int
		Progress                                   deployment.SSHInstallProgress
	}{panelText(lang, receipt.State), stage, elapsed, failure, receipt.ObservedAt, source, unavailableSource, receipt.Attempt, receipt.Progress})
}
