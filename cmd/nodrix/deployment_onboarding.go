package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"path/filepath"
	"slices"
	"time"

	"github.com/AChWorks/nodrix/internal/artifact"
	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/deployment"
	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// Private Controller-assisted first-install composition. The trusted local
// caller chooses exact S2/staged inputs and the existing OS/SSH authority.
// Each effect remains an explicit call; no new persisted job, remote
// executor, credential issuer, access policy or public interface.
type sshOnboardingSelection struct {
	LocalStage      string                       `json:"local_stage"`
	RemoteStage     deployment.SSHStageSelection `json:"remote_stage"`
	Executable      string                       `json:"executable"`
	InstallPlan     string                       `json:"install_plan"`
	EnrollmentPlan  string                       `json:"enrollment_plan"`
	Node            string                       `json:"node"`
	ControllerEpoch string                       `json:"controller_epoch"`
	TargetPeer      deployment.SSHPeer           `json:"target_peer"`
	JumpPeer        *deployment.SSHPeer          `json:"jump_peer,omitempty"`
	// Optional finalized local identity binds the same exact admission
	// to this immutable bundle. Existing manually prepared paths do not
	// require an identity-issuance receipt.
	ExpectedRegistration *protocol.NodeRegistration      `json:"expected_registration,omitempty"`
	Identity             *sshOnboardingIdentitySelection `json:"identity,omitempty"`
}

type sshOnboarding struct {
	selected sshOnboardingSelection
	install  localLifecyclePlan
	enroll   localLifecyclePlan
	worker   deployment.SSHStagedWorkerSelection
	identity *sshOnboardingIdentity
}

func onboardingError(stage, detail string) error {
	return diagnostic.Known("deployment.onboarding."+stage, "conflict", errors.New(detail))
}

func exactArtifact(v artifact.Identity) bool {
	return v.Bytes > 0 && protocol.ValidDigest(v.SHA256)
}

// Read and decode the same exact selected plan bytes, not another lookup
// after stage inspection. Sources/configuration remain private local data.
func readOnboardingMember(dir string, members []deployment.Member, name string) ([]byte, error) {
	for _, m := range members {
		if m.Name != name || m.Executable {
			continue
		}
		f, err := openConfig(filepath.Join(dir, name))
		if err != nil {
			return nil, err
		}
		raw, err := io.ReadAll(f)
		err = errors.Join(err, f.Close())
		if err != nil {
			return nil, err
		}
		if int64(len(raw)) != m.Bytes || protocol.Digest(raw) != m.SHA256 {
			return nil, onboardingError("selection", "selected local member bytes changed")
		}
		return raw, nil
	}
	return nil, onboardingError("selection", "select an exact protected stage member")
}

func readOnboardingPlan(dir string, members []deployment.Member, name string, out *localLifecyclePlan) error {
	raw, err := readOnboardingMember(dir, members, name)
	if err != nil {
		return err
	}
	if err := decodeConfig(bytes.NewReader(raw), out); err != nil {
		return diagnostic.WithDetail("deployment.onboarding.selection", "validation", "invalid selected local plan", err)
	}
	return nil
}

// Metadata resolution itself is owned by S2. This composition starts with
// a selected exact target, which may be obtained independently from the
// existing release resolution or a local artifact. Manual/other existing
// installation paths can still resolve metadata during preparation.
func onboardingTarget(p localLifecyclePlan) (artifact.Identity, error) {
	var target artifact.Identity
	var count int
	if p.Artifact != (artifact.Identity{}) {
		target = p.Artifact
		count++
	}
	if p.Release != nil {
		target = p.Release.Identity
		count++
	}
	if p.ReleaseInstall != nil {
		target = p.ReleaseInstall.ExpectedIdentity
		count++
	}
	if p.Activation.Target != (artifact.Identity{}) {
		if target != (artifact.Identity{}) && target != p.Activation.Target {
			return target, onboardingError("selection", "installation and activation targets differ")
		}
		target = p.Activation.Target
	}
	if count != 1 || !exactArtifact(target) {
		return target, onboardingError("selection", "select exact first-install target bytes")
	}
	return target, nil
}

func newSSHOnboarding(ctx context.Context, selected sshOnboardingSelection) (sshOnboarding, error) {
	var o sshOnboarding
	if err := selected.RemoteStage.Validate(); err != nil {
		return o, err
	}
	if err := selected.TargetPeer.Validate(); err != nil {
		return o, err
	}
	if selected.JumpPeer != nil {
		jump := *selected.JumpPeer
		if err := jump.Validate(); err != nil {
			return o, err
		}
		selected.JumpPeer = &jump
	}
	selected.RemoteStage.Selection.Members = slices.Clone(selected.RemoteStage.Selection.Members)
	if err := deployment.InspectStage(ctx, selected.LocalStage, selected.RemoteStage.Selection); err != nil {
		return o, err
	}
	members := selected.RemoteStage.Selection.Members
	if err := readOnboardingPlan(selected.LocalStage, members, selected.InstallPlan, &o.install); err != nil {
		return o, err
	}
	if err := readOnboardingPlan(selected.LocalStage, members, selected.EnrollmentPlan, &o.enroll); err != nil {
		return o, err
	}
	p, e := o.install, o.enroll
	a := p.Activation
	if a == nil || p.Unit == nil || e.Binding == nil || a.Binding.Role != deployment.AgentRole ||
		p.Unit.Fragment.Role != deployment.AgentRole || e.Binding.Role != deployment.AgentRole ||
		a.Binding.Config != e.Binding.Config || a.Binding.UID != e.Binding.UID || a.Binding.GID != e.Binding.GID ||
		a.Previous != (artifact.Identity{}) || (a.Store != "" && a.Store != p.Store) ||
		!p.RetainWorkerPlan || !filepath.IsAbs(p.Store) || !protocol.ValidID(a.Operation) || !protocol.ValidID(selected.Node) ||
		!exactArtifact(p.ExpectedConfiguration) || e.ExpectedConfiguration != p.ExpectedConfiguration ||
		!protocol.ValidID(selected.ControllerEpoch) || e.RegistrationEpoch != selected.ControllerEpoch {
		return sshOnboarding{}, onboardingError("selection", "select one first-install Agent, retained worker, node and exact shared configuration/account")
	}
	if _, err := time.Parse(time.RFC3339, e.RegistrationExpiresAt); err != nil {
		return sshOnboarding{}, onboardingError("selection", "select the ordinary registration expiry")
	}
	target, err := onboardingTarget(p)
	if err != nil {
		return sshOnboarding{}, err
	}
	var executable bool
	for _, m := range members {
		if m.Name == selected.Executable && m.Executable {
			executable = true
		}
		if filepath.Join(selected.RemoteStage.Directory, m.Name) == a.Binding.Config &&
			(m.Executable || m.Identity != p.ExpectedConfiguration) {
			return sshOnboarding{}, onboardingError("selection", "staged configuration differs from selected identity")
		}
	}
	if !executable {
		return sshOnboarding{}, onboardingError("selection", "select an exact bootstrap executable member")
	}
	if selected.ExpectedRegistration != nil {
		expected := *selected.ExpectedRegistration
		selected.ExpectedRegistration = &expected
		o.selected = selected
		if err := o.validateRegistration(expected); err != nil {
			return sshOnboarding{}, err
		}
	}
	o.selected = selected
	if selected.Identity != nil {
		if selected.ExpectedRegistration != nil {
			return sshOnboarding{}, onboardingError("identity", "select generated identity preparation or an already finalized registration")
		}
		identity, err := o.inspectIdentitySelection()
		if err != nil {
			return sshOnboarding{}, err
		}
		o.identity = &identity
	}
	o.worker = deployment.SSHStagedWorkerSelection{Stage: selected.RemoteStage, Executable: selected.Executable,
		Store: p.Store, Operation: a.Operation, Worker: target}
	return o, nil
}

func (o sshOnboarding) validateAccess(access deployment.SSHAccess) error {
	if access.Target.Peer() != o.selected.TargetPeer ||
		(access.Jump == nil) != (o.selected.JumpPeer == nil) ||
		(access.Jump != nil && access.Jump.Peer() != *o.selected.JumpPeer) {
		return onboardingError("selection", "SSH endpoint or jump differs from selected onboarding peer")
	}
	return nil
}

func (o sshOnboarding) stage(ctx context.Context, access deployment.SSHAccess) (deployment.SSHStageResult, error) {
	if err := o.validateAccess(access); err != nil {
		return deployment.SSHStageResult{}, err
	}
	return deployment.StageSSH(ctx, access, o.selected.LocalStage, o.selected.RemoteStage)
}

func (o sshOnboarding) lifecycle(ctx context.Context, access deployment.SSHAccess, plan string, action deployment.SSHLifecycleAction, out any) error {
	if err := o.validateAccess(access); err != nil {
		return err
	}
	var data bytes.Buffer
	err := deployment.RunStagedSSHLifecycle(ctx, access, o.selected.RemoteStage, o.selected.Executable, plan, action, &data)
	if data.Len() == 0 && err != nil {
		return err
	}
	if e := decodeConfig(&data, out); e != nil {
		return errors.Join(err, diagnostic.WithDetail("deployment.onboarding.result", "integrity", "invalid typed bootstrap result; inspect exact native state", e))
	}
	return err
}

func (o sshOnboarding) installation(ctx context.Context, access deployment.SSHAccess, prepare bool) (out localInstallationPreparation, err error) {
	action := deployment.SSHInstallPreview
	if prepare {
		action = deployment.SSHInstallPrepare
	}
	err = o.lifecycle(ctx, access, o.selected.InstallPlan, action, &out)
	if err != nil {
		return out, err // preserve typed partial evidence; never admit from it
	}
	if out.Inspection.Store != o.worker.Store || out.Inspection.Configuration != o.install.ExpectedConfiguration ||
		out.Inspection.Native.Fragment != o.install.Unit.Fragment || out.Inspection.Target != o.worker.Worker {
		return out, onboardingError("installation", "native installation observation differs from selected inputs")
	}
	if prepare {
		err = o.validatePreparation(out)
	}
	return
}

func (o sshOnboarding) validatePreparation(out localInstallationPreparation) error {
	p, a := out.Update.Plan, o.install.Activation
	w, preview := out.Worker, out.Update.Preview
	if out.Inspection.Store != o.worker.Store || out.Inspection.Configuration != o.install.ExpectedConfiguration ||
		out.Inspection.Native.Fragment != o.install.Unit.Fragment || out.Inspection.Target != o.worker.Worker ||
		p == nil || p.OwnedUnit == nil || p.ExpectedRequest == nil || w == nil || preview == nil ||
		p.Store != o.worker.Store || p.Operation != o.worker.Operation || p.Target != o.worker.Worker ||
		p.Previous != a.Previous || p.ExpectedRunning != a.ExpectedRunning || p.Quiesce != a.Quiesce || p.EnableOnBoot != a.EnableOnBoot ||
		p.Preparation != a.Preparation || p.OwnedUnit.Fragment != o.install.Unit.Fragment ||
		p.Binding.Role != a.Binding.Role || p.Binding.Unit != a.Binding.Unit || p.Binding.Config != a.Binding.Config ||
		p.Binding.UID != a.Binding.UID || p.Binding.GID != a.Binding.GID || !slices.Equal(p.Binding.Arguments, a.Binding.Arguments) ||
		(a.Binding.Systemctl != "" && p.Binding.Systemctl != a.Binding.Systemctl) ||
		(a.Binding.Busctl != "" && p.Binding.Busctl != a.Binding.Busctl) ||
		(a.Binding.EffectiveUnit != (artifact.Identity{}) && p.Binding.EffectiveUnit != a.Binding.EffectiveUnit) ||
		p.Binding.EffectiveUnit != out.Inspection.EffectiveUnit ||
		*p.ExpectedRequest != preview.Request || p.ExpectedRequest.ID != p.Operation ||
		p.ExpectedRequest.Role != deployment.AgentRole || p.ExpectedRequest.Target != p.Target ||
		p.ExpectedRequest.Previous != p.Previous || p.ExpectedRequest.ExpectedRunning != p.ExpectedRunning ||
		p.ExpectedRequest.Quiesce != p.Quiesce || p.ExpectedRequest.EnableOnBoot != p.EnableOnBoot ||
		(preview.State != "preflight_passed" && preview.State != "recorded") ||
		w.Operation != p.Operation || w.Worker != p.Target || w.State != "not_submitted" || w.Job != "" {
		return onboardingError("preparation", "retained worker or activation differs from selected preparation")
	}
	// The native prepare consumer retains this very JSON plan. Compare its
	// digest before allowing the independently selected worker to submit it.
	raw, err := json.Marshal(p)
	if err != nil || w.PlanIdentity != (artifact.Identity{Bytes: int64(len(raw)), SHA256: protocol.Digest(raw)}) {
		return onboardingError("preparation", "retained plan digest differs from typed preparation")
	}
	return o.worker.ValidatePreparedWorker(*w)
}

func (o sshOnboarding) validateRegistration(r protocol.NodeRegistration) error {
	if r.Node != o.selected.Node || r.ExpiresAt != o.enroll.RegistrationExpiresAt ||
		!protocol.ValidDigest(r.CertificateSHA256) || !protocol.ValidDigest(r.JoinSHA256) {
		return onboardingError("registration", "registration differs from selected node or expiry")
	}
	if o.selected.ExpectedRegistration != nil && r != *o.selected.ExpectedRegistration {
		return onboardingError("registration", "registration differs from the selected finalized Node identity")
	}
	return nil
}

// Only node-local registration digests cross SSH. The caller separately
// selects admission into the existing Controller Store.
func (o sshOnboarding) registration(ctx context.Context, access deployment.SSHAccess) (out protocol.NodeRegistration, err error) {
	if err = o.lifecycle(ctx, access, o.selected.EnrollmentPlan, deployment.SSHEnrollmentPrepare, &out); err == nil {
		err = o.validateRegistration(out)
	}
	return
}

func (o sshOnboarding) admitRegistration(ctx context.Context, s *controller.Store, selected protocol.NodeRegistration) (controller.RegistrationObservation, error) {
	if err := o.validateRegistration(selected); err != nil {
		return controller.RegistrationObservation{}, err
	}
	observed, err := s.ObserveRegistration(ctx, o.selected.ControllerEpoch, selected)
	if err != nil {
		return observed, err
	}
	switch observed.State {
	case "pending", "enrolled":
		return observed, nil // exact replay, even after successful enrollment expiry
	case "absent":
		if err = s.Register(ctx, selected); err != nil {
			// No automatic replay on unknown commit, nor replacement.
			return observed, err
		}
		observed, err = s.ObserveRegistration(ctx, o.selected.ControllerEpoch, selected)
		if err != nil || observed.State == "pending" || observed.State == "enrolled" {
			return observed, err
		}
		return observed, onboardingError("registration", "registration state changed after admission; reconcile exact identity")
	default:
		return observed, onboardingError("registration", "selected registration cannot be admitted; reconcile existing identity")
	}
}

type sshOnboardingSubmission struct {
	Worker     *deployment.WorkerSubmission
	Activation *deployment.ActivationRecord
}

func (o sshOnboarding) submit(ctx context.Context, s *controller.Store, access deployment.SSHAccess, prepared localInstallationPreparation, selected protocol.NodeRegistration) (out sshOnboardingSubmission, err error) {
	if err = o.validateAccess(access); err != nil {
		return
	}
	if err = o.validatePreparation(prepared); err != nil {
		return
	}
	if err = o.validateRegistration(selected); err != nil {
		return
	}
	reg, err := s.ObserveRegistration(ctx, o.selected.ControllerEpoch, selected)
	if err != nil {
		return out, err
	}
	if reg.State != "pending" && reg.State != "enrolled" {
		return out, onboardingError("registration", "observe exact admitted registration before first Agent activation")
	}
	var data bytes.Buffer
	worker := o.worker
	worker.PlanIdentity = prepared.Worker.PlanIdentity
	err = deployment.ScheduleStagedSSHWorker(ctx, access, worker, &data)
	if data.Len() == 0 && err != nil {
		return
	}
	var w deployment.WorkerSubmission
	if decodeConfig(bytes.NewReader(data.Bytes()), &w) == nil &&
		w.Operation == o.worker.Operation && w.Worker == o.worker.Worker && w.Unit == prepared.Worker.Unit &&
		w.Plan == prepared.Worker.Plan && w.PlanIdentity == prepared.Worker.PlanIdentity && ((w.State == "submitted" && w.Job != "" && err == nil) ||
		((w.State == "submission_unconfirmed" || w.State == "not_submitted") && w.Job == "" && err != nil)) {
		out.Worker = &w
		return
	}
	var r deployment.ActivationRecord
	// Existing scheduler may return the already verified exact record on
	// replay. Do not reinterpret a manager acknowledgement as activation.
	if decodeConfig(bytes.NewReader(data.Bytes()), &r) == nil &&
		r.Request == *prepared.Update.Plan.ExpectedRequest && r.Phase == "verified" && verifiedOnboardingProcess(r) {
		out.Activation = &r
		return
	}
	return out, errors.Join(err, onboardingError("submission", "worker result differs from selection; inspect exact native state"))
}

func (o sshOnboarding) activation(ctx context.Context, access deployment.SSHAccess, prepared localInstallationPreparation) (out deployment.ActivationRecord, err error) {
	if err = o.validateAccess(access); err != nil {
		return
	}
	if err = o.validatePreparation(prepared); err != nil {
		return
	}
	var data bytes.Buffer
	err = deployment.ObserveStagedSSHWorker(ctx, access, o.worker, false, &data)
	if err != nil {
		return out, err
	}
	if decodeConfig(&data, &out) != nil || out.Request != *prepared.Update.Plan.ExpectedRequest ||
		!validOnboardingActivation(out) {
		return deployment.ActivationRecord{}, onboardingError("activation", "native activation evidence differs from selection")
	}
	return
}

func validOnboardingActivation(r deployment.ActivationRecord) bool {
	if r.PreparedAt.IsZero() {
		return false
	}
	switch r.Phase {
	case "preparing", "prepared":
		return !r.RestartRequested && r.VerifiedAt == nil && r.VerifiedProcess == nil
	case "restart_requested":
		return r.RestartRequested && r.VerifiedAt == nil && r.VerifiedProcess == nil
	case "verified":
		return verifiedOnboardingProcess(r)
	default:
		return false
	}
}

func verifiedOnboardingProcess(r deployment.ActivationRecord) bool {
	p := r.VerifiedProcess
	return r.Phase == "verified" && r.VerifiedAt != nil && !r.VerifiedAt.IsZero() && r.RestartRequested &&
		p != nil && p.State == "observed" && p.PID > 0 && p.BootID != "" && p.StartTicks != "" &&
		p.File != nil && p.File.Identity == r.Request.Target
}

type sshOnboardingContact struct {
	Registration controller.RegistrationObservation
	Inventory    *protocol.NodeInventory
	State        string
}

// Completion evidence is composed from the selected native receipt and
// ordinary authenticated Controller inventory. No SSH reconnect needed;
// neither timestamp ordering across host clocks nor latest contact alone
// proves that the selected process enrolled. A later incarnation may
// legitimately differ; report it separately, not as activation failure.
func (o sshOnboarding) contact(ctx context.Context, s *controller.Store, prepared localInstallationPreparation, selected protocol.NodeRegistration, r deployment.ActivationRecord) (out sshOnboardingContact, err error) {
	if err = o.validatePreparation(prepared); err != nil {
		return
	}
	if err = o.validateRegistration(selected); err != nil {
		return
	}
	out.Registration, err = s.ObserveRegistration(ctx, o.selected.ControllerEpoch, selected)
	if err != nil {
		return
	}
	if out.Registration.State != "enrolled" {
		out.State = out.Registration.State
		return
	}
	if r.Request != *prepared.Update.Plan.ExpectedRequest || !verifiedOnboardingProcess(r) {
		out.State = "native_activation_unverified"
		return
	}
	inv, err := s.Inventory(ctx, selected.Node)
	if err != nil {
		return out, err
	}
	if inv.Node != selected.Node {
		return out, onboardingError("contact", "inventory differs from selected node")
	}
	out.Inventory = &inv
	out.State = onboardingContactState(inv, r)
	return
}

func onboardingContactState(inv protocol.NodeInventory, r deployment.ActivationRecord) string {
	if !inv.Enrolled || inv.Revoked || inv.LastRuntime == nil || inv.LastSeen == nil ||
		!inv.LastRuntime.ReceivedAt.Equal(*inv.LastSeen) || inv.LastRuntime.WriterGeneration != inv.WriterGeneration ||
		inv.WriterGeneration != inv.ControllerWriterGeneration {
		return "waiting_authenticated_runtime"
	}
	if !verifiedOnboardingProcess(r) {
		return "native_activation_unverified"
	}
	p, actual := r.VerifiedProcess, inv.LastRuntime.Identity
	if actual.Validate() != nil || actual.Artifact != r.Request.Target ||
		actual.PID != p.PID || actual.BootID != p.BootID || actual.StartTicks != p.StartTicks {
		return "different_runtime_observed"
	}
	return "matching_authenticated_runtime_observed"
}
