package protocol

import (
	"bytes"
	"encoding/json"
	"errors"

	"github.com/AChWorks/nodrix/internal/certificates"
)

// CertificateGenerationResource derives the exact new public native intent.
// It never changes endpoints, role, credentials, trust policy, claims or
// other provider options. Both native consumers use their existing paths
// for an already provisioned certificate/key pair.
func CertificateGenerationResource(v Resource, generation string) (Resource, error) {
	if v.Validate() != nil || !certificates.GenerationID(generation) {
		return Resource{}, errors.New("valid native resource and exact shared certificate generation required")
	}
	switch v.Engine {
	case "backhaul":
		if v.Backhaul.TLS == nil {
			return Resource{}, errors.New("selected Backhaul instance has no existing TLS material pair")
		}
		b := *v.Backhaul
		t := *b.TLS
		t.Certificate, t.Key = generation, generation
		b.TLS, v.Backhaul = &t, &b
	case "frp":
		f := *v.FRP
		if f.Server != nil {
			s := *f.Server
			if s.TLS.Certificate == "" || s.TLS.Key == "" {
				return Resource{}, errors.New("selected FRP instance has no existing TLS material pair")
			}
			s.TLS.Certificate, s.TLS.Key = generation, generation
			f.Server = &s
		} else {
			c := *f.Client
			if c.TLS.Certificate == "" || c.TLS.Key == "" {
				return Resource{}, errors.New("selected FRP instance has no existing TLS material pair")
			}
			c.TLS.Certificate, c.TLS.Key = generation, generation
			f.Client = &c
		}
		v.FRP = &f
	default:
		return Resource{}, errors.New("selected native adapter has no qualified TLS material replacement")
	}
	return v, v.Validate()
}

func CertificateGeneration(v Resource) string {
	switch v.Engine {
	case "backhaul":
		if v.Backhaul != nil && v.Backhaul.TLS != nil && v.Backhaul.TLS.Certificate == v.Backhaul.TLS.Key {
			return v.Backhaul.TLS.Certificate
		}
	case "frp":
		if v.FRP != nil && v.FRP.Server != nil && v.FRP.Server.TLS.Certificate == v.FRP.Server.TLS.Key {
			return v.FRP.Server.TLS.Certificate
		}
		if v.FRP != nil && v.FRP.Client != nil && v.FRP.Client.TLS.Certificate == v.FRP.Client.TLS.Key {
			return v.FRP.Client.TLS.Certificate
		}
	}
	return ""
}

// Separate typed action: ordinary ensure and lifecycle actions cannot
// implicitly replace immutable TLS material. Resource is the current
// exact source spec; Generation derives the target without retyping it.
const CertificateApplyAction = "certificate_apply"
const ResourceFeatureCertificateApplication = "native_certificate_application"
const CommandCertificateApplicationVersion = 5

type CertificateApplication struct {
	Generation string                     `json:"generation"`
	Selection  InstanceLifecycleSelection `json:"selection"`
	Activation string                     `json:"activation"`
}

// A typed reconcile may resume or reverse only the exact admitted
// preparation, never silently reissue a certificate or admit a new intent.
type CertificateRecovery struct {
	OperationID string `json:"operation_id"`
	Source      string `json:"source"`
	Fingerprint string `json:"fingerprint"`
	Direction   string `json:"direction"`
}

func (c Command) CertificateTarget() (Resource, error) {
	if c.CertificateApplication == nil {
		return Resource{}, errors.New("certificate application selection unavailable")
	}
	return CertificateGenerationResource(c.Resource, c.CertificateApplication.Generation)
}

func (c Command) validateCertificateApplication() error {
	a, recovery := c.CertificateApplication, c.CertificateRecovery
	if a == nil && recovery == nil {
		if c.Action == CertificateApplyAction {
			return errors.New("exact certificate application selection required")
		}
		return nil
	}
	if c.InstanceLifecycle != nil || c.EngineMigration != nil || c.RouteTransition != nil || c.Path != nil || c.RepairRevision != "" || c.PreviousProbeRevision != "" {
		return errors.New("certificate application cannot combine independent operations")
	}
	if recovery != nil {
		if c.Action != "reconcile" || a != nil || !ValidDigest(recovery.Fingerprint) || !ValidID(recovery.OperationID) || (recovery.Source != "local" && recovery.Source != "remote") ||
			(recovery.Direction != "resume" && recovery.Direction != "rollback") ||
			(c.Resource.Engine != "backhaul" && c.Resource.Engine != "frp") {
			return errors.New("select the exact pending certificate operation and recovery direction")
		}
		return c.Resource.Validate()
	}
	if c.Action != CertificateApplyAction || !ValidDigest(a.Selection.Revision) ||
		!ValidDigest(a.Selection.NativeIdentity) || !ValidDigest(a.Selection.NativeRevision) ||
		(a.Activation != InstanceActive && a.Activation != InstanceStopped) ||
		(a.Selection.NativeState != InstanceActive && a.Selection.NativeState != InstanceStopped && a.Selection.NativeState != InstanceDrifted) {
		return errors.New("select exact owned native certificate consumer and retained activation")
	}
	target, err := c.CertificateTarget()
	if err != nil {
		return err
	}
	from, _ := json.Marshal(c.Resource)
	to, _ := json.Marshal(target)
	if bytes.Equal(from, to) {
		return errors.New("selected certificate generation already configured")
	}
	return nil
}

// Only a verified certificate application advances the desired spec;
// rejected and uncertain commands retain the original source spec.
func (c Command) VerifiedResource() (Resource, error) {
	if c.QuickPairing != nil {
		return Resource{}, errors.New("native pairing result requires verified receipt")
	}
	if c.Action == STLTuneAction {
		return c.STLTuningTarget()
	}
	if c.Action == CertificateApplyAction {
		return c.CertificateTarget()
	}
	return c.Resource, nil
}

// Reuse the existing authenticated exact lifecycle inspection as the
// preparation source. No credentials or filesystem paths enter the wire.
func CertificateActionFromInspection(inspect Command, r Receipt, id, generation string) (Command, error) {
	if inspect.Action != "inspect" || inspect.InstanceLifecycle == nil || inspect.Validate() != nil ||
		r.State != "verified" || r.ValidateFor(inspect, "remote") != nil {
		return Command{}, errors.New("select a verified native lifecycle inspection")
	}
	c := inspect
	c.ID, c.Action, c.InstanceLifecycle = id, CertificateApplyAction, nil
	c.CertificateApplication = &CertificateApplication{
		Generation: generation, Activation: r.DesiredLifecycle,
		Selection: InstanceLifecycleSelection{Revision: r.LifecycleRevision, NativeIdentity: r.NativeInstanceIdentity, NativeRevision: r.NativeInstanceRevision, NativeState: r.NativeLifecycle},
	}
	c.Version = c.WireVersion()
	return c, c.Validate()
}

func (r Receipt) validateCertificateApplication(c Command) error {
	if r.PreviousCertificateGeneration != "" && (c.Action != CertificateApplyAction || r.State != "verified" || !certificates.GenerationID(r.PreviousCertificateGeneration)) {
		return errors.New("unexpected previous certificate generation evidence")
	}
	return nil
}
