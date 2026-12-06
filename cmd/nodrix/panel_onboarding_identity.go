package main

import (
	"context"
	"errors"
	"os"
	"strings"

	"github.com/AChWorks/nodrix/internal/deployment"
)

// Only a public request, canonical public certificate and exact final
// receipt are retained. No Node or issuer private key, join secret or
// authentication value enters this durable Controller-side record.
type panelOnboardingIdentityRecord struct {
	Request     *localNodeIdentityResult `json:"request,omitempty"`
	Certificate string                   `json:"certificate,omitempty"`
	Finalized   *localNodeFinalizeResult `json:"finalized,omitempty"`
}

// A generated identity is admitted only through the same exact
// registration as the native installation. Restore this binding from
// the durable record before ANY existing native action, including replay.
func (o *sshOnboarding) bindIdentityRecord(r panelOnboardingRecord) error {
	i := r.Identity
	if o.identity == nil {
		if i != nil || strings.HasPrefix(r.Phase, "onboarding_identity_") {
			return onboardingError("record", "identity receipt differs from selected prepared bundle")
		}
		return nil
	}
	if r.Phase == "onboarding_new" || r.Phase == "onboarding_identity_preparing" {
		if (i != nil && (i.Request != nil || i.Certificate != "" || i.Finalized != nil)) || r.Registration != nil || r.Prepared != nil {
			return onboardingError("record", "unexpected identity preparation receipt")
		}
		return nil
	}
	if i == nil || i.Request == nil {
		return onboardingError("record", "retained public Node request is missing")
	}
	if _, _, err := o.identityRequest(*i.Request); err != nil {
		return err
	}
	if r.Phase == "onboarding_identity_requested" {
		if i.Certificate != "" || i.Finalized != nil || r.Registration != nil || r.Prepared != nil {
			return onboardingError("record", "unexpected finalized identity")
		}
		return nil
	}
	if r.Phase == "onboarding_identity_finalizing" {
		if i.Finalized != nil || r.Registration != nil || r.Prepared != nil {
			return onboardingError("record", "unexpected finalized identity")
		}
		if i.Certificate == "" {
			if o.identity.issuer == nil {
				return onboardingError("record", "retained external certificate response is missing")
			}
			return nil
		}
		canonical, _, err := o.identityCertificate(*i.Request, []byte(i.Certificate), false)
		if err != nil {
			return err
		}
		if string(canonical) != i.Certificate {
			return onboardingError("record", "retained response is not the exact public certificate")
		}
		return nil
	}
	if i.Finalized == nil || r.Registration == nil || *r.Registration != i.Finalized.Registration {
		return onboardingError("record", "retained finalized identity and installation registration are incomplete")
	}
	if err := o.validateIdentityReceipt(*i.Request, i.Certificate, *i.Finalized); err != nil {
		return err
	}
	reg := i.Finalized.Registration
	o.selected.ExpectedRegistration = &reg
	return nil
}

func (p *panel) fillOnboardingIdentity(v *panelOnboardingView, o sshOnboarding, record panelOnboardingRecord) {
	if o.identity == nil {
		return
	}
	v.GeneratedIdentity = true
	v.CanIdentityPrepare = record.Phase == "onboarding_new" || record.Phase == "onboarding_identity_preparing"
	v.CanIdentityFinalize = record.Phase == "onboarding_identity_requested" || record.Phase == "onboarding_identity_finalizing"
	if o.identity.issuer != nil {
		v.IdentityIssuerSHA256 = o.identity.issuer.SHA256
		v.IdentityIssuerExpiry = o.identity.issuer.NotAfter
	}
	if i := record.Identity; i != nil && i.Request != nil {
		v.IdentityRequestSHA256 = i.Request.RequestSHA256
		// Public CSR/JSON may be exported for an external issuer. The
		// digest is validated from the canonical native request.
		if v.CanIdentityFinalize && o.identity.issuer == nil {
			v.IdentityCSR = i.Request.Request.CSR
			raw, _, err := o.identityRequest(*i.Request)
			if err == nil {
				v.IdentityRequestJSON = string(raw)
			}
		}
		v.IdentityResponseSelected = i.Certificate != ""
	}
	if record.Phase == "onboarding_identity_finalized" {
		v.CanPreview = true
	} else if v.CanIdentityPrepare || v.CanIdentityFinalize {
		v.CanPreview = false
	}
}

func (p *panel) runOnboardingIdentityAction(ctx context.Context, lock *os.File, o sshOnboarding, access deployment.SSHAccess, record *panelOnboardingRecord, action, suppliedCertificate string) error {
	if err := o.bindIdentityRecord(*record); err != nil {
		return err
	}
	if err := o.validateAccess(access); err != nil {
		return err
	}
	g, _ := p.backup.snapshot()
	if err := o.identityRuntime(g); err != nil {
		return err
	}
	write := func(phase string) error { record.Phase = phase; return saveOnboardingRecord(lock, record) }
	switch action {
	case "identity-prepare":
		if record.Phase != "onboarding_new" && record.Phase != "onboarding_identity_preparing" {
			return onboardingError("phase", "select the original Node identity preparation")
		}
		record.Identity = &panelOnboardingIdentityRecord{}
		if err := write("onboarding_identity_preparing"); err != nil {
			return err
		}
		request, err := o.prepareIdentity(ctx, access)
		if err != nil {
			return err
		}
		record.Identity.Request = &request
		return write("onboarding_identity_requested")
	case "identity-finalize":
		if record.Phase != "onboarding_identity_requested" && record.Phase != "onboarding_identity_finalizing" {
			return onboardingError("phase", "review the exact retained public Node request before finalization")
		}
		i := record.Identity
		if o.identity.issuer != nil && suppliedCertificate != "" {
			return onboardingError("identity", "use the selected dedicated issuer, not an unrelated certificate")
		}
		if i.Certificate != "" {
			// Once selected, a lost result cannot silently change the
			// certificate. Empty input reuses the retained public bytes.
			if suppliedCertificate != "" {
				canonical, _, err := o.identityCertificate(*i.Request, []byte(suppliedCertificate), true)
				if err != nil {
					return err
				}
				if string(canonical) != i.Certificate {
					return onboardingError("identity", "public response changed; reconcile the original selected certificate")
				}
			}
		} else if o.identity.issuer != nil {
			// Record intent before signing. Its immutable local receipt
			// reconciles a lost result without issuing a second key/cert.
			if err := write("onboarding_identity_finalizing"); err != nil {
				return err
			}
			canonical, err := o.issueIdentity(ctx, g, lock.Name(), *i.Request)
			if err != nil {
				return err
			}
			i.Certificate = string(canonical)
		} else {
			canonical, _, err := o.identityCertificate(*i.Request, []byte(suppliedCertificate), true)
			if err != nil {
				return err
			}
			i.Certificate = string(canonical)
		}
		if err := write("onboarding_identity_finalizing"); err != nil {
			return err
		}
		finalized, err := o.finalizeIdentity(ctx, access, lock.Name(), *i.Request, i.Certificate)
		if err != nil {
			return err
		}
		i.Finalized = &finalized
		// Bind the exact finalized identity before any preview/native
		// preparation, not after a later registration is observed.
		record.Registration = &finalized.Registration
		return write("onboarding_identity_finalized")
	default:
		return errors.New("unknown selected Node identity action")
	}
}
