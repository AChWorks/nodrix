package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"time"

	"github.com/AChWorks/nodrix/internal/certificates"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// CertificateGenerationResource derives the exact new public native intent.
// It never changes endpoints, role, credentials, trust policy, claims or
// other provider options. Both native consumers use their existing paths
// for an already provisioned certificate/key pair.
func CertificateGenerationResource(v protocol.Resource, generation string) (protocol.Resource, error) {
	if v.Validate() != nil || !certificates.GenerationID(generation) {
		return protocol.Resource{}, errors.New("valid native resource and exact shared certificate generation required")
	}
	switch v.Engine {
	case "backhaul":
		if v.Backhaul.TLS == nil {
			return protocol.Resource{}, errors.New("selected Backhaul instance has no existing TLS material pair")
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
				return protocol.Resource{}, errors.New("selected FRP instance has no existing TLS material pair")
			}
			s.TLS.Certificate, s.TLS.Key = generation, generation
			f.Server = &s
		} else {
			c := *f.Client
			if c.TLS.Certificate == "" || c.TLS.Key == "" {
				return protocol.Resource{}, errors.New("selected FRP instance has no existing TLS material pair")
			}
			c.TLS.Certificate, c.TLS.Key = generation, generation
			f.Client = &c
		}
		v.FRP = &f
	default:
		return protocol.Resource{}, errors.New("selected native adapter has no qualified TLS material replacement")
	}
	return v, v.Validate()
}

func certificateGeneration(v protocol.Resource) string {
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

func exactCertificateIntent(from, to protocol.Resource) bool {
	expected, err := CertificateGenerationResource(from, certificateGeneration(to))
	if err != nil {
		return false
	}
	a, err := json.Marshal(expected)
	b, e := json.Marshal(to)
	old, oe := json.Marshal(from)
	return err == nil && e == nil && oe == nil && bytes.Equal(a, b) && !bytes.Equal(old, b)
}

// NativeCertificatePlan is private durable preparation for the existing
// owning resource operation. No PEM bytes, native config, or tokens are
// serialized. The unchanged artifact and exact old/new specification,
// native marker digests, activation selection and operation identity bind
// all effects. The inactive snapshot is retained for explicit rollback.
type NativeCertificatePlan struct {
	Source, Target NativeVersionBinding
	Snapshot       nativeSnapshotReplacement
	Selected       InstanceObservation
	Activation     string
}

func (p NativeCertificatePlan) ValidateFor(from, to protocol.Resource, operation string) error {
	if !exactCertificateIntent(from, to) || p.Source.ValidateFor(from) != nil || p.Target.ValidateFor(to) != nil ||
		!protocol.ValidDigest(operation) || p.Snapshot.Operation != operation || p.Snapshot.Before.Ino == 0 ||
		!p.Selected.Owned || !protocol.ValidDigest(p.Selected.Identity) || !protocol.ValidDigest(p.Selected.Revision) ||
		(p.Selected.State != protocol.InstanceActive && p.Selected.State != protocol.InstanceStopped && p.Selected.State != protocol.InstanceDrifted) ||
		(p.Activation != protocol.InstanceActive && p.Activation != protocol.InstanceStopped) {
		return errors.New("invalid prepared certificate application identity")
	}
	b := p.Target
	b.Spec = p.Source.Spec
	if b != p.Source {
		return errors.New("certificate application changed native location, artifact or service account")
	}
	source := nativeInstanceIdentity{Resource: p.Source.Resource, Spec: p.Source.Spec, Binary: p.Source.Selection.Digest, Unit: p.Source.OwnerUnit}
	target := nativeInstanceIdentity{Resource: p.Target.Resource, Spec: p.Target.Spec, Binary: p.Target.Selection.Digest, Unit: p.Target.OwnerUnit}
	old, next := p.Snapshot.Before.Marker, p.Snapshot.After
	if !source.matches(old) || !target.matches(next) || old.Config != next.Config ||
		len(old.Materials) != len(next.Materials) || !protocol.ValidDigest(old.Materials["tls.crt"]) ||
		!protocol.ValidDigest(old.Materials["tls.key"]) || !protocol.ValidDigest(next.Materials["tls.key"]) ||
		"cert-"+next.Materials["tls.crt"] != certificateGeneration(to) {
		return errors.New("prepared certificate application differs from exact native material")
	}
	for name, digest := range old.Materials {
		if !protocol.ValidDigest(digest) || (name != "tls.crt" && name != "tls.key" && next.Materials[name] != digest) {
			return errors.New("prepared certificate application changed unrelated native material")
		}
	}
	return nil
}

// NativeCertificateAdapter is a shared optional native consumer boundary.
// It grants no operation authority and never issues certificates. The
// journal must admit and retain the plan before any native effect.
type NativeCertificateAdapter interface {
	Adapter
	PrepareCertificateApplication(context.Context, protocol.Resource, protocol.Resource, InstanceObservation, string, string) (NativeCertificatePlan, error)
	ApplyCertificateApplication(context.Context, protocol.Resource, protocol.Resource, NativeCertificatePlan, bool, bool) error
	ObserveCertificateApplication(context.Context, protocol.Resource, protocol.Resource, NativeCertificatePlan) (bool, InstanceObservation, error)
}

type certificateEndpoints interface {
	nativeMigrationEndpoints
	InstanceLifecycleAdapter
	RepairAdapter
	certificateStore(protocol.Resource) (string, error)
}

type nativeCertificateApplication struct {
	source, target               nativeVersionEndpoint
	plan                         NativeCertificatePlan
	ownerUID, ownerGID           int
	observeSource, observeTarget func(context.Context) (InstanceObservation, error)
	startSource, startTarget     func(context.Context) error
	loadTarget                   func() (map[string][]byte, error)
}

func selectedCertificateMaterial(store, generation string, uid uint32) (map[string][]byte, error) {
	cert, key, _, err := certificates.Load(store, generation, uid)
	if err != nil {
		return nil, err
	}
	return map[string][]byte{"tls.crt": cert, "tls.key": key}, nil
}

func clearMaterial(material map[string][]byte) {
	for _, raw := range material {
		clear(raw)
	}
}

func certificateApplication(a certificateEndpoints, from, to protocol.Resource, p NativeCertificatePlan) (nativeCertificateApplication, error) {
	var app nativeCertificateApplication
	if err := p.ValidateFor(from, to, p.Snapshot.Operation); err != nil {
		return app, err
	}
	source, err := a.migrationEndpoint(from)
	if err != nil {
		return app, err
	}
	target, err := a.migrationEndpoint(to)
	if err != nil {
		return app, err
	}
	if source.binding() != p.Source || target.binding() != p.Target || !reflect.DeepEqual(source.layout, target.layout) ||
		source.dir != target.dir || source.unit != target.unit || source.manager == nil || target.manager == nil {
		return app, errors.New("prepared certificate application native binding changed")
	}
	if err = p.Snapshot.validate(source.layout); err != nil {
		return app, err
	}
	store, err := a.certificateStore(to)
	if err != nil {
		return app, err
	}
	return nativeCertificateApplication{
		source: source, target: target, plan: p,
		observeSource: func(ctx context.Context) (InstanceObservation, error) { return a.ObserveInstance(ctx, from) },
		observeTarget: func(ctx context.Context) (InstanceObservation, error) { return a.ObserveInstance(ctx, to) },
		startSource:   func(ctx context.Context) error { return a.Repair(ctx, from) },
		startTarget:   func(ctx context.Context) error { return a.Repair(ctx, to) },
		loadTarget: func() (map[string][]byte, error) {
			return selectedCertificateMaterial(store, certificateGeneration(to), 0)
		},
	}, nil
}

func prepareCertificateApplication(a certificateEndpoints, ctx context.Context, from, to protocol.Resource, selected InstanceObservation, activation, operation string) (NativeCertificatePlan, error) {
	var p NativeCertificatePlan
	if !exactCertificateIntent(from, to) {
		return p, errors.New("select an exact distinct certificate-only native revision")
	}
	source, err := a.migrationEndpoint(from)
	if err != nil {
		return p, err
	}
	target, err := a.migrationEndpoint(to)
	if err != nil {
		return p, err
	}
	if !reflect.DeepEqual(source.layout, target.layout) || source.dir != target.dir || source.unit != target.unit ||
		source.identity.Binary != target.identity.Binary || source.service != target.service ||
		!reflect.DeepEqual(a.Claims(from), a.Claims(to)) {
		return p, errors.New("certificate application must preserve exact native configuration layout and claims")
	}
	observation, err := a.ObserveInstance(ctx, from)
	if err != nil {
		return p, err
	}
	if observation != selected {
		return p, errors.New("selected native activation changed before certificate preparation")
	}
	store, err := a.certificateStore(to)
	if err != nil {
		return p, err
	}
	material, err := selectedCertificateMaterial(store, certificateGeneration(to), 0)
	if err != nil {
		return p, err
	}
	defer clearMaterial(material)
	// Qualification of a newly selected generation is distinct from
	// recovery of previously admitted material. Keep optional endpoint
	// identities at the explicit provisioning boundary; do not infer
	// them from a bind address or change the provider's trust policy.
	pair, err := certificates.ParsePair(material["tls.crt"], material["tls.key"])
	if err != nil {
		return p, err
	}
	if err = certificates.CheckIdentity(pair, nil, time.Now()); err != nil {
		return p, err
	}
	snapshot, err := prepareNativeSnapshotReplacement(source.identity, target.identity, source.dir, 0, source.layout, operation, material)
	if err != nil {
		return p, err
	}
	p = NativeCertificatePlan{Source: source.binding(), Target: target.binding(), Snapshot: snapshot, Selected: selected, Activation: activation}
	if err = p.ValidateFor(from, to, operation); err != nil {
		return NativeCertificatePlan{}, err
	}
	again, err := a.ObserveInstance(ctx, from)
	if err != nil || again != selected {
		return NativeCertificatePlan{}, errors.Join(errors.New("native activation changed during certificate preparation"), err)
	}
	return p, nil
}

func (a nativeCertificateApplication) observe(ctx context.Context) (bool, InstanceObservation, error) {
	var empty InstanceObservation
	p := a.plan.Snapshot
	target, err := p.current(a.source.dir, uint32(a.ownerUID), a.source.layout)
	if err != nil {
		return false, empty, err
	}
	if err = p.exchange(a.source.dir, a.ownerUID, a.ownerGID, a.source.service.EngineGID, a.source.layout, nil, target, syncDir); err != nil {
		return false, empty, err
	}
	observe := a.observeSource
	if target {
		observe = a.observeTarget
	}
	o, err := observe(ctx)
	if err != nil || !o.Owned || !protocol.ValidDigest(o.Identity) || !protocol.ValidDigest(o.Revision) {
		return target, empty, errors.Join(ErrForeign, err)
	}
	again, err := p.current(a.source.dir, uint32(a.ownerUID), a.source.layout)
	if err != nil || again != target {
		return target, empty, errors.Join(ErrForeign, err)
	}
	return target, o, nil
}

// Apply the exact selected generation, or reverse the pending preparation.
// The first admission rechecks native activation; an explicitly authorized
// recovery may resume either proven snapshot after an interruption. This
// method does not authorize or automatically select a recovery direction.
func (a nativeCertificateApplication) apply(ctx context.Context, target, recovery bool) error {
	p := a.plan.Snapshot
	current, o, err := a.observe(ctx)
	if err != nil {
		return NoEffect(err)
	}
	if !recovery && (!target || current || o != a.plan.Selected) {
		return NoEffect(errors.New("selected native certificate application state changed"))
	}
	if current == target && o.State == a.plan.Activation {
		return nil
	}
	if current != target && target {
		// Prepare all immutable bytes before interrupting the native
		// service. Existing exact stage survives provisioner removal.
		if _, err = os.Lstat(p.slot(a.source.dir)); errors.Is(err, os.ErrNotExist) {
			material, e := a.loadTarget()
			if e != nil {
				return NoEffect(e)
			}
			defer clearMaterial(material)
			if err = p.stage(a.source.dir, a.ownerUID, a.ownerGID, a.source.service.EngineGID, a.source.layout, material); err != nil {
				return err
			}
		} else if err != nil {
			return NoEffect(err)
		}
		// Recheck the selected process/config after reading and staging
		// material; do not stop a newly changed or unrelated incarnation.
		again, now, e := a.observe(ctx)
		if e != nil || again != current || now != o {
			return errors.Join(ErrForeign, e)
		}
	}
	chosen := a.source
	if current {
		chosen = a.target
	}
	if current != target || a.plan.Activation == protocol.InstanceStopped {
		stopped, err := chosen.stopped(ctx)
		if err != nil {
			return err
		}
		if !stopped {
			if err = chosen.manager.stop(ctx, chosen.unit, chosen.dir); err != nil {
				return err
			}
		}
		stopped, err = chosen.stopped(ctx)
		if err != nil || !stopped {
			return errors.Join(errors.New("selected native writer is not independently stopped and disabled"), err)
		}
		if err = p.exchange(chosen.dir, a.ownerUID, a.ownerGID, chosen.service.EngineGID, chosen.layout, nil, target, syncDir); err != nil {
			return err
		}
	}
	current, o, err = a.observe(ctx)
	if err != nil || current != target {
		return errors.Join(ErrForeign, err)
	}
	if o.State != a.plan.Activation && a.plan.Activation == protocol.InstanceActive {
		start := a.startSource
		if target {
			start = a.startTarget
		}
		if err = start(ctx); err != nil {
			return err
		}
		current, o, err = a.observe(ctx)
		if err != nil {
			return err
		}
	}
	if current != target || o.State != a.plan.Activation {
		return errors.New("selected certificate material or retained activation outcome unverified")
	}
	return nil
}

func (b Backhaul) certificateStore(protocol.Resource) (string, error) { return b.Certificates, nil }
func (b FRP) certificateStore(v protocol.Resource) (string, error) {
	r, err := b.migrationRole(v)
	if err != nil {
		return "", err
	}
	return r.Certificates, nil
}

func (b Backhaul) PrepareCertificateApplication(ctx context.Context, from, to protocol.Resource, o InstanceObservation, activation, operation string) (NativeCertificatePlan, error) {
	return prepareCertificateApplication(b, ctx, from, to, o, activation, operation)
}
func (b FRP) PrepareCertificateApplication(ctx context.Context, from, to protocol.Resource, o InstanceObservation, activation, operation string) (NativeCertificatePlan, error) {
	return prepareCertificateApplication(b, ctx, from, to, o, activation, operation)
}

func applyCertificateApplication(a certificateEndpoints, ctx context.Context, from, to protocol.Resource, p NativeCertificatePlan, target, recovery bool) error {
	app, err := certificateApplication(a, from, to, p)
	if err != nil {
		return NoEffect(err)
	}
	return app.apply(ctx, target, recovery)
}
func observeCertificateApplication(a certificateEndpoints, ctx context.Context, from, to protocol.Resource, p NativeCertificatePlan) (bool, InstanceObservation, error) {
	app, err := certificateApplication(a, from, to, p)
	if err != nil {
		return false, InstanceObservation{}, err
	}
	return app.observe(ctx)
}
func (b Backhaul) ApplyCertificateApplication(ctx context.Context, from, to protocol.Resource, p NativeCertificatePlan, target, recovery bool) error {
	return applyCertificateApplication(b, ctx, from, to, p, target, recovery)
}
func (b FRP) ApplyCertificateApplication(ctx context.Context, from, to protocol.Resource, p NativeCertificatePlan, target, recovery bool) error {
	return applyCertificateApplication(b, ctx, from, to, p, target, recovery)
}
func (b Backhaul) ObserveCertificateApplication(ctx context.Context, from, to protocol.Resource, p NativeCertificatePlan) (bool, InstanceObservation, error) {
	return observeCertificateApplication(b, ctx, from, to, p)
}
func (b FRP) ObserveCertificateApplication(ctx context.Context, from, to protocol.Resource, p NativeCertificatePlan) (bool, InstanceObservation, error) {
	return observeCertificateApplication(b, ctx, from, to, p)
}
