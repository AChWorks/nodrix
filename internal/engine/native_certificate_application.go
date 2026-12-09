package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"time"

	"github.com/AChWorks/nodrix/internal/certificates"
	"github.com/AChWorks/nodrix/internal/protocol"
)

func exactCertificateIntent(from, to protocol.Resource) bool {
	expected, err := protocol.CertificateGenerationResource(from, protocol.CertificateGeneration(to))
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
	Source, Target     NativeVersionBinding
	Snapshot           nativeSnapshotReplacement
	Selected           InstanceObservation
	Activation         string
	PreviousGeneration string
	Configuration      bool `json:",omitempty"`
}

func (p NativeCertificatePlan) ValidateFor(from, to protocol.Resource, operation string) error {
	if p.Configuration || !exactCertificateIntent(from, to) || p.Source.ValidateFor(from) != nil || p.Target.ValidateFor(to) != nil ||
		!protocol.ValidDigest(operation) || p.Snapshot.Operation != operation || p.Snapshot.Before.Ino == 0 || (p.PreviousGeneration != "" && !certificates.GenerationID(p.PreviousGeneration)) ||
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
		"cert-"+next.Materials["tls.crt"] != protocol.CertificateGeneration(to) {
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
	FinalizeCertificateApplication(context.Context, protocol.Resource, protocol.Resource, NativeCertificatePlan, bool, bool) (InstanceObservation, error)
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
	changeSource, changeTarget   func(context.Context, string, InstanceObservation) error
	loadTarget                   func() (map[string][]byte, error)
	store                        string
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
	var validation error
	if p.Configuration {
		validation = p.ValidateConfigurationFor(from, to, p.Snapshot.Operation)
	} else {
		validation = p.ValidateFor(from, to, p.Snapshot.Operation)
	}
	if validation != nil {
		return app, validation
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
	var store string
	var load func() (map[string][]byte, error)
	if p.Configuration {
		load = func() (map[string][]byte, error) {
			prepared, raw, e := prepareNativeConfigurationReplacement(from, to, source.identity, target.identity, source.dir, 0, source.layout, p.Snapshot.Operation)
			if e != nil || !reflect.DeepEqual(prepared, p.Snapshot) {
				clear(raw)
				return nil, errors.Join(ErrForeign, e)
			}
			return map[string][]byte{source.layout.Config: raw}, nil
		}
	} else {
		store, err = a.certificateStore(to)
		if err != nil {
			return app, err
		}
		load = func() (map[string][]byte, error) {
			return selectedCertificateMaterial(store, protocol.CertificateGeneration(to), 0)
		}
	}
	return nativeCertificateApplication{
		source: source, target: target, plan: p, store: store,
		observeSource: func(ctx context.Context) (InstanceObservation, error) { return a.ObserveInstance(ctx, from) },
		observeTarget: func(ctx context.Context) (InstanceObservation, error) { return a.ObserveInstance(ctx, to) },
		changeSource: func(ctx context.Context, action string, o InstanceObservation) error {
			return a.ChangeInstance(ctx, from, action, o)
		},
		changeTarget: func(ctx context.Context, action string, o InstanceObservation) error {
			return a.ChangeInstance(ctx, to, action, o)
		},
		startSource: func(ctx context.Context) error { return a.Repair(ctx, from) },
		startTarget: func(ctx context.Context) error { return a.Repair(ctx, to) },
		loadTarget:  load,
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
	material, err := selectedCertificateMaterial(store, protocol.CertificateGeneration(to), 0)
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
	prior, err := readSnapshotPair(source.dir, snapshot.Before.Marker, 0, source.layout)
	if err != nil {
		return p, err
	}
	defer clearMaterial(prior)
	// A legacy native configuration may own a malformed TLS pair.
	// It must be repairable by a valid selected generation. Retain its
	// exact bytes until the effect is resolved, but never publish an
	// invalid pair as a valid rollback generation.
	generation, _ := certificates.PairGeneration(prior["tls.crt"], prior["tls.key"])
	p = NativeCertificatePlan{Source: source.binding(), Target: target.binding(), Snapshot: snapshot, Selected: selected, Activation: activation, PreviousGeneration: generation}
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
		return NoEffect(errors.New("selected native snapshot application state changed"))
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
		return errors.New("selected native snapshot or retained activation outcome unverified")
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

// Read only the exact protected pair bound by the prepared snapshot. The
// canonical archive may normalize PEM encoding; it never changes the
// active original bytes or the consumer's trust settings.
func readSnapshotPair(dir string, m nativeInstanceMarker, uid uint32, layout nativeFileLayout) (map[string][]byte, error) {
	out := map[string][]byte{}
	for _, name := range []string{"tls.crt", "tls.key"} {
		raw, err := readNativeOwnedFile(filepath.Join(dir, name), false, uid, layout.Group)
		if err != nil || protocol.Digest(raw) != m.Materials[name] {
			clear(raw)
			clearMaterial(out)
			return nil, errors.Join(ErrForeign, err)
		}
		out[name] = raw
	}
	return out, nil
}

// Called only after a durable journal outcome has selected the exact
// visible snapshot and activation. Retire the inactive full snapshot
// using the ordinary scoped, resumable removal proof, never a recursive
// removal or deletion of any common generation. A crash after removal
// is reconciled by the same durable outcome and exact active readback.
func (a nativeCertificateApplication) finalize(ctx context.Context, target, recoverActivation bool) (InstanceObservation, error) {
	var empty InstanceObservation
	p := a.plan.Snapshot
	dir, slot := a.source.dir, p.slot(a.source.dir)
	uid := uint32(a.ownerUID)
	layout := a.source.layout
	if err := checkNoNativeRemoval(dir, uid); err != nil {
		return empty, err
	}
	active, inactive := p.Before.Marker, p.After
	observe, change := a.observeSource, a.changeSource
	if target {
		active, inactive = p.After, p.Before.Marker
		observe, change = a.observeTarget, a.changeTarget
	}
	checkActive := func() error {
		if target {
			return checkReplacementMarker(dir, active, uid, layout)
		}
		return checkNativeFiles(dir, p.Before, uid, layout, true)
	}
	if err := checkActive(); err != nil {
		return empty, err
	}
	o, err := observe(ctx)
	if err != nil || !o.Owned || !protocol.ValidDigest(o.Identity) || !protocol.ValidDigest(o.Revision) {
		return empty, errors.Join(ErrForeign, err)
	}
	// A reboot or external process failure after the durable outcome
	// may leave the selected configuration stopped, even after retirement.
	// Only a typed recovery for that outcome can restore activation, and
	// it acts on the exact current native incarnation, never the sibling.
	if recoverActivation && o.State != a.plan.Activation {
		action := "start"
		if a.plan.Activation == protocol.InstanceStopped {
			action = "stop"
		}
		if err = change(ctx, action, o); err != nil {
			return empty, err
		}
		if err = checkActive(); err != nil {
			return empty, err
		}
		o, err = observe(ctx)
		if err != nil || !o.Owned || o.State != a.plan.Activation || !protocol.ValidDigest(o.Identity) || !protocol.ValidDigest(o.Revision) {
			return empty, errors.Join(ErrForeign, err)
		}
	}
	if o.State != a.plan.Activation && (target || o != a.plan.Selected) {
		return empty, errors.New("selected native activation changed; explicit recovery required")
	}
	id := nativeInstanceIdentity{Resource: inactive.Resource, Spec: inactive.Spec, Binary: inactive.Binary, Unit: inactive.Unit}
	proof, err := readNativeRemoval(id, slot, uid, layout)
	if err != nil {
		return empty, err
	}
	if proof != nil && (!reflect.DeepEqual(proof.Marker, inactive) || target && (proof.Dev != p.Before.Dev || proof.Ino != p.Before.Ino)) {
		return empty, ErrForeign
	}
	_, statErr := os.Lstat(slot)
	if statErr != nil && !errors.Is(statErr, os.ErrNotExist) {
		return empty, statErr
	}
	// If the source remains selected, its exact original material is
	// still retained at the active instance; no archive dependency is
	// needed to reject a missing-generation/no-effect attempt.
	if target && !a.plan.Configuration {
		// Preserve the original pair independently before removing its
		// full snapshot. A partial retirement is recoverable using the
		// already durable generation, including an expired old pair.
		if proof == nil && statErr == nil {
			if err = checkNativeFiles(slot, p.Before, uid, layout, true); err != nil {
				return empty, err
			}
			material, e := readSnapshotPair(slot, p.Before.Marker, uid, layout)
			if e != nil {
				return empty, e
			}
			defer clearMaterial(material)
			generation, e := certificates.PairGeneration(material["tls.crt"], material["tls.key"])
			if generation != a.plan.PreviousGeneration || (e != nil) != (a.plan.PreviousGeneration == "") {
				return empty, errors.Join(ErrForeign, e)
			}
			if generation != "" {
				meta, e := certificates.RetainOwnedPair(ctx, a.store, material["tls.crt"], material["tls.key"])
				if e != nil || meta.Generation != generation {
					return empty, errors.Join(ErrForeign, e)
				}
			}
		}
		if a.plan.PreviousGeneration != "" {
			_, key, _, e := certificates.Load(a.store, a.plan.PreviousGeneration, uid)
			clear(key)
			if e != nil {
				return empty, e
			}
		}
	} else if proof == nil && statErr == nil {
		if target {
			err = checkNativeFiles(slot, p.Before, uid, layout, true)
		} else {
			err = checkReplacementMarker(slot, inactive, uid, layout)
		}
		if err != nil {
			return empty, err
		}
	}
	if proof == nil && statErr == nil {
		raw, err := json.Marshal(inactive)
		if err != nil {
			return empty, err
		}
		if err = beginNativeRemoval(slot, raw, uid, layout); err != nil {
			return empty, err
		}
		proof, err = readNativeRemoval(id, slot, uid, layout)
		if err != nil || proof == nil || !reflect.DeepEqual(proof.Marker, inactive) || target && (proof.Dev != p.Before.Dev || proof.Ino != p.Before.Ino) {
			return empty, errors.Join(ErrForeign, err)
		}
	}
	if proof != nil {
		if err = finishNativeRemoval(id, slot, uid, layout, os.Remove, syncDir); err != nil {
			return empty, err
		}
	}
	if err = confirmNativeAbsence(slot, uid, syncDir); err != nil {
		return empty, err
	}
	if err = checkActive(); err != nil {
		return empty, err
	}
	again, err := observe(ctx)
	if err != nil || again != o {
		return empty, errors.Join(ErrForeign, err)
	}
	return again, nil
}

func finalizeCertificateApplication(a certificateEndpoints, ctx context.Context, from, to protocol.Resource, p NativeCertificatePlan, target, recoverActivation bool) (InstanceObservation, error) {
	app, err := certificateApplication(a, from, to, p)
	if err != nil {
		return InstanceObservation{}, err
	}
	return app.finalize(ctx, target, recoverActivation)
}
func (b Backhaul) FinalizeCertificateApplication(ctx context.Context, from, to protocol.Resource, p NativeCertificatePlan, target, recoverActivation bool) (InstanceObservation, error) {
	return finalizeCertificateApplication(b, ctx, from, to, p, target, recoverActivation)
}
func (b FRP) FinalizeCertificateApplication(ctx context.Context, from, to protocol.Resource, p NativeCertificatePlan, target, recoverActivation bool) (InstanceObservation, error) {
	return finalizeCertificateApplication(b, ctx, from, to, p, target, recoverActivation)
}
