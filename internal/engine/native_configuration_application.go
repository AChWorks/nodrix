package engine

import (
	"context"
	"errors"
	"reflect"

	"github.com/AChWorks/nodrix/internal/protocol"
)

// A single private plan format and native exchange lifecycle serve both
// certificate and configuration applications. The mode discriminator is
// absent in historical certificate plans. Each mode validates its own
// exact semantic contract before entering the shared transaction.
func (p NativeCertificatePlan) ValidateConfigurationFor(from, to protocol.Resource, operation string) error {
	if !p.Configuration || p.PreviousGeneration != "" || p.Source.ValidateFor(from) != nil || p.Target.ValidateFor(to) != nil ||
		!protocol.ValidDigest(operation) || p.Snapshot.Operation != operation || p.Snapshot.Before.Ino == 0 ||
		!p.Selected.Owned || !protocol.ValidDigest(p.Selected.Identity) || !protocol.ValidDigest(p.Selected.Revision) ||
		(p.Activation != protocol.InstanceActive && p.Activation != protocol.InstanceStopped) ||
		(p.Selected.State != p.Activation && p.Selected.State != protocol.InstanceDrifted) ||
		p.Source.Spec == p.Target.Spec {
		return errors.New("invalid prepared native configuration identity")
	}
	b := p.Target
	b.Spec = p.Source.Spec
	if b != p.Source {
		return errors.New("configuration changed native location, artifact or service account")
	}
	source := nativeInstanceIdentity{Resource: p.Source.Resource, Spec: p.Source.Spec, Binary: p.Source.Selection.Digest, Unit: p.Source.OwnerUnit}
	target := nativeInstanceIdentity{Resource: p.Target.Resource, Spec: p.Target.Spec, Binary: p.Target.Selection.Digest, Unit: p.Target.OwnerUnit}
	old, next := p.Snapshot.Before.Marker, p.Snapshot.After
	if !source.matches(old) || !target.matches(next) || !reflect.DeepEqual(old.Materials, next.Materials) {
		return errors.New("configuration preparation differs from retained material")
	}
	for _, d := range old.Materials {
		if !protocol.ValidDigest(d) {
			return ErrForeign
		}
	}
	return nil
}

// Configuration edits use the exact same apply/observe/finalize methods
// as certificate applications; only their preparation differs. A mixed
// version adapter without this explicit capability is never selected.
type NativeConfigurationAdapter interface {
	NativeCertificateAdapter
	PrepareConfigurationApplication(context.Context, protocol.Resource, protocol.Resource, InstanceObservation, string, string) (NativeCertificatePlan, error)
}

func prepareConfigurationApplication(a certificateEndpoints, ctx context.Context, from, to protocol.Resource, selected InstanceObservation, activation, operation string) (NativeCertificatePlan, error) {
	var p NativeCertificatePlan
	source, err := a.migrationEndpoint(from)
	if err != nil {
		return p, err
	}
	target, err := a.migrationEndpoint(to)
	if err != nil {
		return p, err
	}
	if !reflect.DeepEqual(source.layout, target.layout) || source.dir != target.dir || source.unit != target.unit ||
		source.identity.Binary != target.identity.Binary || source.service != target.service {
		return p, errors.New("selected configuration needs a distinct native layout, role or artifact transition")
	}
	obs, err := a.ObserveInstance(ctx, from)
	if err != nil || obs != selected {
		return p, errors.Join(errors.New("selected native activation changed before configuration preparation"), err)
	}
	snapshot, raw, err := prepareNativeConfigurationReplacement(from, to, source.identity, target.identity, source.dir, 0, source.layout, operation)
	defer clear(raw)
	if err != nil {
		return p, err
	}
	p = NativeCertificatePlan{Source: source.binding(), Target: target.binding(), Snapshot: snapshot, Selected: selected, Activation: activation, Configuration: true}
	if err = p.ValidateConfigurationFor(from, to, operation); err != nil {
		return NativeCertificatePlan{}, err
	}
	again, err := a.ObserveInstance(ctx, from)
	if err != nil || again != selected {
		return NativeCertificatePlan{}, errors.Join(errors.New("native activation changed during configuration preparation"), err)
	}
	return p, nil
}

func (b Backhaul) PrepareConfigurationApplication(ctx context.Context, from, to protocol.Resource, o InstanceObservation, activation, operation string) (NativeCertificatePlan, error) {
	return prepareConfigurationApplication(b, ctx, from, to, o, activation, operation)
}
func (b FRP) PrepareConfigurationApplication(ctx context.Context, from, to protocol.Resource, o InstanceObservation, activation, operation string) (NativeCertificatePlan, error) {
	return prepareConfigurationApplication(b, ctx, from, to, o, activation, operation)
}
