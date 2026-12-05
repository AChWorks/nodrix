package engine

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"path/filepath"
	"reflect"
	"sort"

	"github.com/AChWorks/nodrix/internal/protocol"
)

// Selection IDs are opaque, exact local artifact/template identities. The
// wire carries only these IDs, not the local paths. Resolution is exclusively
// against the selected node/role's trusted local configuration.
func (s NativeArtifactSelection) ID() string {
	if s.validate() != nil {
		return ""
	}
	raw, _ := json.Marshal(s)
	return protocol.Digest(raw)
}

// NativeVersionBinding is private Journal metadata, never wire evidence.
// In addition to the selected artifact, pin the retained instance location,
// service identity/account and exact resource intent. An operator cannot
// accidentally apply an earlier preparation to another instance or root.
type NativeVersionBinding struct {
	Selection                                  NativeArtifactSelection
	Resource, Spec, Directory, Unit, OwnerUnit string
	UID, GID                                   int
}

func (b NativeVersionBinding) ValidateFor(v protocol.Resource) error {
	raw, err := json.Marshal(v)
	if err != nil || v.Validate() != nil || (v.Engine != "frp" && v.Engine != "backhaul") ||
		b.Resource != v.Key() || b.Spec != protocol.Digest(raw) ||
		b.Selection.validate() != nil || !filepath.IsAbs(b.Directory) || b.Unit == "" ||
		b.UID <= 0 || b.GID <= 0 {
		return errors.New("retained native version binding differs from exact resource")
	}
	return nil
}

func (e nativeVersionEndpoint) binding() NativeVersionBinding {
	return NativeVersionBinding{
		Selection: NativeArtifactSelection{Binary: e.service.Binary, Digest: e.service.Digest, Template: e.service.Template, TemplateDigest: e.service.TemplateDigest},
		Resource:  e.identity.Resource, Spec: e.identity.Spec, Directory: e.dir, Unit: e.unit, OwnerUnit: e.identity.Unit,
		UID: e.service.EngineUID, GID: e.service.EngineGID,
	}
}

// NativeMigrationPlan contains the exact protected pre-effect proof. It is
// serialized only in the Agent's owned SQLite Journal, alongside the
// admitted operation. Configuration/material digests stay private.
type NativeMigrationPlan struct {
	Source, Target NativeVersionBinding
	Before         nativeRemoval
}

func (p NativeMigrationPlan) ValidateFor(v protocol.Resource, m protocol.EngineMigration) error {
	if m.Validate(v) != nil || p.Source.ValidateFor(v) != nil || p.Target.ValidateFor(v) != nil ||
		p.Source.Selection.ID() != m.From || p.Target.Selection.ID() != m.To ||
		p.Source.Directory != p.Target.Directory || p.Source.UID != p.Target.UID || p.Source.GID != p.Target.GID ||
		p.Before.Ino == 0 ||
		(p.Source.Selection.Digest == p.Target.Selection.Digest && p.Source.OwnerUnit == p.Target.OwnerUnit) {
		return errors.New("invalid exact prepared engine migration")
	}
	i := nativeInstanceIdentity{Resource: p.Source.Resource, Spec: p.Source.Spec, Binary: p.Source.Selection.Digest, Unit: p.Source.OwnerUnit}
	if !i.matches(p.Before.Marker) {
		return errors.New("prepared native snapshot does not belong to selected source")
	}
	for _, digest := range p.Before.Marker.Materials {
		if !protocol.ValidDigest(digest) {
			return errors.New("invalid retained native material proof")
		}
	}
	return nil
}

// NativeVersionAdapter keeps selection and migration within the existing
// per-resource native lifecycle. Only the Journal admits operations; selecting
// an adapter copy or observing a prepared plan grants no authority.
type NativeVersionAdapter interface {
	Adapter
	NativeBinding(protocol.Resource) (NativeVersionBinding, error)
	NativeChoices(protocol.Resource) ([]NativeArtifactSelection, error)
	SelectNative(protocol.Resource, NativeArtifactSelection) (NativeVersionAdapter, error)
	PrepareNativeMigration(context.Context, protocol.Resource, NativeArtifactSelection) (NativeMigrationPlan, error)
	ApplyNativeMigration(context.Context, protocol.Resource, NativeMigrationPlan) error
	ObserveNativeMigration(context.Context, protocol.Resource, NativeMigrationPlan) (NativeVersionBinding, Observation, error)
}

// Project the exact retained selection into the existing role/instance
// adapter, while checking that mutable local configuration has not changed
// the prepared location or service account.
func BindNativeVersion(a NativeVersionAdapter, v protocol.Resource, b NativeVersionBinding) (NativeVersionAdapter, error) {
	if err := b.ValidateFor(v); err != nil {
		return nil, err
	}
	selected, err := a.SelectNative(v, b.Selection)
	if err != nil {
		return nil, err
	}
	actual, err := selected.NativeBinding(v)
	if err != nil {
		return nil, err
	}
	if actual != b {
		return nil, errors.New("retained native version binding differs from configured instance")
	}
	return selected, nil
}

func nativeChoices(base NativeArtifactSelection, instance NativeArtifactSelection, targets []NativeArtifactSelection) []NativeArtifactSelection {
	all := append([]NativeArtifactSelection{base, instance}, targets...)
	byID := map[string]NativeArtifactSelection{}
	for _, s := range all {
		if id := s.ID(); id != "" {
			byID[id] = s
		}
	}
	ids := make([]string, 0, len(byID))
	for id := range byID {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	out := make([]NativeArtifactSelection, 0, len(ids))
	for _, id := range ids {
		out = append(out, byID[id])
	}
	return out
}

func (b FRP) migrationRole(v protocol.Resource) (*FRPRoleRuntime, error) {
	if v.Engine != "frp" || v.Validate() != nil {
		return nil, errors.New("valid FRP resource required")
	}
	r := b.Client
	if v.FRP.Server != nil {
		r = b.Server
	}
	if r == nil {
		return nil, errors.New("selected FRP role not configured")
	}
	return r, nil
}
func (b FRP) NativeChoices(v protocol.Resource) ([]NativeArtifactSelection, error) {
	r, e := b.migrationRole(v)
	if e != nil {
		return nil, e
	}
	return nativeChoices(NativeArtifactSelection{Binary: r.Binary, Digest: r.Digest, Template: r.Template, TemplateDigest: r.TemplateDigest}, r.Instances[v.Instance], r.MigrationTargets), nil
}
func (b FRP) SelectNative(v protocol.Resource, s NativeArtifactSelection) (NativeVersionAdapter, error) {
	r, e := b.migrationRole(v)
	if e != nil {
		return nil, e
	}
	if e = s.validate(); e != nil {
		return nil, e
	}
	copy := *r
	copy.Instances = maps.Clone(r.Instances)
	if copy.Instances == nil {
		copy.Instances = make(map[string]NativeArtifactSelection)
	}
	copy.Instances[v.Instance] = s
	if v.FRP.Server != nil {
		b.Server = &copy
	} else {
		b.Client = &copy
	}
	return b, nil
}
func (b FRP) migrationEndpoint(v protocol.Resource) (nativeVersionEndpoint, error) {
	i, e := b.instance(v)
	if e != nil {
		return nativeVersionEndpoint{}, e
	}
	return i.versionEndpoint(), nil
}
func (b FRP) NativeBinding(v protocol.Resource) (NativeVersionBinding, error) {
	e, err := b.migrationEndpoint(v)
	if err != nil {
		return NativeVersionBinding{}, err
	}
	return e.binding(), nil
}
func (b Backhaul) NativeChoices(v protocol.Resource) ([]NativeArtifactSelection, error) {
	if v.Engine != "backhaul" || v.Validate() != nil {
		return nil, errors.New("valid Backhaul resource required")
	}
	return nativeChoices(NativeArtifactSelection{Binary: b.Binary, Digest: b.Digest, Template: b.Template, TemplateDigest: b.TemplateDigest}, b.Instances[v.Instance], b.MigrationTargets), nil
}
func (b Backhaul) SelectNative(v protocol.Resource, s NativeArtifactSelection) (NativeVersionAdapter, error) {
	if v.Engine != "backhaul" || v.Validate() != nil {
		return nil, errors.New("valid Backhaul resource required")
	}
	if e := s.validate(); e != nil {
		return nil, e
	}
	b.Instances = maps.Clone(b.Instances)
	if b.Instances == nil {
		b.Instances = make(map[string]NativeArtifactSelection)
	}
	b.Instances[v.Instance] = s
	return b, nil
}
func (b Backhaul) migrationEndpoint(v protocol.Resource) (nativeVersionEndpoint, error) {
	if v.Engine != "backhaul" || v.Validate() != nil {
		return nativeVersionEndpoint{}, errors.New("valid Backhaul resource required")
	}
	b, e := b.selected(v)
	if e != nil {
		return nativeVersionEndpoint{}, e
	}
	out := b.versionEndpoint(v)
	if e = out.binding().ValidateFor(v); e != nil {
		return nativeVersionEndpoint{}, e
	}
	return out, nil
}
func (b Backhaul) NativeBinding(v protocol.Resource) (NativeVersionBinding, error) {
	e, err := b.migrationEndpoint(v)
	if err != nil {
		return NativeVersionBinding{}, err
	}
	return e.binding(), nil
}

type nativeMigrationEndpoints interface {
	NativeVersionAdapter
	migrationEndpoint(protocol.Resource) (nativeVersionEndpoint, error)
}

func migrationEndpoints(a nativeMigrationEndpoints, v protocol.Resource, source, target NativeArtifactSelection) (nativeVersionEndpoint, nativeVersionEndpoint, error) {
	endpoint := func(s NativeArtifactSelection) (nativeVersionEndpoint, error) {
		selected, e := a.SelectNative(v, s)
		if e != nil {
			return nativeVersionEndpoint{}, e
		}
		return selected.(nativeMigrationEndpoints).migrationEndpoint(v)
	}
	from, e := endpoint(source)
	if e != nil {
		return from, nativeVersionEndpoint{}, e
	}
	to, e := endpoint(target)
	return from, to, e
}

func (p nativeVersionMigration) plan() NativeMigrationPlan {
	return NativeMigrationPlan{Source: p.source.binding(), Target: p.target.binding(), Before: p.snapshot.before}
}

func (b FRP) PrepareNativeMigration(ctx context.Context, v protocol.Resource, s NativeArtifactSelection) (NativeMigrationPlan, error) {
	p, e := b.prepareVersionMigration(ctx, v, s)
	if e != nil {
		return NativeMigrationPlan{}, e
	}
	return p.plan(), nil
}
func (b Backhaul) PrepareNativeMigration(ctx context.Context, v protocol.Resource, s NativeArtifactSelection) (NativeMigrationPlan, error) {
	p, e := b.prepareVersionMigration(ctx, v, s)
	if e != nil {
		return NativeMigrationPlan{}, e
	}
	return p.plan(), nil
}

func restoreNativeMigration(a nativeMigrationEndpoints, v protocol.Resource, plan NativeMigrationPlan) (nativeVersionMigration, error) {
	m := protocol.EngineMigration{From: plan.Source.Selection.ID(), To: plan.Target.Selection.ID(), Revision: plan.Source.Spec}
	if e := plan.ValidateFor(v, m); e != nil {
		return nativeVersionMigration{}, e
	}
	from, to, e := migrationEndpoints(a, v, plan.Source.Selection, plan.Target.Selection)
	if e != nil {
		return nativeVersionMigration{}, e
	}
	if from.binding() != plan.Source || to.binding() != plan.Target || !reflect.DeepEqual(from.layout, to.layout) {
		return nativeVersionMigration{}, errors.New("prepared native migration binding changed")
	}
	after := plan.Before
	after.Marker.Binary, after.Marker.Unit = to.identity.Binary, to.identity.Unit
	return nativeVersionMigration{source: from, target: to, snapshot: nativeSnapshotRebind{before: plan.Before, after: after}, ownerUID: 0}, nil
}

// Readback never restarts, changes selection or applies the operation. It
// confirms both exact marker/retained files and the *other* stopped unit,
// including after a crash before the SQLite terminal commit. A selected
// stopped/partial owned instance is recoverable by an explicit repair.
func (p nativeVersionMigration) observe(ctx context.Context) (NativeVersionBinding, Observation, error) {
	var empty NativeVersionBinding
	var o Observation
	from := p.source
	target, e := p.snapshot.current(from.dir, p.ownerUID, from.layout)
	if e != nil {
		return empty, o, e
	}
	chosen, other := p.source, p.target
	if target {
		chosen, other = p.target, p.source
	}
	stopped, e := other.stopped(ctx)
	if e != nil {
		return empty, o, e
	}
	if !stopped {
		return empty, o, errors.New("nonselected native unit is not independently stopped and disabled")
	}
	o, e = chosen.owned(ctx)
	if e != nil {
		return empty, o, e
	}
	// A previous interrupted marker rename may have been visible but not
	// durable. Synchronize its containing directories and confirm again;
	// no ownership rewrite, external process or credential refresh.
	if e = syncDir(from.dir); e != nil {
		return empty, Observation{}, e
	}
	if e = syncDir(filepath.Dir(from.dir)); e != nil {
		return empty, Observation{}, e
	}
	again, e := p.snapshot.current(from.dir, p.ownerUID, from.layout)
	if e != nil || again != target {
		return empty, Observation{}, errors.Join(ErrForeign, e)
	}
	stopped, e = other.stopped(ctx)
	if e != nil || !stopped {
		return empty, Observation{}, errors.Join(ErrForeign, e)
	}
	o, e = chosen.owned(ctx)
	if e != nil {
		return empty, Observation{}, e
	}
	return chosen.binding(), o, nil
}

func applyPreparedNative(a nativeMigrationEndpoints, ctx context.Context, v protocol.Resource, plan NativeMigrationPlan) error {
	p, e := restoreNativeMigration(a, v, plan)
	if e != nil {
		return NoEffect(e)
	}
	return p.apply(ctx)
}
func observePreparedNative(a nativeMigrationEndpoints, ctx context.Context, v protocol.Resource, plan NativeMigrationPlan) (NativeVersionBinding, Observation, error) {
	p, e := restoreNativeMigration(a, v, plan)
	if e != nil {
		return NativeVersionBinding{}, Observation{}, e
	}
	return p.observe(ctx)
}
func (b FRP) ApplyNativeMigration(ctx context.Context, v protocol.Resource, p NativeMigrationPlan) error {
	return applyPreparedNative(b, ctx, v, p)
}
func (b Backhaul) ApplyNativeMigration(ctx context.Context, v protocol.Resource, p NativeMigrationPlan) error {
	return applyPreparedNative(b, ctx, v, p)
}
func (b FRP) ObserveNativeMigration(ctx context.Context, v protocol.Resource, p NativeMigrationPlan) (NativeVersionBinding, Observation, error) {
	return observePreparedNative(b, ctx, v, p)
}
func (b Backhaul) ObserveNativeMigration(ctx context.Context, v protocol.Resource, p NativeMigrationPlan) (NativeVersionBinding, Observation, error) {
	return observePreparedNative(b, ctx, v, p)
}
