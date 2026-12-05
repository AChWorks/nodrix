package engine

import (
	"context"
	"errors"
	"reflect"
	"strconv"
	"time"

	"github.com/AChWorks/nodrix/internal/protocol"
)

// nativeVersionService is the existing qualified native manager boundary.
// The process qualification fixture uses the same lifecycle with isolated
// processes instead of installing systemd units.
type nativeVersionService interface {
	unit(context.Context, string, string) (map[string]string, error)
	stop(context.Context, string, string) error
	start(context.Context, string, time.Duration, func(context.Context) (Observation, error)) error
}

// The two endpoints come from the selected local adapter configuration,
// not from remotely supplied service paths. Use the same native manager,
// exact readback, service account and protected file layout as ordinary
// ensure/repair/remove. Preparation has no native effect.
type nativeVersionEndpoint struct {
	identity  nativeInstanceIdentity
	dir, unit string
	layout    nativeFileLayout
	service   nativeUnit
	manager   nativeVersionService
	interval  time.Duration
	inspect   func(context.Context) (Observation, error)
	validate  func(context.Context) error
}

type nativeVersionMigration struct {
	source, target nativeVersionEndpoint
	snapshot       nativeSnapshotRebind
	ownerUID       uint32
}

func (e nativeVersionEndpoint) stopped(ctx context.Context) (bool, error) {
	p, err := e.manager.unit(ctx, e.unit, e.dir)
	if err != nil {
		return false, err
	}
	return nativeUnitStopped(p), nil
}

func (e nativeVersionEndpoint) verifyTarget(ctx context.Context, requireStopped bool) error {
	p, err := e.manager.unit(ctx, e.unit, e.dir)
	if err != nil {
		return err
	}
	if requireStopped && !nativeUnitStopped(p) {
		return errors.New("selected target native unit is not independently stopped and disabled")
	}
	if e.validate != nil {
		return e.validate(ctx)
	}
	return nil
}

func (e nativeVersionEndpoint) owned(ctx context.Context) (Observation, error) {
	o, err := e.inspect(ctx)
	if err != nil {
		return o, err
	}
	if !o.Present || !o.Owned {
		return o, ErrForeign
	}
	return o, nil
}

func prepareNativeVersionMigration(ctx context.Context, source, target nativeVersionEndpoint, ownerUID uint32) (nativeVersionMigration, error) {
	var p nativeVersionMigration
	if source.dir != target.dir || !reflect.DeepEqual(source.layout, target.layout) ||
		source.service.ConfigName != target.service.ConfigName ||
		source.service.EngineUID != target.service.EngineUID || source.service.EngineGID != target.service.EngineGID {
		return p, errors.New("selected engine migration must retain the exact snapshot location, layout and service account")
	}
	if source.interval <= 0 || target.interval <= 0 || source.inspect == nil || target.inspect == nil || source.manager == nil || target.manager == nil {
		return p, errors.New("native engine migration requires qualified endpoint observations")
	}
	if source.identity == target.identity {
		return p, errors.New("selected artifact already has the same native ownership identity")
	}
	// A separately staged target has to be observed independently before
	// touching the source. An unresolved shared template transition fails
	// native readback here; never rewrite a locally managed template.
	snapshot, err := prepareNativeSnapshotRebind(source.identity, target.identity, source.dir, ownerUID, source.layout)
	if err != nil {
		return p, err
	}
	if _, err = source.owned(ctx); err != nil {
		return p, err
	}
	if err = target.verifyTarget(ctx, true); err != nil {
		return p, err
	}
	return nativeVersionMigration{source, target, snapshot, ownerUID}, nil
}

// apply is the private selected-instance native effect. Its caller must
// retain the preparation under the owning resource operation and lock;
// errors after an attempted stop/marker publication/start are uncertain.
// It never silently selects a release, refreshes credentials, changes
// local authority or starts a competing rollback. Resume the same
// preparation; a rollback is a new explicit inverse preparation.
func (p nativeVersionMigration) apply(ctx context.Context) error {
	source, target := p.source, p.target
	done, err := p.snapshot.current(source.dir, p.ownerUID, source.layout)
	if err != nil {
		return err
	}
	if !done {
		if _, err = source.owned(ctx); err != nil {
			return err
		}
		if err = target.verifyTarget(ctx, true); err != nil {
			return err
		}
		stopped, err := source.stopped(ctx)
		if err != nil {
			return err
		}
		if !stopped {
			if err = source.manager.stop(ctx, source.unit, source.dir); err != nil {
				return err
			}
		}
	}
	// In both the original and resumed paths, prove the source cannot
	// still use the snapshot before admitting the target.
	stopped, err := source.stopped(ctx)
	if err != nil {
		return err
	}
	if !stopped {
		return errors.New("source native unit is not independently stopped and disabled")
	}
	if err = target.verifyTarget(ctx, !done); err != nil {
		return err
	}
	if err = p.snapshot.commit(source.dir, p.ownerUID, source.layout, syncDir); err != nil {
		return err
	}
	o, err := target.owned(ctx)
	if err != nil {
		return err
	}
	if o.Exact {
		return nil
	}
	// Reuse the existing stopped repair semantics: a failed/inactive
	// enabled target with no main PID may be explicitly resumed, but a
	// partial active or transitioning process is not blindly restarted.
	props, err := target.manager.unit(ctx, target.unit, target.dir)
	if err != nil {
		return err
	}
	pid, err := strconv.Atoi(props["MainPID"])
	if err != nil || pid != 0 || (props["ActiveState"] != "inactive" && props["ActiveState"] != "failed") {
		return errors.New("selected target native effect is incomplete; inspect current state before recovery")
	}
	return target.manager.start(ctx, target.unit, target.interval, target.inspect)
}

func (i frpNativeInstance) versionEndpoint() nativeVersionEndpoint {
	return nativeVersionEndpoint{
		identity: i.identity, dir: i.dir, unit: i.unit, layout: i.layout,
		service: i.service, manager: i.service, interval: i.interval, validate: i.verifyConfig,
		inspect: func(ctx context.Context) (Observation, error) {
			o, _, err := i.inspect(ctx)
			return o, err
		},
	}
}

// Project the new explicitly staged artifact through the existing role
// selection, keeping all local configuration and material roots intact.
func (b FRP) prepareVersionMigration(ctx context.Context, v protocol.Resource, selected NativeArtifactSelection) (nativeVersionMigration, error) {
	if err := selected.validate(); err != nil {
		return nativeVersionMigration{}, err
	}
	from, err := b.instance(v)
	if err != nil {
		return nativeVersionMigration{}, err
	}
	runtime := b.Client
	if from.role == "server" {
		runtime = b.Server
	}
	candidate := *runtime
	candidate.Instances = map[string]NativeArtifactSelection{v.Instance: selected}
	if from.role == "server" {
		b.Server = &candidate
	} else {
		b.Client = &candidate
	}
	to, err := b.instance(v)
	if err != nil {
		return nativeVersionMigration{}, err
	}
	if !reflect.DeepEqual(from.config, to.config) {
		return nativeVersionMigration{}, errors.New("selected FRP version changed rendered configuration")
	}
	return prepareNativeVersionMigration(ctx, from.versionEndpoint(), to.versionEndpoint(), 0)
}

func (b Backhaul) versionEndpoint(v protocol.Resource) nativeVersionEndpoint {
	dir, unit := b.instance(v)
	return nativeVersionEndpoint{
		identity: b.identity(v), dir: dir, unit: unit, layout: backhaulFileLayout,
		service: b.nativeUnit(), manager: b.nativeUnit(), interval: b.ObserveInterval,
		inspect: func(ctx context.Context) (Observation, error) { return b.Inspect(ctx, v) },
	}
}

func (b Backhaul) prepareVersionMigration(ctx context.Context, v protocol.Resource, selected NativeArtifactSelection) (nativeVersionMigration, error) {
	if err := v.Validate(); err != nil || v.Engine != "backhaul" {
		return nativeVersionMigration{}, errors.New("valid Backhaul resource required")
	}
	if err := selected.validate(); err != nil {
		return nativeVersionMigration{}, err
	}
	from, err := b.selected(v)
	if err != nil {
		return nativeVersionMigration{}, err
	}
	to := from
	to.Binary, to.Digest, to.Template, to.TemplateDigest = selected.Binary, selected.Digest, selected.Template, selected.TemplateDigest
	return prepareNativeVersionMigration(ctx, from.versionEndpoint(v), to.versionEndpoint(v), 0)
}
