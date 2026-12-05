package engine

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/AChWorks/nodrix/internal/protocol"
)

// Private, role-specific native supervisor. Its scope is the exact local
// process/configuration and control listener. It does not declare remote
// proxy admission or ownership, associate proxies with managed services,
// advertise a public FRP Resource, or impose a new registration policy.
type frpNativeInstance struct {
	identity                                                   nativeInstanceIdentity
	layout                                                     nativeFileLayout
	config                                                     []byte
	refs                                                       map[string]string
	service                                                    nativeUnit
	role, dir, unit, credentials, ss, control, controlEndpoint string
	interval                                                   time.Duration
}

// The future adapter selects a role-specific pinned artifact/template and
// supplies the exact canonical Resource key and spec digest. The private
// native identity is role-scoped; public role transitions remain Journal
// operations, not implicit native replacement.
func newFRPNativeInstance(key, spec, root, credentials, ss string, service nativeUnit, interval time.Duration, d frpNativeDefinition) (frpNativeInstance, error) {
	role, err := d.role()
	if err != nil {
		return frpNativeInstance{}, err
	}
	instance, ok := strings.CutPrefix(key, "frp:")
	if !ok || !protocol.ValidID(instance) || !protocol.ValidDigest(spec) || !protocol.ValidDigest(service.Digest) ||
		!protocol.ValidDigest(service.TemplateDigest) || !filepath.IsAbs(root) || !filepath.IsAbs(credentials) || interval <= 0 {
		return frpNativeInstance{}, errors.New("FRP native instance requires exact intent, artifact, paths and observation interval")
	}
	if service.ConfigName != "config.json" || service.EngineUID <= 0 || service.EngineGID <= 0 {
		return frpNativeInstance{}, errors.New("FRP native service identity is not configured")
	}
	name := protocol.Digest([]byte(key + ":" + role))
	dir := filepath.Join(root, name)
	raw, refs, err := d.render(dir)
	if err != nil {
		return frpNativeInstance{}, err
	}
	i := frpNativeInstance{
		identity: nativeInstanceIdentity{Resource: key, Spec: spec, Binary: service.Digest},
		layout:   frpLayout(refs, uint32(service.EngineGID)), config: raw, refs: refs,
		service: service, role: role, dir: dir, unit: "nodrix-frp-" + role + "@" + name + ".service",
		credentials: credentials, ss: ss, interval: interval,
	}
	if role == "server" {
		// Only the configured control socket is required for local server
		// activation. Proxy listeners are independently registered by clients.
		endpoint := net.JoinHostPort(d.Server.BindAddr, strconv.Itoa(int(d.Server.BindPort)))
		i.controlEndpoint = endpoint
		i.control = bindClaim("tcp", endpoint)
		if i.control == "" {
			return frpNativeInstance{}, errors.New("FRP native server control bind is invalid")
		}
	}
	return i, nil
}

type frpLocalState struct {
	unit     map[string]string
	pid      int
	marker   *nativeInstanceMarker
	removing bool
}

func frpControlReady(raw, claim string, pid int) (bool, string) {
	ev := ListenerEvidence{State: "absent"}
	complete, conflict := readOwnedListeners(raw, map[string]*ListenerEvidence{claim: &ev}, pid)
	if !complete || conflict != "" || ev.State != "verified" {
		return false, "FRP control listener absent, conflicting or unverified"
	}
	return true, "FRP control listener verified; remote proxy registration and payload not measured"
}

func (i frpNativeInstance) inspect(ctx context.Context) (Observation, frpLocalState, error) {
	var s frpLocalState
	p, err := i.service.unit(ctx, i.unit, i.dir)
	if err != nil {
		return Observation{}, s, err
	}
	s.unit = p
	proof, err := readNativeRemoval(i.identity, i.dir, 0, i.layout)
	if err != nil {
		return Observation{}, s, err
	}
	s.pid, err = strconv.Atoi(p["MainPID"])
	if err != nil || s.pid < 0 {
		return Observation{}, s, errors.New("FRP main process identity unavailable")
	}
	// No active or stopping process can be attributed by a unit name alone.
	verifyProcess := func() error {
		if s.pid > 0 {
			return i.service.pidOwns(s.pid, i.dir)
		}
		return nil
	}
	if proof != nil {
		s.removing = true
		if err = verifyProcess(); err != nil {
			return Observation{}, s, err
		}
		return Observation{Present: true, Owned: true, Detail: "owned FRP removal incomplete; explicit remove required"}, s, nil
	}
	s.marker, err = inspectFRPFiles(i.identity, i.config, i.dir, 0, i.layout)
	if err != nil {
		return Observation{}, s, err
	}
	if s.marker == nil {
		if !nativeUnitStopped(p) {
			return Observation{Present: true, Detail: "FRP unit exists without exact owned configuration"}, s, nil
		}
		if err = confirmNativeAbsence(i.dir, 0, syncDir); err != nil {
			return Observation{}, s, err
		}
		return Observation{Exact: true, Detail: "FRP instance and removal proof durably absent"}, s, nil
	}
	if err = verifyProcess(); err != nil {
		return Observation{}, s, err
	}
	if p["ActiveState"] != "active" || p["UnitFileState"] != "enabled" || s.pid == 0 {
		return Observation{Present: true, Owned: true, Detail: "FRP configuration verified; service not active/enabled"}, s, nil
	}
	if i.role == "client" {
		return Observation{Present: true, Owned: true, Exact: true, Detail: "FRP client process verified; peer authentication, proxy registration and payload not measured"}, s, nil
	}
	raw, err := exec.CommandContext(ctx, i.ss, "-H", "-lntup").Output()
	if err != nil {
		return Observation{}, s, errors.New("FRP local socket inventory unavailable")
	}
	exact, detail := frpControlReady(string(raw), i.control, s.pid)
	return Observation{Present: true, Owned: true, Exact: exact, Detail: detail}, s, nil
}

func (i frpNativeInstance) verifyConfig(ctx context.Context) error {
	if err := verifyBinary(ctx, i.service.Binary, i.service.Digest); err != nil {
		return err
	}
	// Run the native parser as the actual unprivileged service identity,
	// not as root with broader access. No native output is exposed.
	cmd := exec.CommandContext(ctx, i.service.Binary, "verify", "-c", filepath.Join(i.dir, i.layout.Config))
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{
		Uid: uint32(i.service.EngineUID), Gid: uint32(i.service.EngineGID),
	}}
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("FRP native configuration verification failed: %w", err)
	}
	return nil
}

func (i frpNativeInstance) verifyStopped(s frpLocalState) bool {
	return s.pid == 0 && (s.unit["ActiveState"] == "inactive" || s.unit["ActiveState"] == "failed")
}

func (i frpNativeInstance) startOwned(ctx context.Context) error {
	if err := i.verifyConfig(ctx); err != nil {
		return err
	}
	return i.service.start(ctx, i.unit, i.interval, func(ctx context.Context) (Observation, error) {
		o, _, err := i.inspect(ctx)
		return o, err
	})
}

func (i frpNativeInstance) ensure(ctx context.Context) error {
	o, s, err := i.inspect(ctx)
	if err != nil {
		return NoEffect(err)
	}
	if o.Present {
		if o.Exact {
			return nil
		}
		if !o.Owned || s.removing || !i.verifyStopped(s) {
			return NoEffect(errors.New("FRP instance is not in an exact stopped state; inspect or finish owned removal"))
		}
		return i.startOwned(ctx)
	}
	if i.role == "server" {
		// Preserve the configured bind spelling; the canonical claim may
		// normalize an IPv4 wildcard to IPv6 for overlap comparison.
		l, err := net.Listen("tcp", i.controlEndpoint)
		if err != nil {
			return NoEffect(fmt.Errorf("FRP control bind unavailable: %w", err))
		}
		if err = l.Close(); err != nil {
			return NoEffect(err)
		}
	}
	files, err := frpInstanceFiles(i.identity, i.config, i.refs, i.credentials, 0)
	if err != nil {
		return NoEffect(err)
	}
	// After publication begins, interruption is not a no-effect assertion.
	if err = publishNativeInstance(i.dir, 0, 0, i.service.EngineGID, files); err != nil {
		return err
	}
	// Check the just-published exact snapshot before invoking the service.
	o, s, err = i.inspect(ctx)
	if err != nil {
		return err
	}
	if !o.Present || !o.Owned || s.marker == nil || s.removing || !i.verifyStopped(s) {
		return ErrForeign
	}
	return i.startOwned(ctx)
}

func (i frpNativeInstance) repair(ctx context.Context) error {
	o, s, err := i.inspect(ctx)
	if err != nil {
		return NoEffect(err)
	}
	if !o.Present || !o.Owned || s.marker == nil || s.removing {
		return NoEffect(errors.New("repair requires existing exact owned FRP configuration"))
	}
	if o.Exact {
		return nil
	}
	if !i.verifyStopped(s) {
		return NoEffect(errors.New("FRP repair requires a qualified stopped service"))
	}
	return i.startOwned(ctx)
}

func (i frpNativeInstance) remove(ctx context.Context) error {
	o, s, err := i.inspect(ctx)
	if err != nil {
		return NoEffect(err)
	}
	if !o.Present {
		return nil
	}
	if !o.Owned {
		return NoEffect(ErrForeign)
	}
	if !nativeUnitStopped(s.unit) {
		if err = i.service.stop(ctx, i.unit, i.dir); err != nil {
			return err
		}
	}
	// Do not read an original token/key reference to retire the exact
	// snapshot. Verify the stopped service and durable ownership again.
	o, s, err = i.inspect(ctx)
	if err != nil {
		return err
	}
	if !o.Present || !o.Owned || !nativeUnitStopped(s.unit) {
		return ErrForeign
	}
	if !s.removing {
		if s.marker == nil {
			return ErrForeign
		}
		if err = beginFRPRemoval(*s.marker, i.dir, 0, i.layout); err != nil {
			return err
		}
	}
	return finishFRPRemoval(i.identity, i.dir, 0, i.layout)
}
