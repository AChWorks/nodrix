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
// or impose a new registration policy.
type frpNativeInstance struct {
	identity                                                                 nativeInstanceIdentity
	layout                                                                   nativeFileLayout
	config                                                                   []byte
	refs                                                                     map[string]string
	service                                                                  nativeUnit
	role, dir, unit, credentials, certificates, ss, control, controlEndpoint string
	registrationEndpoint, registrationClaim                                  string
	interval                                                                 time.Duration
	reservations                                                             []string
}

// The adapter selects a role-specific pinned artifact/template and
// supplies the exact canonical Resource key and spec digest. The private
// native identity is role-scoped; public role transitions remain Journal
// operations, not implicit native replacement.
func newFRPNativeInstance(key, spec, root, credentials, certificates, ss string, service nativeUnit, interval time.Duration, d frpNativeDefinition) (frpNativeInstance, error) {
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
	unit := templateInstance(service.Template, "nodrix-frp-"+role, name)
	i := frpNativeInstance{
		identity: nativeInstanceIdentity{Resource: key, Spec: spec, Binary: service.Digest, Unit: noncanonicalUnit(unit, "nodrix-frp-"+role+"@"+name+".service")},
		layout:   frpLayout(refs, uint32(service.EngineGID)), config: raw, refs: refs,
		service: service, role: role, dir: dir, unit: unit,
		credentials: credentials, certificates: certificates, ss: ss, interval: interval,
	}
	if role == "server" {
		// Only the configured control socket is required for local server
		// activation. Proxy listeners are independently registered by clients.
		endpoint := net.JoinHostPort(d.Server.BindAddr, strconv.Itoa(int(d.Server.BindPort)))
		i.reservations = frpReservationClaims(*d.Server)
		i.controlEndpoint = endpoint
		i.control = bindClaim("tcp", endpoint)
		if w := d.Server.WebServer; w != nil {
			i.registrationEndpoint = net.JoinHostPort(w.Addr, strconv.Itoa(int(w.Port)))
			i.registrationClaim = bindClaim("tcp", i.registrationEndpoint)
		}
		if i.control == "" {
			return frpNativeInstance{}, errors.New("FRP native server control bind is invalid")
		}
	}
	return i, nil
}

type frpLocalState struct {
	unit                 map[string]string
	pid                  int
	marker               *nativeInstanceMarker
	removing             bool
	reading              FRPRuntimeReading
	registrationListener ListenerEvidence
	registrationStart    string
}

func frpControlReady(raw, claim string, pid int) (bool, string) {
	r := readFRPSockets(raw, claim, pid, nil, false)
	return frpSocketReadiness(r)
}

func (i frpNativeInstance) inspect(ctx context.Context) (Observation, frpLocalState, error) {
	return i.readback(ctx, false)
}

// Advisory absence is visible only and never an admission receipt; effect
// readback separately confirms durable absence using the same exact state.
func (i frpNativeInstance) readback(ctx context.Context, advisory bool) (Observation, frpLocalState, error) {
	s := frpLocalState{reading: FRPRuntimeReading{Role: i.role, ConfigurationState: "unknown", ProcessState: "unknown"}}
	fail := func(stage string, err error) (Observation, frpLocalState, error) {
		s.reading.Reason = stage
		return Observation{}, s, err
	}
	p, err := i.service.unit(ctx, i.unit, i.dir)
	if err != nil {
		return fail("unit_identity_unverified", err)
	}
	// Timestamp near the counter read. Attach only after ownership checks.
	var traffic *ServiceTraffic
	if advisory {
		traffic = readServiceTraffic(p)
	}
	s.unit = p
	s.reading.UnitActiveState, s.reading.UnitFileState = p["ActiveState"], p["UnitFileState"]
	proof, err := readNativeRemoval(i.identity, i.dir, 0, i.layout)
	if err != nil {
		return fail("removal_state_unverified", err)
	}
	s.pid, err = strconv.Atoi(p["MainPID"])
	if err != nil || s.pid < 0 {
		return fail("main_pid_unavailable", errors.New("FRP main process identity unavailable"))
	}
	s.reading.MainPID = &s.pid
	if s.pid == 0 {
		s.reading.ProcessState = "no_main_pid"
	}
	verifyProcess := func() error {
		if s.pid > 0 {
			if err := i.service.pidOwns(s.pid, i.dir); err != nil {
				return err
			}
			s.reading.ProcessState = "verified"
		}
		return nil
	}
	if proof != nil {
		s.removing = true
		s.reading.ConfigurationState = "removing"
		if err = verifyProcess(); err != nil {
			return fail("process_identity_unverified", err)
		}
		return Observation{Present: true, Owned: true, Detail: "owned FRP removal incomplete; explicit remove required"}, s, nil
	}
	s.marker, err = inspectFRPFiles(i.identity, i.config, i.dir, 0, i.layout)
	if err != nil {
		return fail("configuration_unverified", err)
	}
	if s.marker == nil {
		s.reading.ConfigurationState = "absent"
		if !nativeUnitStopped(p) {
			return Observation{Present: true, Detail: "FRP unit exists without exact owned configuration"}, s, nil
		}
		if advisory {
			err = checkNativeVisibleAbsence(i.dir, 0)
		} else {
			err = confirmNativeAbsence(i.dir, 0, syncDir)
		}
		if err != nil {
			s.reading.ConfigurationState = "unknown"
			return fail("configuration_absence_unverified", err)
		}
		if advisory {
			return Observation{}, s, nil
		}
		return Observation{Exact: true, Detail: "FRP instance and removal proof durably absent"}, s, nil
	}
	s.reading.ConfigurationState = "verified"
	if err = verifyProcess(); err != nil {
		return fail("process_identity_unverified", err)
	}
	if advisory && s.reading.ProcessState == "verified" {
		s.reading.ServiceTraffic = traffic
	}
	ready := p["ActiveState"] == "active" && p["UnitFileState"] == "enabled" && s.pid > 0
	if i.role == "server" && s.pid > 0 && (ready || advisory) {
		if i.registrationClaim != "" && advisory {
			s.registrationStart, _ = peerProcessStart(s.pid)
		}
		raw, err := exec.CommandContext(ctx, i.ss, "-H", "-lntup").Output()
		if err != nil {
			return fail("listener_inventory_unavailable", errors.New("FRP local socket inventory unavailable"))
		}
		reading := readFRPSockets(string(raw), i.control, s.pid, i.reservations, advisory, i.registrationClaim)
		if i.registrationClaim != "" && advisory {
			s.registrationListener = ListenerEvidence{State: "absent"}
			readOwnedListeners(string(raw), map[string]*ListenerEvidence{i.registrationClaim: &s.registrationListener}, s.pid)
		}
		// Recheck the exact process after obtaining its socket inventory.
		if err = i.service.pidOwns(s.pid, i.dir); err != nil {
			s.reading.ProcessState = "unknown"
			s.reading.ServiceTraffic = nil
			return fail("process_identity_changed", err)
		}
		if s.registrationStart != "" {
			if end, e := peerProcessStart(s.pid); e != nil || end != s.registrationStart {
				s.registrationStart = ""
			}
		}
		s.reading.Sockets = &reading
	}
	if !ready {
		return Observation{Present: true, Owned: true, Detail: "FRP configuration verified; service not active/enabled"}, s, nil
	}
	if i.role == "client" {
		return Observation{Present: true, Owned: true, Exact: true, Detail: "FRP client process verified; peer authentication, proxy registration and payload not measured"}, s, nil
	}
	exact, detail := frpSocketReadiness(*s.reading.Sockets)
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
	return i.ensureWithProof(ctx, nil)
}
func (i frpNativeInstance) ensureWithProof(ctx context.Context, proof *InstanceObservation) error {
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
		if err := probeExclusiveBind(ctx, "tcp", i.controlEndpoint); err != nil {
			return NoEffect(fmt.Errorf("FRP control bind unavailable: %w", err))
		}
		if i.registrationEndpoint != "" {
			if err := probeExclusiveBind(ctx, "tcp", i.registrationEndpoint); err != nil {
				return NoEffect(fmt.Errorf("FRP registration listener unavailable: %w", err))
			}
		}
	}
	files, err := frpInstanceFiles(i.identity, i.config, i.refs, i.credentials, 0, i.certificates)
	if err != nil {
		return NoEffect(err)
	}
	// After publication begins, interruption is not a no-effect assertion.
	if err = publishNativeInstance(i.dir, 0, 0, i.service.EngineGID, files); err != nil {
		return err
	}
	// Publication is atomic and no-replace. Bind proof to this actual
	// directory/marker incarnation, not to the earlier absence check.
	var published string
	if proof != nil {
		published, _ = nativeActivationIdentity(i.dir)
	}
	// Check the just-published exact snapshot before invoking the service.
	o, s, err = i.inspect(ctx)
	if err != nil {
		return err
	}
	if !o.Present || !o.Owned || s.marker == nil || s.removing || !i.verifyStopped(s) {
		return ErrForeign
	}
	err = i.startOwned(ctx)
	if err == nil && proof != nil && published != "" {
		if current, observeErr := i.observeInstance(ctx); observeErr == nil && current.Owned && current.State == protocol.InstanceActive && current.Identity == published {
			*proof = current
		}
	}
	return err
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
	return i.removeWithSelection(ctx, nil)
}
func (i frpNativeInstance) removeWithSelection(ctx context.Context, selected *InstanceObservation) error {
	o, s, err := i.inspect(ctx)
	if err != nil {
		return NoEffect(err)
	}
	if selected != nil {
		current, e := i.observeInstance(ctx)
		if e != nil || current != *selected || !current.Owned {
			return NoEffect(errors.New("native FRP incarnation changed; inspect before removal"))
		}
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
	if selected != nil {
		current, e := nativeActivationIdentity(i.dir)
		if e != nil || current != selected.Identity {
			return errors.New("native FRP incarnation changed during removal; reconcile before mutation")
		}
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
