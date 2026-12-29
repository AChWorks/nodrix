package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/AChWorks/nodrix/internal/protocol"
)

type Backhaul struct {
	Binary, Digest, Root, Credentials, Certificates, Systemctl, Busctl, SS, Template, TemplateDigest string
	EngineUID, EngineGID                                                                             int
	ObserveInterval                                                                                  time.Duration
	Instances                                                                                        map[string]NativeArtifactSelection
	MigrationTargets                                                                                 []NativeArtifactSelection
}

// Resolve once at the public effect/readback boundary. Do not allow
// an instance-specific choice to change its state root or local authority.
func (b Backhaul) selected(v protocol.Resource) (Backhaul, error) {
	if s, ok := b.Instances[v.Instance]; ok {
		if err := s.validate(); err != nil {
			return b, err
		}
		b.Binary, b.Digest, b.Template, b.TemplateDigest = s.Binary, s.Digest, s.Template, s.TemplateDigest
	}
	b.Instances = nil
	return b, nil
}

func (b Backhaul) instance(v protocol.Resource) (string, string) {
	id := protocol.Digest([]byte(v.Key()))
	return filepath.Join(b.Root, id), templateInstance(b.Template, "nodrix-backhaul", id)
}
func renderBackhaul(v protocol.Resource, token, dir string) ([]byte, error) {
	if e := v.Validate(); e != nil {
		return nil, e
	}
	if v.Engine != "backhaul" {
		return nil, errors.New("not a Backhaul resource")
	}
	// Reject control bytes rather than quoting a potentially invalid TOML
	// secret. Credential strength is chosen by the operator/provisioner.
	if token == "" {
		return nil, errors.New("empty Backhaul credential")
	}
	for _, c := range token {
		if c < 33 || c > 126 {
			return nil, errors.New("unsupported credential characters")
		}
	}
	c := v.Backhaul
	var out strings.Builder
	fmt.Fprintf(&out, "[%s]\ntransport = %s\ntoken = %s\n", c.Role, strconv.Quote(c.Transport), strconv.Quote(token))
	if c.Native == nil {
		out.WriteString("skip_optz = true\nlog_level = \"info\"\n")
	} else {
		for _, option := range c.Native.Options.Entries(*c) {
			if !option.Present {
				continue
			}
			switch value := option.Value.(type) {
			case bool:
				fmt.Fprintf(&out, "%s = %t\n", option.Name, value)
			case int:
				fmt.Fprintf(&out, "%s = %d\n", option.Name, value)
			case uint16:
				fmt.Fprintf(&out, "%s = %d\n", option.Name, value)
			case string:
				quoted, _ := json.Marshal(value)
				fmt.Fprintf(&out, "%s = %s\n", option.Name, quoted)
			}
		}
	}
	if c.Role == "server" {
		fmt.Fprintf(&out, "bind_addr = %s\n", strconv.Quote(c.Tunnel))
		if c.TLS != nil {
			if !filepath.IsAbs(dir) {
				return nil, errors.New("absolute Backhaul instance path required for TLS material")
			}
			fmt.Fprintf(&out, "tls_cert = %s\ntls_key = %s\n", strconv.Quote(filepath.Join(dir, "tls.crt")), strconv.Quote(filepath.Join(dir, "tls.key")))
		}
		if p, _ := protocol.BackhaulProfile(c.Transport); p.AcceptUDP {
			fmt.Fprintf(&out, "accept_udp = %t\n", c.UDP)
		}
		if c.Native == nil {
			fmt.Fprintf(&out, "ports = [%s]\n", strconv.Quote(c.Entry+"="+c.Backend))
		} else {
			var mappings []string
			for _, m := range c.PortMappings() {
				for _, spec := range m.NativePortSpecs() {
					mappings = append(mappings, strconv.Quote(spec))
				}
			}
			fmt.Fprintf(&out, "ports = [%s]\n", strings.Join(mappings, ", "))
		}
	} else {
		fmt.Fprintf(&out, "remote_addr = %s\n", strconv.Quote(c.Tunnel))
	}
	if c.Native == nil {
		out.WriteString("pprof = false\nsniffer = false\nweb_port = 0\n")
	} else if c.HasUsageFile() {
		if !filepath.IsAbs(dir) {
			return nil, errors.New("absolute Backhaul instance path required for usage file")
		}
		quoted, _ := json.Marshal(filepath.Join(dir, backhaulUsageName))
		fmt.Fprintf(&out, "sniffer_log = %s\n", quoted)
	}
	return []byte(out.String()), nil
}
func (b Backhaul) nativeUnit() nativeUnit {
	return nativeUnit{Binary: b.Binary, Digest: b.Digest, Systemctl: b.Systemctl, Busctl: b.Busctl, Template: b.Template, TemplateDigest: b.TemplateDigest, ConfigName: "config.toml", EngineUID: b.EngineUID, EngineGID: b.EngineGID}
}

func (b Backhaul) control(ctx context.Context, args ...string) (string, error) {
	return b.nativeUnit().control(ctx, args...)
}

func (b Backhaul) verifyTemplate() error { return b.nativeUnit().verifyTemplate() }

func (b Backhaul) unit(ctx context.Context, unit, dir string) (map[string]string, error) {
	return b.nativeUnit().unit(ctx, unit, dir)
}
func (b Backhaul) files(v protocol.Resource, dir string) (bool, error) {
	m, err := readNativeInstance(b.identity(v), dir, 0, b.layout(v))
	// The exact root-owned marker binds the admitted public intent and
	// immutable native configuration bytes, including the embedded token.
	// Credential provisioning is not a continuing ownership dependency.
	return m != nil && err == nil, err
}
func (b Backhaul) pidOwns(pid int, dir string) error {
	return b.nativeUnit().pidOwns(pid, dir)
}

// The effect readback and the advisory runtime reader share the same
// inspection, including ownership checks and the native socket parser.
// Only effect readback is allowed to establish durable absence.
func inspectBackhaulListeners(raw string, v protocol.Resource, pid int) (bool, string) {
	_, ok, detail := readBackhaulListeners(raw, v, pid)
	return ok, detail
}

func (b Backhaul) listeners(ctx context.Context, v protocol.Resource, pid int) (*BackhaulListenerEvidence, bool, string, error) {
	if v.Backhaul.Role != protocol.BackhaulServer && len(v.Backhaul.DiagnosticBindings()) == 0 {
		return nil, true, "client process running; peer connection not measured", nil
	}
	out, e := exec.CommandContext(ctx, b.SS, "-H", "-lntup").Output()
	if e != nil {
		return nil, false, "", e
	}
	reading, ok, detail := readBackhaulListeners(string(out), v, pid)
	return &reading, ok, detail, nil
}

func (b Backhaul) Inspect(ctx context.Context, v protocol.Resource) (Observation, error) {
	selected, err := b.selected(v)
	if err != nil {
		return Observation{}, err
	}
	b = selected
	return b.inspect(ctx, v, syncDir)
}

func (b Backhaul) inspect(ctx context.Context, v protocol.Resource, syncDirectory func(string) error) (Observation, error) {
	if syncDirectory == nil {
		return Observation{}, errors.New("Backhaul effect readback requires absence durability verification")
	}
	o, _, err := b.readback(ctx, v, syncDirectory)
	return o, err
}

// ObserveBackhaulRuntime never uses the effect readback as an admission
// receipt. It does not fsync the absence boundary, start/stop processes,
// probe a peer, or read socket state from a different ownership check.
func (b Backhaul) ObserveBackhaulRuntime(ctx context.Context, v protocol.Resource) (BackhaulRuntimeReading, error) {
	selected, err := b.selected(v)
	if err != nil {
		return BackhaulRuntimeReading{}, err
	}
	b = selected
	if v.Engine != "backhaul" || v.Validate() != nil {
		return BackhaulRuntimeReading{}, errors.New("valid Backhaul resource required")
	}
	_, reading, err := b.readback(ctx, v, nil)
	if err == nil && reading.ConfigurationState == "verified" && v.Backhaul.HasUsageFile() {
		dir, _ := b.instance(v)
		usage := readBackhaulUsage(filepath.Join(dir, backhaulUsageName), 0, uint32(b.EngineGID))
		reading.Usage = &usage
	}
	// Peer acquisition is advisory only; failure must not erase local
	// readback or alter operation receipts. Reuse this exact process scope.
	if err == nil && reading.ConfigurationState == "verified" && reading.ProcessState == "verified" && reading.MainPID != nil && *reading.MainPID > 0 {
		peers := b.observePeers(ctx, v, *reading.MainPID)
		reading.Peers = &peers
	}
	if err != nil && ctx.Err() != nil && !errors.Is(err, ctx.Err()) {
		err = errors.Join(ctx.Err(), err)
	}
	return reading, err
}

// A nil syncDirectory is exclusively the advisory path. Its Observation
// is never returned to effect callers; visible absence is not durable absence.
func (b Backhaul) readback(ctx context.Context, v protocol.Resource, syncDirectory func(string) error) (Observation, BackhaulRuntimeReading, error) {
	dir, unit := b.instance(v)
	advisory := syncDirectory == nil
	return readBackhaulRuntime(ctx, v, dir, unit, b, advisory, func() error {
		if advisory {
			return checkBackhaulVisibleAbsence(dir, 0)
		}
		return confirmBackhaulAbsence(dir, 0, syncDirectory)
	})
}

// Native I/O is supplied by the existing adapter. The shared decision
// path can be tested independently of a privileged installed systemd
// instance, without substituting a second implementation or bypassing
// production ownership and durability checks.
type backhaulReadbackSource interface {
	unit(context.Context, string, string) (map[string]string, error)
	removal(protocol.Resource, string) (*backhaulRemoval, error)
	files(protocol.Resource, string) (bool, error)
	pidOwns(int, string) error
	listeners(context.Context, protocol.Resource, int) (*BackhaulListenerEvidence, bool, string, error)
}

func readBackhaulRuntime(ctx context.Context, v protocol.Resource, dir, unit string, source backhaulReadbackSource, advisory bool, checkAbsence func() error) (Observation, BackhaulRuntimeReading, error) {
	r := BackhaulRuntimeReading{
		Role: v.Backhaul.Role, ConfigurationState: "unknown", ProcessState: "unknown",
		Transport: v.Backhaul.EvidenceTransport(),
	}
	fail := func(stage string, err error) (Observation, BackhaulRuntimeReading, error) {
		r.Reason = stage
		return Observation{}, r, err
	}
	p, e := source.unit(ctx, unit, dir)
	if e != nil {
		return fail("unit_identity_unverified", e)
	}
	// Timestamp near the counter read. Attach only after ownership checks.
	var traffic *ServiceTraffic
	if advisory {
		traffic = readServiceTraffic(p)
	}
	r.UnitActiveState, r.UnitFileState = p["ActiveState"], p["UnitFileState"]
	// Retain the independently observed unit property without certifying
	// process ownership or changing removal-before-PID error precedence.
	pid, pidErr := strconv.Atoi(p["MainPID"])
	if pidErr == nil && pid >= 0 {
		r.MainPID = &pid
	}
	removing, e := source.removal(v, dir)
	if e != nil {
		return fail("removal_state_unverified", e)
	}
	if pidErr != nil {
		return fail("main_pid_unavailable", pidErr)
	}
	if pid == 0 {
		r.ProcessState = "no_main_pid"
	}
	verifyProcess := func() error {
		if pid > 0 {
			if e := source.pidOwns(pid, dir); e != nil {
				return e
			}
			r.ProcessState = "verified"
		}
		return nil
	}
	if removing != nil {
		r.ConfigurationState = "removing"
		if e = verifyProcess(); e != nil {
			return fail("process_identity_unverified", e)
		}
		return Observation{Present: true, Owned: true, Detail: "owned Backhaul removal incomplete; explicit remove required"}, r, nil
	}
	exists, e := source.files(v, dir)
	if e != nil {
		return fail("configuration_unverified", e)
	}
	if !exists {
		r.ConfigurationState = "absent"
		if !nativeUnitStopped(p) {
			return Observation{Present: true, Detail: "unit exists without owned configuration"}, r, nil
		}
		if e = checkAbsence(); e != nil {
			r.ConfigurationState = "unknown"
			return fail("configuration_absence_unverified", e)
		}
		if advisory {
			return Observation{}, r, nil
		}
		return Observation{Exact: true, Detail: "Backhaul configuration and removal proof durably absent; no active/enabled instance"}, r, nil
	}
	r.ConfigurationState = "verified"
	if e = verifyProcess(); e != nil {
		return fail("process_identity_unverified", e)
	}
	if advisory && r.ProcessState == "verified" {
		r.ServiceTraffic = traffic
	}
	ready := p["ActiveState"] == "active" && p["UnitFileState"] == "enabled" && pid > 0
	if !ready {
		// A locally verified process can have sockets even if its unit is
		// disabled or transitioning. Observe them only in the advisory path;
		// preserve the old effect readback predicate and reason.
		if advisory && pid > 0 {
			r.Listeners, _, _, e = source.listeners(ctx, v, pid)
			if e != nil {
				return fail("listener_inventory_unavailable", e)
			}
		}
		return Observation{Present: true, Owned: true, Detail: "owned configuration verified; service not active/enabled"}, r, nil
	}
	// Client diagnostics are advisory; their optional inventory must not
	// become a new client activation prerequisite.
	if !advisory && v.Backhaul.Role == protocol.BackhaulClient && len(v.Backhaul.DiagnosticBindings()) > 0 {
		return Observation{Present: true, Exact: true, Owned: true, Detail: "client process running; peer connection not measured"}, r, nil
	}
	var ok bool
	var detail string
	r.Listeners, ok, detail, e = source.listeners(ctx, v, pid)
	if e != nil {
		return fail("listener_inventory_unavailable", e)
	}
	return Observation{Present: true, Exact: ok, Owned: true, Detail: detail}, r, nil
}
func backhaulBindClaim(bind protocol.BackhaulBinding) string {
	if bind.EndPort == 0 {
		return bindClaim(bind.Network, bind.Endpoint)
	}
	return bindRangeClaim(bind.Network, bind.Endpoint, bind.EndPort)
}

func (b Backhaul) Claims(v protocol.Resource) []string {
	if v.Backhaul == nil {
		return nil
	}
	var out []string
	for _, bind := range v.Backhaul.Bindings() {
		out = append(out, backhaulBindClaim(bind))
	}
	return out
}

func (b Backhaul) preflight(ctx context.Context, v protocol.Resource) error {
	// Check only selected local claims, never peer/payload health.
	// Walk ranges sequentially and honor the operation cancellation:
	// do not hold every socket or impose an artificial range limit.
	for _, bind := range v.Backhaul.Bindings() {
		a, err := protocol.ParseBindEndpoint(bind.Endpoint)
		if err != nil {
			return err
		}
		host, _, err := net.SplitHostPort(bind.Endpoint)
		if err != nil {
			return err
		}
		end := bind.EndPort
		if end == 0 {
			end = a.Port()
		}
		for port := int(a.Port()); port <= int(end); port++ {
			endpoint := net.JoinHostPort(host, strconv.Itoa(port))
			if err := probeExclusiveBind(ctx, bind.Network, endpoint); err != nil {
				return fmt.Errorf("required %s bind unavailable: %w", bind.Network, err)
			}
		}
	}
	return nil
}
func (b Backhaul) publish(v protocol.Resource, dir string) error {
	files, err := backhaulInstanceFiles(b.identity(v), v, b.Credentials, dir, 0, b.Certificates)
	if err != nil {
		return NoEffect(err)
	}
	return publishNativeInstance(dir, 0, 0, b.EngineGID, files, b.layout(v).Mutable...)
}
func (b Backhaul) Ensure(ctx context.Context, v protocol.Resource) error {
	return b.ensureWithProof(ctx, v, nil)
}
func (b Backhaul) EnsureCreated(ctx context.Context, v protocol.Resource) (proof InstanceObservation, err error) {
	err = b.ensureWithProof(ctx, v, &proof)
	return
}
func (b Backhaul) ensureWithProof(ctx context.Context, v protocol.Resource, proof *InstanceObservation) error {
	selected, err := b.selected(v)
	if err != nil {
		return NoEffect(err)
	}
	b = selected
	if b.ObserveInterval <= 0 {
		return NoEffect(errors.New("positive observation interval required"))
	}
	dir, unit := b.instance(v)
	removing, e := b.removal(v, dir)
	if e != nil {
		return NoEffect(e)
	}
	if removing != nil {
		return NoEffect(errors.New("finish owned Backhaul removal before ensure"))
	}
	o, e := b.Inspect(ctx, v)
	if e != nil {
		return NoEffect(e)
	}
	var published string
	if o.Present {
		if o.Exact {
			return nil
		}
		if !o.Owned {
			return NoEffect(ErrForeign)
		}
	} else {
		if e = b.preflight(ctx, v); e != nil {
			return NoEffect(e)
		}
		if e = b.publish(v, dir); e != nil {
			return e
		}
		if proof != nil {
			published, _ = nativeActivationIdentity(dir)
		}
	}
	e = b.startOwned(ctx, v, unit)
	if e == nil && proof != nil && published != "" {
		if current, observeErr := b.ObserveInstance(ctx, v); observeErr == nil && current.Owned && current.State == protocol.InstanceActive && current.Identity == published {
			*proof = current
		}
	}
	return e
}

// Repair starts only the exact existing owned configuration when its unit
// is actually stopped. An already exact service needs no native effect;
// absent or changed configuration, active-but-partial service, listeners
// and transitional state require their own diagnosis. Never publish files.
func (b Backhaul) Repair(ctx context.Context, v protocol.Resource) error {
	selected, err := b.selected(v)
	if err != nil {
		return NoEffect(err)
	}
	b = selected
	if v.Validate() != nil || v.Backhaul == nil || b.ObserveInterval <= 0 {
		return NoEffect(errors.New("valid Backhaul intent and positive observation interval required"))
	}
	o, r, err := b.readback(ctx, v, syncDir)
	if err != nil {
		return NoEffect(err)
	}
	if err = backhaulRepairCondition(o, r); err != nil {
		return NoEffect(err)
	}
	if o.Exact {
		return nil
	}
	_, unit := b.instance(v)
	return b.startOwned(ctx, v, unit)
}

func backhaulRepairCondition(o Observation, r BackhaulRuntimeReading) error {
	if !o.Present || !o.Owned || r.ConfigurationState != "verified" {
		return errors.New("repair requires existing exact owned Backhaul configuration")
	}
	if o.Exact {
		return nil
	}
	if (r.UnitActiveState != "inactive" && r.UnitActiveState != "failed") ||
		r.MainPID == nil || *r.MainPID != 0 || r.ProcessState != "no_main_pid" {
		return errors.New("Backhaul is not in a qualified stopped state; inspect current process and listeners")
	}
	return nil
}

func (b Backhaul) startOwned(ctx context.Context, v protocol.Resource, unit string) error {
	if v.Backhaul.HasUsageFile() {
		dir, _ := b.instance(v)
		path := filepath.Join(dir, backhaulUsageName)
		_, err := os.Lstat(path)
		if errors.Is(err, os.ErrNotExist) {
			// Restore only a missing mutable file of the exact owned
			// stopped instance. Never overwrite existing usage data.
			owned, e := b.files(v, dir)
			if e != nil || !owned {
				return NoEffect(errors.Join(ErrForeign, e))
			}
			props, e := b.unit(ctx, unit, dir)
			if e != nil {
				return NoEffect(e)
			}
			if props["MainPID"] == "0" && (props["ActiveState"] == "inactive" || props["ActiveState"] == "failed") {
				if e = writeNativeFile(path, []byte("[]"), 0660, 0, b.EngineGID); e != nil {
					return e
				}
				if e = syncDir(dir); e != nil {
					return e
				}
			}
		} else if err != nil {
			return NoEffect(err)
		}
	}
	return b.nativeUnit().start(ctx, unit, b.ObserveInterval, func(ctx context.Context) (Observation, error) { return b.Inspect(ctx, v) })
}
func (b Backhaul) Remove(ctx context.Context, v protocol.Resource) error {
	selected, err := b.selected(v)
	if err != nil {
		return NoEffect(err)
	}
	b = selected
	return b.remove(ctx, v, os.Remove, syncDir)
}

func (b Backhaul) RemoveCreated(ctx context.Context, v protocol.Resource, proof InstanceObservation) error {
	if proof.State != protocol.InstanceActive {
		return NoEffect(ErrForeign)
	}
	return b.RemoveInstance(ctx, v, proof)
}
func (b Backhaul) RemoveInstance(ctx context.Context, v protocol.Resource, proof InstanceObservation) error {
	selected, err := b.selected(v)
	if err != nil {
		return NoEffect(err)
	}
	return selected.removeWithSelection(ctx, v, os.Remove, syncDir, &proof)
}
func (b Backhaul) remove(ctx context.Context, v protocol.Resource, remove, syncDirectory func(string) error) error {
	return b.removeWithSelection(ctx, v, remove, syncDirectory, nil)
}
func (b Backhaul) removeWithSelection(ctx context.Context, v protocol.Resource, remove, syncDirectory func(string) error, selected *InstanceObservation) error {
	dir, unit := b.instance(v)
	o, e := b.inspect(ctx, v, syncDirectory)
	if e != nil {
		return NoEffect(e)
	}
	if selected != nil {
		current, err := b.ObserveInstance(ctx, v)
		if err != nil || current != *selected || !current.Owned {
			return NoEffect(errors.New("native Backhaul incarnation changed; inspect before removal"))
		}
	}
	if !o.Present {
		return nil
	}
	if !o.Exact && !o.Owned {
		return NoEffect(ErrForeign)
	}
	if e = b.nativeUnit().stop(ctx, unit, dir); e != nil {
		return e
	}
	if selected != nil {
		current, err := nativeActivationIdentity(dir)
		if err != nil || current != selected.Identity {
			return errors.New("native Backhaul incarnation changed during removal; reconcile before mutation")
		}
	}
	removing, e := b.removal(v, dir)
	if e != nil {
		return e
	}
	if removing == nil {
		m, e := readNativeInstance(b.identity(v), dir, 0, b.layout(v))
		if e != nil {
			return e
		}
		if m == nil {
			return ErrForeign
		}
		mark, e := json.Marshal(m)
		if e != nil {
			return e
		}
		if e = beginNativeRemoval(dir, mark, 0, b.layout(v)); e != nil {
			return e
		}
	}
	return finishNativeRemoval(b.identity(v), dir, 0, b.layout(v), remove, syncDirectory)
}
