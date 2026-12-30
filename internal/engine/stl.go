package engine

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os/exec"
	"strings"

	"github.com/AChWorks/nodrix/internal/protocol"
)

type STL struct {
	Binary, IP, Digest string
	// Reuse the Agent-owned certificate store; never accept remote paths.
	Certificates string `json:"-"`
	// Narrow read-only seam for deterministic route attachment tests.
	routeReads *stlRouteReadback
}
type stlLink struct {
	ID, Backend, Encapsulation string
	ProviderIdentity           stlProviderIdentity `json:"provider_identity,omitempty"`
	LocalActivationSupported   *bool               `json:"local_activation_supported,omitempty"`
	Disposition                string              `json:"disposition,omitempty"`
	SupersededBy               string              `json:"superseded_by,omitempty"`
	DesiredLifecycle           string              `json:"desired_lifecycle,omitempty"`
	ThroughputRevision         string              `json:"throughput_revision,omitempty"`
	ThroughputInterface        string              `json:"throughput_interface,omitempty"`
	Local                      string              `json:"local_address"`
	Peer                       string              `json:"peer_address"`
}
type stlResult struct {
	WSS                    *stlWSSStatus          `json:"wss_state,omitempty"`
	QUIC                   *stlQUICStatus         `json:"quic_state,omitempty"`
	MASQUE                 *stlMASQUEStatus       `json:"masque_state,omitempty"`
	MASQUEMTU              *stlMASQUEMTUStatus    `json:"masque_mtu,omitempty"`
	Spoof                  *stlSpoofStatus        `json:"spoof_state,omitempty"`
	LocalActivation        *stlLocalActivation    `json:"local_activation,omitempty"`
	TXQueue                *stlTXQueueObservation `json:"tx_queue,omitempty"`
	SavedConsistency       string                 `json:"saved_observation_consistency,omitempty"`
	WireGuard              stlWireGuardStatus     `json:"wireguard_state"`
	IPsec                  *stlIPsecStatus        `json:"ipsec_state,omitempty"`
	MachineDecoded         bool                   `json:"-"`
	Outcome                string                 `json:"outcome"`
	ReconciliationRequired bool                   `json:"reconciliation_required"`
	PartialResult          json.RawMessage        `json:"partial_result"`
	ReportSHA256           string                 `json:"-"`
	Backend                string                 `json:"backend"`
	DiagnosticState        json.RawMessage        `json:"state"`
	MTUDiagnosis           json.RawMessage        `json:"mtu"`
	QualityDiagnosis       json.RawMessage        `json:"quality"`
	Schema                 int                    `json:"schema_version"`
	Links                  []stlLink              `json:"links"`
	Link                   stlLink                `json:"link"`
	Connectivity           string                 `json:"connectivity,omitempty"`
	Verified               bool                   `json:"interface_verified"`
	Changed                bool                   `json:"changed"`
	Removed                bool                   `json:"removed"`
	ID                     string                 `json:"link_id"`
	Operation              string                 `json:"operation"`
	// STL status supplies native identity, not trustworthy counter availability.
	// Legacy producers can serialize missing kernel counters as zeros.
	Gre   stlNativeStatus `json:"gre_state"`
	IPIP  stlNativeStatus `json:"ipip_state"`
	L2TP  stlNativeStatus `json:"l2tpv3_state"`
	Error struct {
		Operation string                `json:"operation"`
		Code      string                `json:"code"`
		Reason    string                `json:"reason_code"`
		ObjectID  string                `json:"object_id"`
		Evidence  *stlOperationEvidence `json:"evidence"`
	} `json:"error"`
}

func (s STL) call(ctx context.Context, input []byte, args ...string) (stlResult, error) {
	var r stlResult
	if e := verifyBinary(ctx, s.Binary, s.Digest); e != nil {
		return r, e
	}
	if err := ctx.Err(); err != nil {
		return r, err
	}
	cmd := exec.CommandContext(ctx, s.Binary, append(args, "--json")...)
	cmd.Stdin = bytes.NewReader(input)
	out, e := cmd.Output()
	decode := json.Unmarshal(out, &r)
	r.MachineDecoded = decode == nil
	r.ReportSHA256 = protocol.Digest(out)
	if e != nil {
		// STL promises redacted machine error fields. Keep stage/code; don't
		// include raw stderr or arbitrary receiver handoff/credential content.
		if decode == nil && r.Schema == 1 && r.Error.Code != "" {
			return r, fmt.Errorf("STL %s: %s / %s", strings.Join(args[:2], " "), r.Error.Code, r.Error.Reason)
		}
		return r, fmt.Errorf("STL %s: %w", args[0], e)
	}
	if decode != nil || r.Schema != 1 {
		return r, errors.New("unsupported STL machine response")
	}
	return r, nil
}

type kernelLink struct {
	Name      string          `json:"ifname"`
	Alias     string          `json:"ifalias"`
	Index     json.RawMessage `json:"ifindex"`
	MTU       json.RawMessage `json:"mtu"`
	TXQueue   *uint32         `json:"txqlen"`
	Stats64   json.RawMessage `json:"stats64"`
	Flags     json.RawMessage `json:"flags"`
	OperState json.RawMessage `json:"operstate"`
	Info      struct {
		Kind string `json:"info_kind"`
		Data struct {
			Local  string                     `json:"local"`
			Remote string                     `json:"remote"`
			IKey   string                     `json:"ikey"`
			OKey   string                     `json:"okey"`
			Encap  *kernelTunnelEncapsulation `json:"encap"`
		} `json:"info_data"`
	} `json:"linkinfo"`
}

func readKernelLinks(ctx context.Context, run func(context.Context, ...string) ([]byte, error), withStats bool) ([]kernelLink, error) {
	read := func(args ...string) ([]kernelLink, error) {
		out, e := run(ctx, args...)
		if e != nil {
			return nil, e
		}
		var rows []kernelLink
		e = json.Unmarshal(out, &rows)
		return rows, e
	}
	if withStats {
		// Extend the existing native identity inventory, not a second
		// counter collector. Optional metrics must not block ordinary
		// inspection when the installed ip cannot supply statistics.
		rows, e := read("-j", "-d", "-s", "link", "show")
		if e == nil {
			return rows, nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
	}
	return read("-j", "-d", "link", "show")
}

func (s STL) kernel(ctx context.Context, withStats bool) ([]kernelLink, error) {
	return readKernelLinks(ctx, func(ctx context.Context, args ...string) ([]byte, error) {
		return exec.CommandContext(ctx, s.IP, args...).Output()
	}, withStats)
}
func (s STL) Inspect(ctx context.Context, v protocol.Resource) (Observation, error) {
	if v.Engine != "stl" || v.Validate() != nil {
		return Observation{}, errors.New("valid native STL resource required")
	}
	i, err := s.savedIntent(ctx, v.Instance)
	if err == nil {
		return s.inspectProviderIntent(ctx, v, i, nil)
	}
	// Legacy compatibility only for the previously implemented ordinary
	// GRE/IPIP/FOU shape. Unknown modern results are never downgraded.
	if !errors.Is(err, errSTLIntentUnavailable) || !legacySTLResource(v) {
		return Observation{}, err
	}
	return s.inspectLegacySTL(ctx, v)
}

func (s STL) inspectLegacySTL(ctx context.Context, v protocol.Resource) (Observation, error) {
	list, e := s.call(ctx, nil, "link", "list")
	if e != nil {
		return Observation{}, e
	}
	found := false
	for _, x := range list.Links {
		if x.ID == v.Instance {
			found = true
			break
		}
	}
	rows, e := s.kernel(ctx, true)
	if e != nil {
		return Observation{}, e
	}
	k, e := selectedSTLKernel(rows, v.Instance)
	if e != nil {
		return Observation{}, e
	}
	if !found {
		if k != nil {
			return Observation{Present: true, Detail: "unclaimed live STL kernel resource"}, nil
		}
		return Observation{Exact: true, Detail: "STL state and owned kernel alias absent"}, nil
	}
	status, e := s.call(ctx, nil, "link", "status", v.Instance)
	if e != nil {
		return Observation{}, e
	}
	return legacySTLObservation(ctx, status, k, v, s.Digest, s.ip)
}

func legacySTLObservation(ctx context.Context, status stlResult, k *kernelLink, v protocol.Resource, digest string, runIP func(context.Context, ...string) ([]byte, error)) (Observation, error) {
	o := nativeLinkObservation(status, k, v, digest)
	// Old status verifies the interface, not the FOU receive tuple. Keep
	// the existing historical check; the modern provider owns its own
	// native verification and never reaches this fallback.
	if v.Link.Backend == protocol.STLModeGREFou && o.Exact {
		present, conflict, err := verifyFOUReceiver(ctx, runIP, v.Link.UnderlayLocal, v.Link.UnderlayPeer, v.Link.UDPPort)
		if err != nil {
			return Observation{}, err
		}
		if !present || conflict {
			o.Exact, o.PassiveLink, o.ThroughputRevision = false, nil, ""
			o.Owned = !conflict
			o.Detail = "STL GRE/FOU interface verified, receive mapping absent or differs"
		}
	}
	return o, nil
}

// Historical providers lack saved intent. Retain the minimum legacy
// public resource match; modern modes never use this path.
func nativeLinkObservation(status stlResult, k *kernelLink, v protocol.Resource, digest string) Observation {
	l := v.Link
	backend, encapsulation := l.STLNativeMode()
	exact := k != nil && status.Verified && status.Link.ID == v.Instance && status.Link.Backend == backend && status.Link.Encapsulation == encapsulation && status.Link.Local == l.Local && status.Link.Peer == l.Peer
	if exact {
		d := k.Info.Data
		exact = k.Info.Kind == backend && d.Local == l.UnderlayLocal && d.Remote == l.UnderlayPeer
		if encapsulation == "fou" {
			// Match the public interface configuration. The legacy caller
			// also verifies the FOU receiver; metrics remain optional.
			exact = exact && exactUDPEncapsulation(d.Encap, encapsulation, l.UDPPort)
		} else {
			exact = exact && encapsulation == "native" && d.Encap == nil
		}
		if backend == "gre" {
			if l.Key == nil {
				exact = exact && d.IKey == "" && d.OKey == ""
			} else {
				var a [4]byte
				binary.BigEndian.PutUint32(a[:], *l.Key)
				key := netip.AddrFrom4(a).String()
				exact = exact && d.IKey == key && d.OKey == key
			}
		}
	}
	o := Observation{Present: true, Exact: exact, Owned: exact, Detail: "STL native local state inspected; peer traffic not measured"}
	if exact {
		o.PassiveLink = passiveNativeLink(status, *k, digest)
		if o.PassiveLink != nil && status.Link.ThroughputInterface == o.PassiveLink.Interface && protocol.ValidSTLThroughputRevision(status.Link.ThroughputRevision) {
			o.ThroughputRevision = status.Link.ThroughputRevision
		}
	}
	return o
}
func (s STL) Ensure(ctx context.Context, v protocol.Resource) error {
	return s.EnsureSelected(ctx, v, nil)
}

// EnsureSelected uses an explicitly selected optional provider guard.
// Existing Adapter.Ensure remains compatible with legacy producers.
func (s STL) EnsureSelected(ctx context.Context, v protocol.Resource, p *STLSavedPrecondition) error {
	return s.ensureWithProof(ctx, v, p, nil)
}
func (s STL) EnsureCreated(ctx context.Context, v protocol.Resource) (proof InstanceObservation, err error) {
	err = s.ensureWithProof(ctx, v, nil, &proof)
	return
}
func (s STL) ensureWithProof(ctx context.Context, v protocol.Resource, p *STLSavedPrecondition, proof *InstanceObservation) error {
	selected, err := s.selectMutation(ctx, v, p)
	if err != nil {
		return NoEffect(err)
	}
	if !selected.legacy && !selected.absent {
		// Repair existing public intent without reconstructing native
		// omitted defaults or protected material.
		return s.runSelectedRepair(ctx, v, selected.guard)
	}
	if v.Link.IsProtectedSTL() {
		return NoEffect(errors.New("use the original native protected create/import/resume operation"))
	}
	if !selected.legacy && v.Link.UsesPlainNativeConfig() {
		if err := s.plainCapability(ctx, *v.Link); err != nil {
			return NoEffect(err)
		}
	}
	raw, err := marshalPlainSTLEnsure(v)
	if err != nil {
		return NoEffect(err)
	}
	r, err := s.callSelected(ctx, raw, v.Instance, "ensure", selected.guard, "link", "ensure", "--stdin")
	if err != nil {
		return err
	}
	if r.ID != v.Instance || r.Operation != "link_ensure" || r.Removed || !stlStatusOK(r) {
		return errors.New("unexpected STL ensure receipt")
	}
	// A native conditional expected-absent creation plus returned
	// incarnation is the proof. Legacy or incomplete producer receipts
	// remain ordinary successful Ensure results without cleanup authority.
	if proof != nil && selected.absent && selected.guard != nil && selected.guard.ExpectedAbsent &&
		r.Changed && r.Link.ProviderIdentity != (stlProviderIdentity{}) && r.Link.ProviderIdentity.valid() {
		if current, guard, observeErr := s.observeInstance(ctx, v); observeErr == nil && guard != nil &&
			current.State == protocol.InstanceActive && current.Owned &&
			guard.ExpectedIncarnation == r.Link.ProviderIdentity.Incarnation && guard.ExpectedRevision == r.Link.ProviderIdentity.Revision {
			*proof = current
		}
	}
	return nil
}

// Ordinary native public spec encoding must never accidentally encode a
// protected WireGuard link as an uncredentialed Ensure request.
func marshalPlainSTLEnsure(v protocol.Resource) ([]byte, error) {
	if v.Link == nil || v.Link.IsProtectedSTL() {
		return nil, errors.New("plain STL Ensure requires a non-protected link")
	}
	l := v.Link
	if l.Native != nil && l.Native.TXQueue != nil {
		return nil, errors.New("TX queue belongs to selected native tuning, not Ensure codec")
	}
	backend, encapsulation := l.STLNativeMode()
	link := map[string]any{"id": v.Instance, "backend": backend, "encapsulation": encapsulation,
		"underlay": map[string]string{"local": l.UnderlayLocal, "peer": l.UnderlayPeer}, "addresses": map[string]string{"local": l.Local, "peer": l.Peer}}
	if backend == "gre" {
		gre := map[string]any{}
		if l.Key != nil {
			gre["key_enabled"], gre["key"] = true, *l.Key
		}
		if encapsulation == "fou" || encapsulation == "gue" {
			gre["udp_port"] = l.UDPPort
		}
		if l.Native != nil && l.Native.GRE != nil {
			g := l.Native.GRE
			gre["ttl"], gre["tos"], gre["disable_pmtud"], gre["checksum"], gre["sequence"] = g.TTL, g.TOS, g.DisablePMTUD, g.Checksum, g.Sequence
		}
		if len(gre) != 0 {
			link["gre"] = gre
		}
	}
	if l.Native != nil && l.Native.MTU != nil {
		link["mtu"] = l.Native.MTU
	}
	if backend == "ipip" && l.UDPPort != 0 {
		link["ipip"] = map[string]uint16{"udp_port": l.UDPPort}
	}
	return json.Marshal(map[string]any{"schema_version": l.PlainEnsureSchema(), "link": link})
}

// preflightRoutes refuses a link deletion which would implicitly delete an
// explicitly installed route outside the link's ordinary kernel address routes.
// The Journal separately fences managed and unresolved route dependencies.
func preflightRoutes(raw []byte) error {
	return preflightSTLRoutes(raw, protocol.Resource{}, "")
}

func preflightSTLRoutes(raw []byte, v protocol.Resource, name string) error {
	var rows []json.RawMessage
	if err := json.Unmarshal(raw, &rows); err != nil || rows == nil {
		return errors.New("unreadable STL dependent route inventory")
	}
	for _, item := range rows {
		var row routeRow
		if err := json.Unmarshal(item, &row); err != nil {
			return errors.New("unreadable STL dependent route inventory")
		}
		if row.Protocol == "2" && row.Dst != "" || nativeTUNPeerRoute(item, row, v, name) {
			continue
		}
		return fmt.Errorf("STL link still has non-kernel or unknown route %q; reconcile dependent routes before removal", row.Dst)
	}
	return nil
}

// MASQUE and Spoof install a direct peer /32 route (ip route add, protocol
// boot), unlike an address-derived kernel route. Preserve the dependency
// preflight for every other route, including different tables or metrics.
// The selected native remove still owns the actual effect and its guards.
func nativeTUNPeerRoute(raw json.RawMessage, row routeRow, v protocol.Resource, name string) bool {
	if v.Link == nil || (v.Link.Backend != protocol.STLModeMASQUE && v.Link.Backend != protocol.STLModeSpoof) || v.Link.Carrier == nil ||
		name == "" || name != v.Link.Carrier.Interface ||
		row.Protocol != "3" || row.Type != "1" ||
		row.Scope != "253" || row.Metric != 0 {
		return false
	}
	dst, ok := hostDestination(row.Dst)
	peer, pe := netip.ParsePrefix(v.Link.Peer)
	local, le := netip.ParsePrefix(v.Link.Local)
	if !ok || pe != nil || le != nil || dst != peer.Addr() || row.Source != local.Addr().String() {
		return false
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil || !directRouteShape(fields, row.Flags, true) {
		return false
	}
	// iproute2 omits the output device in a device-filtered dump.
	// The caller selected this exact interface with "dev name"; if the
	// field is present it must still agree, never accept a conflicting
	// or explicit null/empty device identity.
	if _, present := fields["dev"]; present && row.Dev != name {
		return false
	}
	table := string(fields["table"])
	return (table == "" || table == `"254"` || table == "254") && string(fields["metric"]) != "null"
}

func (s STL) Remove(ctx context.Context, v protocol.Resource) error {
	return s.RemoveSelected(ctx, v, nil)
}
func (s STL) RemoveCreated(ctx context.Context, v protocol.Resource, selected InstanceObservation) error {
	if selected.State != protocol.InstanceActive {
		return NoEffect(ErrForeign)
	}
	return s.RemoveInstance(ctx, v, selected)
}
func (s STL) RemoveInstance(ctx context.Context, v protocol.Resource, selected InstanceObservation) error {
	current, guard, err := s.observeInstance(ctx, v)
	if err != nil || guard == nil || current != selected || !current.Owned {
		return NoEffect(errors.New("native STL incarnation changed; inspect before removal"))
	}
	return s.RemoveSelected(ctx, v, guard)
}

// RemoveSelected retains all existing local route/dependency preflight.
func (s STL) RemoveSelected(ctx context.Context, v protocol.Resource, p *STLSavedPrecondition) error {
	selected, err := s.selectMutation(ctx, v, p)
	if err != nil {
		return NoEffect(err)
	}
	if selected.absent {
		o, err := s.observeSavedAbsent(ctx, v)
		if err == nil && o.Exact && !o.Present {
			return nil
		}
		return NoEffect(errors.Join(ErrForeign, err))
	}
	p = selected.guard
	links, e := s.kernel(ctx, false)
	if e != nil {
		return NoEffect(e)
	}
	name := ""
	k, err := selectedResourceKernel(links, v.Instance, selectedCarrierInterface(v))
	if err != nil {
		return NoEffect(err)
	}
	if k != nil {
		if k.Name == "" {
			return NoEffect(errors.New("ambiguous STL kernel identity before removal"))
		}
		name = k.Name
	}
	if name != "" {
		for _, family := range []string{"-4", "-6"} {
			raw, err := exec.CommandContext(ctx, s.IP, "-j", "-d", "-N", family, "route", "show", "table", "all", "dev", name).Output()
			if err != nil {
				return NoEffect(fmt.Errorf("inspect STL dependent %s routes: %w", family, err))
			}
			if err = preflightSTLRoutes(raw, v, name); err != nil {
				return NoEffect(err)
			}
		}
	}
	r, e := s.callSelected(ctx, nil, v.Instance, "remove", p, "link", "remove", v.Instance, "--confirm", v.Instance)
	if e != nil {
		return e
	}
	if r.ID != v.Instance || r.Operation != "link_remove" || !r.Removed || !stlStatusOK(r) {
		return errors.New("unexpected STL removal receipt")
	}
	return nil
}

// STL owns its own native kernel claims; its canonical locked engine
// rejects overlapping address/interface/backend resources.
func (s STL) Claims(v protocol.Resource) []string {
	if v.Link != nil && v.Link.IsCarrier() {
		if v.Validate() != nil {
			return nil
		}
		return carrierClaims(v.Link)
	}
	if v.Link != nil && v.Link.Backend == protocol.STLModeWireGuard && v.Link.WireGuard != nil {
		// Native WireGuard listens on a UDP port, not a socket bound to
		// the selected underlay address. Reflect its actual wildcard
		// claim; STL separately owns native resource admission.
		if port := v.Link.WireGuard.ListenPort; port != 0 {
			return []string{bindClaim("udp", netip.AddrPortFrom(netip.IPv4Unspecified(), port).String())}
		}
	}
	if v.Link != nil {
		port := v.Link.EffectiveUDPPort(v.Instance)
		if local, err := netip.ParseAddr(v.Link.UnderlayLocal); err == nil && local.Is4() && port != 0 {
			return []string{bindClaim("udp", netip.AddrPortFrom(local, port).String())}
		}
	}
	return nil
}

func (s STL) ip(ctx context.Context, args ...string) ([]byte, error) {
	return nativeIP(ctx, s.IP, args...)
}

// ResolveRouteAttachment verifies the provider-selected local attachment
// for NODRIX-owned route effects; it is not a tunnel diagnostic.
func (s STL) ResolveRouteAttachment(ctx context.Context, id string) (string, error) {
	return s.ResolveRouteDestination(ctx, id, "")
}

func (s STL) ResolveRouteDestination(ctx context.Context, id, destination string) (string, error) {
	if !protocol.ValidSTLLinkID(id) {
		return "", errors.New("invalid STL attachment identity")
	}
	status, err := s.routeReadback().status(ctx, id)
	if err != nil {
		return "", err
	}
	if status.Link.Backend == "wireguard" && status.Link.Encapsulation == "udp" {
		return s.resolveWireGuardAttachment(ctx, id, destination, status)
	}
	b, e := status.Link.Backend, status.Link.Encapsulation
	if (protocol.Link{Backend: b}).IsCarrier() {
		return s.resolveCarrierAttachment(ctx, id, destination, status)
	}
	if b == "ipsec" && ipsecMode(e) != "" {
		return s.resolveIPsecAttachment(ctx, id, destination, status)
	}
	return s.resolvePlainRouteAttachment(ctx, id, status)
}
