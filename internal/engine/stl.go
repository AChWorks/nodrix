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
	"strconv"
	"strings"

	"github.com/AChWorks/nodrix/internal/protocol"
)

type STL struct{ Binary, IP, Digest string }
type stlLink struct {
	ID, Backend, Encapsulation string
	ProviderIdentity           stlProviderIdentity `json:"provider_identity,omitempty"`
	DesiredLifecycle           string              `json:"desired_lifecycle,omitempty"`
	ThroughputRevision         string              `json:"throughput_revision,omitempty"`
	ThroughputInterface        string              `json:"throughput_interface,omitempty"`
	Local                      string              `json:"local_address"`
	Peer                       string              `json:"peer_address"`
}
type stlResult struct {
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
		Code     string                `json:"code"`
		Reason   string                `json:"reason_code"`
		ObjectID string                `json:"object_id"`
		Evidence *stlOperationEvidence `json:"evidence"`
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
	LinkType  string          `json:"link_type"`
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
			XFRMID json.RawMessage            `json:"if_id"`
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
	if v.Link.IsIPsec() {
		return s.inspectIPsec(ctx, v)
	}
	if v.Link.Backend == protocol.STLModeWireGuard {
		return s.inspectWireGuard(ctx, v)
	}
	if v.Link.UsesPlainNativeConfig() {
		return s.inspectPlain(ctx, v)
	}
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
	o := nativeLinkObservation(status, k, v, s.Digest)
	if o.Exact {
		return s.verifyPlainReceiver(ctx, v, o)
	}
	return o, nil
}

// Keep the existing effect identity predicates independent of optional
// telemetry. Both the receipt and passive evidence use this same readback.
func nativeLinkObservation(status stlResult, k *kernelLink, v protocol.Resource, digest string) Observation {
	l := v.Link
	backend, encapsulation := l.STLNativeMode()
	exact := k != nil && status.Verified && status.Link.ID == v.Instance && status.Link.Backend == backend && status.Link.Encapsulation == encapsulation && status.Link.Local == l.Local && status.Link.Peer == l.Peer
	if exact {
		d := k.Info.Data
		if backend == "l2tpv3" {
			// Provider status independently verifies its derived native
			// tunnel/session/neighbor; match the owned live interface.
			exact = passiveNativeLink(status, *k, digest) != nil
		} else {
			exact = k.Info.Kind == backend && d.Local == l.UnderlayLocal && d.Remote == l.UnderlayPeer
			if encapsulation == "fou" || encapsulation == "gue" {
				exact = exact && exactUDPEncapsulation(d.Encap, encapsulation, l.EffectiveUDPPort(v.Instance)) && passiveNativeLink(status, *k, digest) != nil
			} else {
				exact = exact && d.Encap == nil
			}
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
	if v.Engine != "stl" || v.Validate() != nil {
		return NoEffect(errors.New("valid native STL resource required"))
	}
	if v.Link.IsIPsec() {
		return s.ensureIPsecSelected(ctx, v, p)
	}
	if v.Link.Backend == protocol.STLModeWireGuard {
		if p != nil {
			return s.ensureWireGuardSelected(ctx, v, p)
		}
		return s.ensureWireGuard(ctx, v)
	}
	if v.Link.UsesPlainNativeConfig() {
		if err := s.plainCapability(ctx, *v.Link); err != nil {
			return NoEffect(err)
		}
		current, err := s.plainSelection(ctx, v, true)
		if err != nil {
			return NoEffect(err)
		}
		if p == nil {
			p = current
		} else if current == nil || *p != *current {
			return NoEffect(ErrForeign)
		}
		// The canonical repair preserves existing endpoint-local policies
		// and any provider-owned omitted GRE fields. Queue is not a field
		// of the upstream ordinary Ensure codec.
		if p != nil && !p.ExpectedAbsent {
			r, err := s.callSelected(ctx, nil, v.Instance, "repair", p, "link", "repair", v.Instance, "--confirm", v.Instance)
			if err != nil {
				return err
			}
			if r.ID != v.Instance || r.Operation != "link_repair" || r.Removed {
				return errors.New("unexpected STL repair receipt")
			}
			return nil
		}
		if v.Link.Native != nil && v.Link.Native.TXQueue != nil {
			return NoEffect(errors.New("STL native creation does not carry TX queue policy; create then apply selected tuning"))
		}
	}
	raw, e := marshalPlainSTLEnsure(v)
	if e != nil {
		return e
	}
	r, e := s.callSelected(ctx, raw, v.Instance, "ensure", p, "link", "ensure", "--stdin")
	if e != nil {
		return e
	}
	if r.ID != v.Instance || r.Operation != "link_ensure" || r.Removed {
		return errors.New("unexpected STL ensure receipt")
	}
	return nil
}

// Ordinary native public spec encoding must never accidentally encode a
// protected WireGuard link as an uncredentialed Ensure request.
func marshalPlainSTLEnsure(v protocol.Resource) ([]byte, error) {
	if v.Link == nil || v.Link.Backend == protocol.STLModeWireGuard || v.Link.IsIPsec() {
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
	var rows []struct {
		Protocol string `json:"protocol"`
		Dst      string `json:"dst"`
	}
	if err := json.Unmarshal(raw, &rows); err != nil || rows == nil {
		return errors.New("unreadable STL dependent route inventory")
	}
	for _, row := range rows {
		if row.Protocol != "2" || row.Dst == "" {
			return fmt.Errorf("STL link still has non-kernel or unknown route %q; reconcile dependent routes before removal", row.Dst)
		}
	}
	return nil
}

func (s STL) Remove(ctx context.Context, v protocol.Resource) error {
	return s.RemoveSelected(ctx, v, nil)
}

// RemoveSelected retains all existing local route/dependency preflight.
func (s STL) RemoveSelected(ctx context.Context, v protocol.Resource, p *STLSavedPrecondition) error {
	if v.Engine != "stl" || v.Validate() != nil {
		return NoEffect(errors.New("valid native STL resource required"))
	}
	if v.Link.IsIPsec() {
		current, err := s.ipsecSelection(ctx, v)
		if err != nil {
			return NoEffect(err)
		}
		if current == nil {
			o, err := s.inspectIPsec(ctx, v)
			if err == nil && o.Exact && !o.Present {
				return nil
			}
			return NoEffect(errors.Join(ErrForeign, err))
		}
		if p == nil {
			p = current
		} else if *p != *current {
			return NoEffect(ErrForeign)
		}
	} else if v.Link.Backend == protocol.STLModeWireGuard {
		current, err := s.wireGuardMutationSelection(ctx, v)
		if err != nil {
			return NoEffect(err)
		}
		if p == nil {
			p = current
		} else if current != nil && !sameSelectedWireGuardGuard(*p, *current) {
			return NoEffect(ErrForeign)
		}
	}
	if !v.Link.IsIPsec() && v.Link.UsesPlainNativeConfig() {
		current, err := s.plainSelection(ctx, v, false)
		if err != nil {
			return NoEffect(err)
		}
		if p == nil {
			p = current
		} else if current == nil || *p != *current {
			return NoEffect(ErrForeign)
		}
		if current == nil {
			o, err := s.inspectPlain(ctx, v)
			if err == nil && o.Exact && !o.Present {
				return nil
			}
			return NoEffect(errors.Join(ErrForeign, err))
		}
	}
	links, e := s.kernel(ctx, false)
	if e != nil {
		return NoEffect(e)
	}
	name := ""
	for _, l := range links {
		if l.Alias != "stl:"+v.Instance {
			continue
		}
		if name != "" || l.Name == "" {
			return NoEffect(errors.New("ambiguous STL kernel identity before removal"))
		}
		name = l.Name
	}
	if name != "" {
		for _, family := range []string{"-4", "-6"} {
			raw, err := exec.CommandContext(ctx, s.IP, "-j", "-d", "-N", family, "route", "show", "table", "all", "dev", name).Output()
			if err != nil {
				return NoEffect(fmt.Errorf("inspect STL dependent %s routes: %w", family, err))
			}
			if err = preflightRoutes(raw); err != nil {
				return NoEffect(err)
			}
		}
	}
	r, e := s.callSelected(ctx, nil, v.Instance, "remove", p, "link", "remove", v.Instance, "--confirm", v.Instance)
	if e != nil {
		return e
	}
	if r.ID != v.Instance || r.Operation != "link_remove" || !r.Removed {
		return errors.New("unexpected STL removal receipt")
	}
	return nil
}

// STL owns its own native kernel claims; its canonical locked engine
// rejects overlapping address/interface/backend resources.
func (s STL) Claims(v protocol.Resource) []string {
	if v.Link != nil && v.Link.IsIPsec() {
		name, id := ipsecHandles(v.Instance)
		if id != 0 {
			return []string{"stl-interface:" + name, "stl-xfrm:" + strconv.FormatUint(uint64(id), 10)}
		}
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

// ResolveRouteAttachment verifies the selected supported native STL
// attachment; FOU additionally requires exact live receiver readback.
func (s STL) ResolveRouteAttachment(ctx context.Context, id string) (string, error) {
	return s.ResolveRouteDestination(ctx, id, "")
}

func (s STL) ResolveRouteDestination(ctx context.Context, id, destination string) (string, error) {
	if !protocol.ValidSTLLinkID(id) {
		return "", errors.New("invalid STL attachment identity")
	}
	status, err := s.call(ctx, nil, "link", "status", id)
	if err != nil {
		return "", err
	}
	if status.Link.Backend == "wireguard" && status.Link.Encapsulation == "udp" {
		return s.resolveWireGuardAttachment(ctx, id, destination, status)
	}
	b, e := status.Link.Backend, status.Link.Encapsulation
	if b == "ipsec" && ipsecMode(e) != "" {
		return s.resolveIPsecAttachment(ctx, id, destination, status)
	}
	udp := (b == "gre" || b == "ipip") && (e == "fou" || e == "gue")
	if !status.Verified || status.Link.ID != id || (!udp && (e != "native" || (b != "gre" && b != "ipip" && b != "l2tpv3"))) {
		return "", errors.New("STL dependency is not a verified native link")
	}
	links, err := s.kernel(ctx, false)
	if err != nil {
		return "", err
	}
	name := ""
	for _, l := range links {
		if l.Alias != "stl:"+id {
			continue
		}
		if name != "" || l.Name == "" || (b != "l2tpv3" && l.Info.Kind != b) {
			return "", errors.New("ambiguous or mismatched STL interface identity")
		}
		if b == "l2tpv3" && passiveNativeLink(status, l, s.Digest) == nil {
			return "", errors.New("STL L2TPv3 attachment interface identity unavailable")
		}
		if udp {
			port, ok := observedUDPPort(l.Info.Data.Encap, e)
			if !ok || passiveNativeLink(status, l, s.Digest) == nil {
				return "", errors.New("STL UDP attachment interface identity unavailable")
			}
			present, conflict, err := verifySTLUDPReceiver(ctx, s.ip, l.Info.Data.Local, l.Info.Data.Remote, port, b, e)
			if err != nil {
				return "", err
			}
			if !present || conflict {
				return "", errors.New("STL FOU attachment receive mapping not verified")
			}
		} else if l.Info.Data.Encap != nil {
			return "", errors.New("native STL attachment encapsulation differs")
		}
		name = l.Name
	}
	if name == "" {
		return "", errors.New("STL interface dependency absent")
	}
	return name, nil
}
