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
	SavedConsistency       string             `json:"saved_observation_consistency,omitempty"`
	WireGuard              stlWireGuardStatus `json:"wireguard_state"`
	MachineDecoded         bool               `json:"-"`
	Outcome                string             `json:"outcome"`
	ReconciliationRequired bool               `json:"reconciliation_required"`
	PartialResult          json.RawMessage    `json:"partial_result"`
	ReportSHA256           string             `json:"-"`
	Backend                string             `json:"backend"`
	DiagnosticState        json.RawMessage    `json:"state"`
	MTUDiagnosis           json.RawMessage    `json:"mtu"`
	QualityDiagnosis       json.RawMessage    `json:"quality"`
	Schema                 int                `json:"schema_version"`
	Links                  []stlLink          `json:"links"`
	Link                   stlLink            `json:"link"`
	Verified               bool               `json:"interface_verified"`
	Changed                bool               `json:"changed"`
	Removed                bool               `json:"removed"`
	ID                     string             `json:"link_id"`
	Operation              string             `json:"operation"`
	// STL status supplies native identity, not trustworthy counter availability.
	// Legacy producers can serialize missing kernel counters as zeros.
	Gre   stlNativeStatus `json:"gre_state"`
	IPIP  stlNativeStatus `json:"ipip_state"`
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
	Alias     string          `json:"ifalias"`
	Index     json.RawMessage `json:"ifindex"`
	MTU       json.RawMessage `json:"mtu"`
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
	if v.Link.Backend == protocol.STLModeWireGuard {
		return s.inspectWireGuard(ctx, v)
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
	if v.Link.Backend == protocol.STLModeGREFou && o.Exact {
		// Upstream status proves the interface, not the live receive mapping.
		present, conflict, err := verifyFOUReceiver(ctx, s.ip, v.Link.UnderlayLocal, v.Link.UnderlayPeer, v.Link.UDPPort)
		if err != nil {
			return Observation{}, err
		}
		if !present || conflict {
			o.Exact, o.PassiveLink, o.ThroughputRevision = false, nil, ""
			o.Owned = !conflict // exact interface; never claim a foreign receiver
			o.Detail = "STL GRE/FOU interface verified, receive mapping absent or differs"
		}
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
		exact = k.Info.Kind == backend && d.Local == l.UnderlayLocal && d.Remote == l.UnderlayPeer
		if encapsulation == "fou" {
			exact = exact && exactFOUEncapsulation(d.Encap, l.UDPPort) && passiveNativeLink(status, *k, digest) != nil
		} else {
			exact = exact && d.Encap == nil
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
	if v.Link.Backend == protocol.STLModeWireGuard {
		if p != nil {
			return s.ensureWireGuardSelected(ctx, v, p)
		}
		return s.ensureWireGuard(ctx, v)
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
	if v.Link == nil || v.Link.Backend == protocol.STLModeWireGuard {
		return nil, errors.New("plain STL Ensure requires a non-WireGuard link")
	}
	l := v.Link
	backend, encapsulation := l.STLNativeMode()
	link := map[string]any{"id": v.Instance, "backend": backend, "encapsulation": encapsulation,
		"underlay": map[string]string{"local": l.UnderlayLocal, "peer": l.UnderlayPeer}, "addresses": map[string]string{"local": l.Local, "peer": l.Peer}}
	if backend == "gre" {
		gre := map[string]any{}
		if l.Key != nil {
			gre["key_enabled"], gre["key"] = true, *l.Key
		}
		if encapsulation == "fou" {
			gre["udp_port"] = l.UDPPort
		}
		if len(gre) != 0 {
			link["gre"] = gre
		}
	}
	return json.Marshal(map[string]any{"schema_version": 1, "link": link})
}

// Native WireGuard repair uses the provider's exact saved intent and
// original credentials. Plain Ensure behavior is unchanged.
func (s STL) Repair(ctx context.Context, v protocol.Resource) error {
	if v.Engine != "stl" || v.Validate() != nil || v.Link.Backend != protocol.STLModeWireGuard {
		return NoEffect(errors.New("selected STL mode has no qualified native repair adapter"))
	}
	return s.ensureWireGuard(ctx, v)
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
	if v.Link.Backend == protocol.STLModeWireGuard {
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
	if v.Link != nil && v.Link.Backend == protocol.STLModeWireGuard && v.Link.WireGuard != nil {
		// Native WireGuard listens on a UDP port, not a socket bound to
		// the selected underlay address. Reflect its actual wildcard
		// claim; STL separately owns native resource admission.
		if port := v.Link.WireGuard.ListenPort; port != 0 {
			return []string{bindClaim("udp", netip.AddrPortFrom(netip.IPv4Unspecified(), port).String())}
		}
	}
	if v.Link != nil && v.Link.Backend == protocol.STLModeGREFou {
		if local, err := netip.ParseAddr(v.Link.UnderlayLocal); err == nil && local.Is4() && v.Link.UDPPort != 0 {
			return []string{bindClaim("udp", netip.AddrPortFrom(local, v.Link.UDPPort).String())}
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
	fou := status.Link.Backend == "gre" && status.Link.Encapsulation == "fou"
	if !status.Verified || status.Link.ID != id || (!fou && (status.Link.Encapsulation != "native" ||
		(status.Link.Backend != "gre" && status.Link.Backend != "ipip"))) {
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
		if name != "" || l.Name == "" || l.Info.Kind != status.Link.Backend {
			return "", errors.New("ambiguous or mismatched STL interface identity")
		}
		if fou {
			port, ok := observedFOUPort(l.Info.Data.Encap)
			if !ok || passiveNativeLink(status, l, s.Digest) == nil {
				return "", errors.New("STL FOU attachment interface identity unavailable")
			}
			present, conflict, err := verifyFOUReceiver(ctx, s.ip, l.Info.Data.Local, l.Info.Data.Remote, port)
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
