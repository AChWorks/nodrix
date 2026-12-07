package engine

import (
	"context"
	"errors"
	"net/netip"
	"reflect"
	"slices"
	"strings"

	"github.com/AChWorks/nodrix/internal/protocol"
)

// Project the current public provider intent into an ordinary typed managed
// resource. This never returns a credential, handoff or arbitrary raw State.
func wireGuardResource(i stlSavedIntent) (protocol.Resource, error) {
	if i.State != "committed" || i.Link == nil || len(i.PendingOperations) != 0 ||
		i.Link.Backend != "wireguard" || i.Link.Encapsulation != "udp" || i.Link.WireGuard == nil {
		return protocol.Resource{}, errors.New("selected committed native WireGuard intent unavailable")
	}
	w := i.Link.WireGuard
	if w.LocalKeepalive == nil || w.PeerKeepalive == nil || w.LocalRoutedPrefixes == nil || w.PeerRoutedPrefixes == nil {
		return protocol.Resource{}, errors.New("incomplete saved WireGuard public peer or routed-prefix evidence")
	}
	local, err := protocol.WireGuardPrefixSet(w.LocalRoutedPrefixes)
	if err != nil {
		return protocol.Resource{}, err
	}
	peer, err := protocol.WireGuardPrefixSet(w.PeerRoutedPrefixes)
	if err != nil {
		return protocol.Resource{}, err
	}
	l := &protocol.Link{Backend: protocol.STLModeWireGuard, UnderlayLocal: i.Link.UnderlayLocal, UnderlayPeer: i.Link.UnderlayPeer, Local: i.Link.Local, Peer: i.Link.Peer,
		WireGuard: &protocol.WireGuardLink{LocalPublicKey: w.LocalPublicKey, PeerPublicKey: w.PeerPublicKey, ListenPort: w.ListenPort, PeerPort: w.PeerPort,
			LocalKeepalive: *w.LocalKeepalive, PeerKeepalive: *w.PeerKeepalive, LocalRoutedPrefixes: local, PeerRoutedPrefixes: peer, ProviderIncarnation: i.Link.ProviderIdentity.Incarnation}}
	v := protocol.Resource{Engine: "stl", Instance: i.ID, Link: l}
	if err = v.Validate(); err != nil {
		return protocol.Resource{}, err
	}
	expected, err := l.WireGuardAllowedIPs()
	if err != nil || w.ExpectedAllowedIPs == nil || !equalWireGuardPrefixes(expected, w.ExpectedAllowedIPs) {
		return protocol.Resource{}, errors.New("saved WireGuard AllowedIPs contradict endpoint-attributed prefixes")
	}
	return v, nil
}

func equalWireGuardPrefixes(a, b []string) bool {
	x, err := protocol.WireGuardPrefixSet(a)
	y, err2 := protocol.WireGuardPrefixSet(b)
	return err == nil && err2 == nil && slices.Equal(x, y)
}

func sameWireGuardResource(want, actual protocol.Resource) bool {
	if want.Validate() != nil || actual.Validate() != nil || want.Key() != actual.Key() || want.Link == nil || actual.Link == nil ||
		want.Link.Backend != protocol.STLModeWireGuard || actual.Link.Backend != protocol.STLModeWireGuard {
		return false
	}
	a, b := *want.Link, *actual.Link
	x, y := *a.WireGuard, *b.WireGuard
	a.WireGuard, b.WireGuard = nil, nil
	if !reflect.DeepEqual(a, b) || !equalWireGuardPrefixes(x.LocalRoutedPrefixes, y.LocalRoutedPrefixes) ||
		!equalWireGuardPrefixes(x.PeerRoutedPrefixes, y.PeerRoutedPrefixes) {
		return false
	}
	x.LocalRoutedPrefixes, x.PeerRoutedPrefixes, y.LocalRoutedPrefixes, y.PeerRoutedPrefixes = nil, nil, nil, nil
	// Unknown legacy incarnation is not fabricated. An explicitly
	// selected lifetime must match the current committed identity.
	if x.ProviderIncarnation == "" {
		y.ProviderIncarnation = ""
	}
	return reflect.DeepEqual(x, y)
}

func sameWireGuardIntent(want, actual protocol.Resource, saved *stlSavedLink) bool {
	if want.Link == nil || actual.Link == nil || saved == nil || !exactSTLTuning(want.Link, saved) {
		return false
	}
	w := *want.Link
	w.Native = nil
	want.Link = &w
	return sameWireGuardResource(want, actual)
}

type stlWireGuardStatus struct {
	Interface      string   `json:"interface"`
	IfIndex        int      `json:"ifindex"`
	LocalPublicKey string   `json:"local_public_key"`
	PeerPublicKey  string   `json:"peer_public_key"`
	ListenPort     uint16   `json:"listen_port"`
	AllowedIPs     []string `json:"allowed_ips"`
	LocalKeepalive *uint16  `json:"observed_local_keepalive"`
}

// Native status is a public, provider-owned actual key/peer/AllowedIPs
// readback. Never inspect private keys (including via wg show dump).
func wireGuardNativeObservation(v protocol.Resource, i stlSavedIntent, status stlResult, k *kernelLink, digest string) Observation {
	o := Observation{Present: true, Detail: "native WireGuard saved intent or live attachment not verified"}
	if v.Link == nil || v.Link.WireGuard == nil || i.Link == nil || k == nil || !status.Verified ||
		status.Link.ID != v.Instance || status.Link.Backend != "wireguard" || status.Link.Encapsulation != "udp" ||
		status.Link.Local != v.Link.Local || status.Link.Peer != v.Link.Peer ||
		status.Link.ProviderIdentity != i.Link.ProviderIdentity || i.Link.DesiredLifecycle != "active" ||
		status.SavedConsistency != "canonical_link_lease" || status.Link.DesiredLifecycle != "active" ||
		k.Alias != "stl:"+v.Instance || k.Info.Kind != "wireguard" || k.Name == "" ||
		strings.ContainsAny(k.Name, "\x00\r\n") || k.Info.Data.Encap != nil {
		return o
	}
	w, d := v.Link.WireGuard, status.WireGuard
	index := positiveInt(k.Index)
	allowed, err := v.Link.WireGuardAllowedIPs()
	if index == nil || d.Interface != k.Name || d.IfIndex != *index || d.LocalPublicKey != w.LocalPublicKey ||
		d.PeerPublicKey != w.PeerPublicKey || d.ListenPort != w.ListenPort || d.LocalKeepalive == nil ||
		*d.LocalKeepalive != w.LocalKeepalive || d.AllowedIPs == nil || err != nil || !equalWireGuardPrefixes(allowed, d.AllowedIPs) {
		return o
	}
	ingress, egress := kernelCounters(k.Stats64)
	o.Exact, o.Owned = true, true
	o.Detail = "exact native WireGuard public peer and AllowedIPs verified; peer traffic not measured"
	o.PassiveLink = &NativeLinkReading{Source: LinuxStats64Source, ArtifactSHA256: digest, Interface: k.Name, IfIndex: *index,
		MTUBytes: positiveInt(k.MTU), AdminUp: nativeAdminUp(k.Flags), OperState: nativeOperState(k.OperState), Ingress: ingress, Egress: egress}
	if status.Link.ThroughputInterface == k.Name && protocol.ValidSTLThroughputRevision(status.Link.ThroughputRevision) {
		o.ThroughputRevision = status.Link.ThroughputRevision
	}
	return o
}

func selectedSTLKernel(rows []kernelLink, id string) (*kernelLink, error) {
	var out *kernelLink
	for n := range rows {
		if rows[n].Alias != "stl:"+id {
			continue
		}
		if out != nil {
			return nil, errors.New("duplicate STL kernel identity")
		}
		out = &rows[n]
	}
	return out, nil
}

func (s STL) inspectWireGuard(ctx context.Context, v protocol.Resource) (Observation, error) {
	i, err := s.savedIntent(ctx, v.Instance)
	if err != nil {
		return Observation{}, err
	}
	return s.inspectWireGuardIntent(ctx, v, i, nil)
}

func (s STL) inspectWireGuardIntent(ctx context.Context, v protocol.Resource, i stlSavedIntent, selectedStatus *stlResult) (Observation, error) {
	rows, err := s.kernel(ctx, true)
	if err != nil {
		return Observation{}, err
	}
	k, err := selectedSTLKernel(rows, v.Instance)
	if err != nil {
		return Observation{}, err
	}
	if i.State == "absent" && len(i.PendingOperations) == 0 {
		if k != nil {
			return Observation{Present: true, Detail: "unclaimed live STL WireGuard kernel resource"}, nil
		}
		return Observation{Exact: true, Detail: "STL saved link and owned kernel alias absent; retained identity may require recovery"}, nil
	}
	actual, err := wireGuardResource(i)
	if err != nil || !sameWireGuardIntent(v, actual, i.Link) {
		return Observation{Present: true, Detail: "selected WireGuard intent differs or has unresolved provider operation"}, nil
	}
	if k == nil {
		// The exact committed intent is provider-owned, but no local
		// live interface is verified. Only the canonical provider may
		// repair or remove this saved configuration; it owns admission.
		return Observation{Present: true, Owned: true, Detail: "exact saved WireGuard intent; live attachment absent"}, nil
	}
	var status stlResult
	if selectedStatus != nil && i.Link.ProviderIdentity != (stlProviderIdentity{}) {
		status = *selectedStatus
	} else {
		status, err = s.call(ctx, nil, "link", "status", v.Instance)
		if err != nil {
			return Observation{}, err
		}
	}
	// Established revisions correlate the saved selection and canonical
	// status lease. Historical identity may be unknown: compare a second
	// complete public intent instead of inventing an incarnation.
	if i.Link.ProviderIdentity == (stlProviderIdentity{}) {
		after, err := s.savedIntent(ctx, v.Instance)
		if err != nil {
			return Observation{}, err
		}
		if !reflect.DeepEqual(i, after) {
			return Observation{}, errors.New("saved WireGuard intent changed across observation")
		}
	}
	o := wireGuardNativeObservation(v, i, status, k, s.Digest)
	if o.Exact && !exactSTLTuningKernel(v.Link, status.LocalActivation, k, status.TXQueue) {
		o.Exact = false
		o.PassiveLink = nil
		o.ThroughputRevision = ""
		o.Detail = "STL saved WireGuard ownership verified, effective local tuning differs"
	}
	return o, nil
}

// ReadWireGuardResource is the nonsecret adoption input. It is not a
// Journal adoption, authorization grant or proof of bilateral traffic.
func (s STL) ReadWireGuardResource(ctx context.Context, id string) (protocol.Resource, error) {
	i, err := s.savedIntent(ctx, id)
	if err != nil {
		return protocol.Resource{}, err
	}
	v, err := wireGuardResource(i)
	if err != nil {
		return protocol.Resource{}, err
	}
	o, err := s.inspectWireGuardIntent(ctx, v, i, nil)
	if err != nil {
		return protocol.Resource{}, err
	}
	if !o.Exact || !o.Present || !o.Owned {
		return protocol.Resource{}, ErrForeign
	}
	return v, nil
}

// Bind a mutation to the exact freshly selected public saved intent.
// A historical unknown incarnation is not invented; the provider still
// enforces its canonical native ownership/credential admission.
func (s STL) wireGuardMutationSelection(ctx context.Context, v protocol.Resource) (*STLSavedPrecondition, error) {
	i, err := s.savedIntent(ctx, v.Instance)
	if err != nil {
		return nil, err
	}
	actual, err := wireGuardResource(i)
	if err != nil || !sameWireGuardIntent(v, actual, i.Link) {
		return nil, ErrForeign
	}
	if i.Link.ProviderIdentity == (stlProviderIdentity{}) {
		return nil, nil
	}
	return &STLSavedPrecondition{LinkID: v.Instance, ExpectedIncarnation: i.Link.ProviderIdentity.Incarnation, ExpectedRevision: i.Link.ProviderIdentity.Revision}, nil
}

func sameSelectedWireGuardGuard(p, current STLSavedPrecondition) bool {
	return p.LinkID == current.LinkID && !p.ExpectedAbsent &&
		(p.ExpectedIncarnation == "" || p.ExpectedIncarnation == current.ExpectedIncarnation) &&
		(p.ExpectedRevision == "" || p.ExpectedRevision == current.ExpectedRevision)
}
func (s STL) ensureWireGuard(ctx context.Context, v protocol.Resource) error {
	return s.ensureWireGuardSelected(ctx, v, nil)
}
func (s STL) ensureWireGuardSelected(ctx context.Context, v protocol.Resource, p *STLSavedPrecondition) error {
	current, err := s.wireGuardMutationSelection(ctx, v)
	if err != nil {
		return NoEffect(errors.New("selected saved WireGuard intent unavailable; use original protected create/import/resume, not ordinary Ensure"))
	}
	if p == nil {
		p = current
	} else if current != nil && !sameSelectedWireGuardGuard(*p, *current) {
		return NoEffect(ErrForeign)
	}
	r, err := s.callSelected(ctx, nil, v.Instance, "repair", p, "link", "repair", v.Instance, "--confirm", v.Instance)
	if err != nil {
		return err
	}
	if r.ID != v.Instance || r.Operation != "link_repair" || r.Removed {
		return errors.New("unexpected STL WireGuard repair receipt")
	}
	return nil
}

// Keep ordinary route ownership inspection independent of a destination
// admission. A provider's cryptokey route policy can change; a previously
// owned route still needs a usable scoped cleanup path.
func wireGuardAllowsDestination(l *protocol.Link, destination string) bool {
	if l == nil {
		return false
	}
	a, err := netip.ParseAddr(destination)
	if err != nil || !a.Is4() {
		return false
	}
	values, err := l.WireGuardAllowedIPs()
	if err != nil {
		return false
	}
	for _, value := range values {
		p, err := netip.ParsePrefix(value)
		if err == nil && p.Contains(a) {
			return true
		}
	}
	return false
}

// Used by the route's existing provider resolution. The optional
// destination is checked only for a new route, never for scoped removal.
func (s STL) resolveWireGuardAttachment(ctx context.Context, id, destination string, status stlResult) (string, error) {
	i, err := s.savedIntent(ctx, id)
	if err != nil {
		return "", err
	}
	v, err := wireGuardResource(i)
	if err != nil {
		return "", err
	}
	o, err := s.inspectWireGuardIntent(ctx, v, i, &status)
	if err != nil {
		return "", err
	}
	if !o.Present || !o.Exact || !o.Owned || o.PassiveLink == nil {
		return "", ErrForeign
	}
	if destination != "" && !wireGuardAllowsDestination(v.Link, destination) {
		return "", errors.New("selected WireGuard peer AllowedIPs do not include the route destination; select a compatible saved routing profile")
	}
	return o.PassiveLink.Interface, nil
}
