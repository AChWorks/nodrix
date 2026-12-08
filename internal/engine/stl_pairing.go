package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"syscall"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// Local protected sender request. There is deliberately no private-key
// field, central job, credential reference or remote delivery mechanism.
// The selected stable Link ID and private destination survive lost ACKs.
type WireGuardCreate struct {
	LinkID              string   `json:"link_id"`
	UnderlayLocal       string   `json:"underlay_local"`
	UnderlayPeer        string   `json:"underlay_peer"`
	Local               string   `json:"local"`
	Peer                string   `json:"peer"`
	ListenPort          uint16   `json:"listen_port"`
	PeerPort            uint16   `json:"peer_port"`
	LocalKeepalive      uint16   `json:"local_keepalive,omitempty"`
	PeerKeepalive       uint16   `json:"peer_keepalive,omitempty"`
	LocalRoutedPrefixes []string `json:"local_routed_prefixes,omitempty"`
	PeerRoutedPrefixes  []string `json:"peer_routed_prefixes,omitempty"`
}

type wireGuardRouting struct {
	Local []string `json:"local_routed_prefixes"`
	Peer  []string `json:"peer_routed_prefixes"`
}

type wireGuardPair struct {
	Local string `json:"local"`
	Peer  string `json:"peer"`
}

type wireGuardCreatorRequest struct {
	Schema         int               `json:"schema_version"`
	ID             string            `json:"link_id"`
	Underlay       wireGuardPair     `json:"underlay"`
	Addresses      wireGuardPair     `json:"addresses"`
	ListenPort     uint16            `json:"listen_port"`
	PeerPort       uint16            `json:"peer_port"`
	LocalKeepalive uint16            `json:"local_keepalive,omitempty"`
	PeerKeepalive  uint16            `json:"peer_keepalive,omitempty"`
	Routing        *wireGuardRouting `json:"wireguard_routing,omitempty"`
}

// WireGuard setup uses the same public endpoint semantics as a managed
// Link; use a shared helper for address syntax without generating dummy keys.
func (c WireGuardCreate) request(cap STLProviderCapabilities) (wireGuardCreatorRequest, error) {
	out := wireGuardCreatorRequest{ID: c.LinkID, Underlay: wireGuardPair{c.UnderlayLocal, c.UnderlayPeer},
		Addresses: wireGuardPair{c.Local, c.Peer}, ListenPort: c.ListenPort, PeerPort: c.PeerPort,
		LocalKeepalive: c.LocalKeepalive, PeerKeepalive: c.PeerKeepalive}
	if !protocol.ValidSTLLinkID(c.LinkID) || c.ListenPort == 0 || c.PeerPort == 0 {
		return out, errors.New("select exact new WireGuard Link identity and UDP ports")
	}
	if err := protocol.ValidateSTLIPv4Endpoints(c.UnderlayLocal, c.UnderlayPeer, c.Local, c.Peer); err != nil {
		return out, err
	}
	local, err := protocol.WireGuardPrefixSet(c.LocalRoutedPrefixes)
	if err != nil {
		return out, err
	}
	peer, err := protocol.WireGuardPrefixSet(c.PeerRoutedPrefixes)
	if err != nil {
		return out, err
	}
	mode, ok := cap.mode("wireguard", "udp")
	if !ok || cap.IntentSchema != 1 || cap.ResponseSchema != 1 || mode.CreateCommand != "create-wireguard" ||
		mode.PairingFormat != "quick_link" || !slices.Contains(mode.UnderlayFamilies, "ipv4") ||
		!slices.Contains(mode.LinkAddressFamilies, "ipv4") || !slices.Contains(cap.ExpectedAbsentOperations, "create-wireguard") {
		return out, errors.New("selected provider does not advertise the required protected creation contract")
	}
	if len(local) != 0 || len(peer) != 0 {
		if !cap.routedWireGuard() {
			return out, errors.New("selected provider lacks native routed WireGuard pairing")
		}
		out.Schema, out.Routing = 3, &wireGuardRouting{local, peer}
	} else {
		// Default pairing remains v3 with no added routing. Choose a
		// supported native creator schema, never infer by release version.
		if !slices.Contains(mode.PairingSchemas, 3) {
			return out, errors.New("selected provider lacks default protected WireGuard pairing")
		}
		for _, version := range []int{1, 2, 3} {
			if slices.Contains(mode.CreateSchemas, version) {
				out.Schema = version
				break
			}
		}
		if out.Schema == 0 {
			return out, errors.New("selected provider lacks compatible native creator request")
		}
	}
	return out, nil
}

// A Preview is a local, nonsecret review projection. The confirmation is
// a byte binding, not authority or a signature; retain it only locally.
// Do not put this type into a normal central receipt or telemetry.
type WireGuardPreview struct {
	Resource      protocol.Resource `json:"resource"`
	PairingSchema int               `json:"pairing_schema_version"`
	Confirmation  string            `json:"import_confirmation"`
}

type stlQuickPreview struct {
	Schema         int    `json:"schema_version"`
	PairingSchema  int    `json:"pairing_schema_version"`
	Mode           string `json:"mode"`
	ID             string `json:"link_id"`
	Backend        string `json:"backend"`
	Encapsulation  string `json:"encapsulation"`
	UnderlayLocal  string `json:"local_underlay"`
	UnderlayPeer   string `json:"peer_underlay"`
	Local          string `json:"local_address"`
	Peer           string `json:"peer_address"`
	HasCredential  bool   `json:"has_credential"`
	Sensitive      bool   `json:"sensitive"`
	CredentialKind string `json:"credential_kind"`
	Confirmation   string `json:"import_confirmation"`
}

func decodeWireGuardPreview(raw []byte) (WireGuardPreview, error) {
	var p struct {
		stlQuickPreview
		WireGuard *protocol.WireGuardLink `json:"wireguard"`
		Routing   *wireGuardRouting       `json:"wireguard_routing"`
	}
	if json.Unmarshal(raw, &p) != nil || p.Schema != 1 || (p.PairingSchema != 3 && p.PairingSchema != 5) ||
		p.Mode != "quick" || p.Backend != "wireguard" || p.Encapsulation != "udp" ||
		!p.HasCredential || !p.Sensitive || p.CredentialKind != "wireguard_private_key" ||
		!protocol.ValidDigest(p.Confirmation) || p.WireGuard == nil {
		return WireGuardPreview{}, errors.New("invalid or unsupported protected native WireGuard preview")
	}
	// Only the provider's endpoint-attributed routing projection applies.
	// A preview cannot supply committed identity; discard unrelated fields.
	w := *p.WireGuard
	w.ProviderIncarnation = ""
	w.LocalRoutedPrefixes, w.PeerRoutedPrefixes = nil, nil
	if p.Routing != nil {
		var err error
		w.LocalRoutedPrefixes, err = protocol.WireGuardPrefixSet(p.Routing.Local)
		if err != nil {
			return WireGuardPreview{}, err
		}
		w.PeerRoutedPrefixes, err = protocol.WireGuardPrefixSet(p.Routing.Peer)
		if err != nil {
			return WireGuardPreview{}, err
		}
	}
	routed := len(w.LocalRoutedPrefixes) != 0 || len(w.PeerRoutedPrefixes) != 0
	if routed != (p.PairingSchema == 5) {
		return WireGuardPreview{}, errors.New("WireGuard pairing schema and routed intent differ")
	}
	v := protocol.Resource{Engine: "stl", Instance: p.ID, Link: &protocol.Link{Backend: protocol.STLModeWireGuard,
		UnderlayLocal: p.UnderlayLocal, UnderlayPeer: p.UnderlayPeer, Local: p.Local, Peer: p.Peer, WireGuard: &w}}
	if err := v.Validate(); err != nil {
		return WireGuardPreview{}, err
	}
	return WireGuardPreview{Resource: v, PairingSchema: p.PairingSchema, Confirmation: p.Confirmation}, nil
}

// Open only the operator-selected protected regular file, without
// following a final symlink. Use the same descriptor for review and
// apply, and let the native provider validate original bytes/token.
func openSTLHandoff(path string) (*os.File, error) {
	if !filepath.IsAbs(path) {
		return nil, errors.New("select an absolute protected handoff file")
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, diagnostic.Wrap("stl.handoff.open", err)
	}
	st, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	owner, ok := st.Sys().(*syscall.Stat_t)
	if !ok || !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 || (owner.Uid != uint32(os.Geteuid()) && owner.Uid != 0) {
		f.Close()
		return nil, errors.New("handoff must be a private regular file owned by its local operator")
	}
	return f, nil
}

// This execution boundary never returns raw stdout/stderr for errors.
// Pairing stdout is the native redacted machine projection; the original
// protected offer travels only from an owned file descriptor to stdin.
func (s STL) pairingCall(ctx context.Context, in io.Reader, args ...string) ([]byte, error) {
	if err := verifyBinary(ctx, s.Binary, s.Digest); err != nil {
		return nil, err
	}
	cmd := exec.CommandContext(ctx, s.Binary, append(args, "--json")...)
	cmd.Stdin = in
	out, err := cmd.Output()
	if err != nil {
		return nil, pairingNativeFailure(out, err)
	}
	if err = verifyBinary(ctx, s.Binary, s.Digest); err != nil {
		return nil, diagnostic.Wrap("stl.pairing.artifact_changed", err)
	}
	return out, nil
}

// Map only published native machine categories to authored diagnostics.
// Never relay raw upstream detail, reason prose, protected bytes or stderr.
// A category is not proof that a failed mutation had no effect.
func pairingNativeFailure(raw []byte, cause error) error {
	var r stlResult
	if json.Unmarshal(raw, &r) == nil && r.Schema == 1 {
		if evidence := r.Error.Evidence; evidence != nil && evidence.DesiredState == "committed" {
			switch evidence.Stage {
			case "credential_retirement":
				return diagnostic.WithDetail("stl.protected.retirement", "unknown", "native desired-state commit completed but protected material retirement remains unconfirmed; preserve the original receipt and inspect exact native retirement", cause)
			case "protected_handoff_cleanup":
				return diagnostic.WithDetail("stl.protected.retirement", "unknown", "native desired-state commit completed but original protected handoff cleanup remains unconfirmed; inspect the native receipt without repeating Remove", cause)
			}
		}
		switch r.Error.Code {
		case "invalid", "validation_failed":
			return diagnostic.WithDetail("stl.pairing.native", "validation", "native provider rejected the selected request or protected handoff; inspect original selection and saved intent", cause)
		case "unsupported":
			return diagnostic.WithDetail("stl.pairing.native", "unsupported", "selected native operation or prerequisite unavailable; inspect provider capabilities and diagnostics", cause)
		case "conflict":
			if r.Error.Reason == "saved_link_precondition_failed" {
				return diagnostic.WithDetail("stl.pairing.conflict", "conflict", "selected provider intent changed; reconcile the original protected handoff", cause)
			}
			return diagnostic.WithDetail("stl.pairing.conflict", "conflict", "native protected operation conflicts with selected state; reconcile original intent before retry", cause)
		}
	}
	return diagnostic.WithDetail("stl.pairing.native", "unknown", "native protected operation not confirmed; inspect saved intent and preserve the original handoff", cause)
}

func (s STL) previewQuickFile(ctx context.Context, f io.ReadSeeker) ([]byte, error) {
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}
	return s.pairingCall(ctx, f, "link", "preview", "--stdin")
}

func (s STL) previewWireGuardFile(ctx context.Context, f io.ReadSeeker) (WireGuardPreview, error) {
	raw, err := s.previewQuickFile(ctx, f)
	if err != nil {
		return WireGuardPreview{}, err
	}
	return decodeWireGuardPreview(raw)
}

func (s STL) PreviewWireGuard(ctx context.Context, path string) (WireGuardPreview, error) {
	f, err := openSTLHandoff(path)
	if err != nil {
		return WireGuardPreview{}, err
	}
	defer f.Close()
	return s.previewWireGuardFile(ctx, f)
}

func invertWireGuardPreview(v protocol.Resource) protocol.Resource {
	l, w := *v.Link, *v.Link.WireGuard
	l.UnderlayLocal, l.UnderlayPeer = l.UnderlayPeer, l.UnderlayLocal
	l.Local, l.Peer = l.Peer, l.Local
	w.LocalPublicKey, w.PeerPublicKey = w.PeerPublicKey, w.LocalPublicKey
	w.ListenPort, w.PeerPort = w.PeerPort, w.ListenPort
	w.LocalKeepalive, w.PeerKeepalive = w.PeerKeepalive, w.LocalKeepalive
	w.LocalRoutedPrefixes, w.PeerRoutedPrefixes = w.PeerRoutedPrefixes, w.LocalRoutedPrefixes
	l.WireGuard = &w
	v.Link = &l
	return v
}

// Create is intentionally not retried automatically. The provider owns
// staging, no-replace file publication and the guarded absence check. No
// secondary key generation, State parser or new secret store exists here.
func (s STL) CreateWireGuard(ctx context.Context, c WireGuardCreate, path string) (protocol.Resource, error) {
	if !filepath.IsAbs(path) {
		return protocol.Resource{}, errors.New("select an absolute private handoff destination")
	}
	cap, err := s.providerCapabilities(ctx)
	if err != nil {
		return protocol.Resource{}, err
	}
	req, err := c.request(cap)
	if err != nil {
		return protocol.Resource{}, err
	}
	if _, err = os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		return protocol.Resource{}, errors.New("selected handoff destination is occupied or unavailable; preserve and reconcile it")
	}
	i, err := s.savedIntent(ctx, c.LinkID)
	if err != nil {
		return protocol.Resource{}, err
	}
	if i.State != "absent" || i.RetainedIdentity == nil || *i.RetainedIdentity || len(i.PendingOperations) != 0 {
		return protocol.Resource{}, errors.New("selected Link has saved or retained identity; use original protected recovery, not new creation")
	}
	input, err := json.Marshal(req)
	if err != nil {
		return protocol.Resource{}, err
	}
	raw, err := s.pairingCall(ctx, bytes.NewReader(input), "link", "create-wireguard", "--stdin", "--output", path, "--expected-absent")
	if err != nil {
		return protocol.Resource{}, err
	}
	var r struct {
		Schema           int                 `json:"schema_version"`
		Operation        string              `json:"operation"`
		ID               string              `json:"link_id"`
		Pairing          int                 `json:"pairing_schema_version"`
		Mode             string              `json:"mode"`
		Sensitive        bool                `json:"sensitive"`
		Path             string              `json:"handoff_file"`
		ProviderIdentity stlProviderIdentity `json:"provider_identity"`
	}
	wantPairing := 3
	if req.Routing != nil {
		wantPairing = 5
	}
	if json.Unmarshal(raw, &r) != nil || r.Schema != 1 || r.Operation != "link_create_wireguard" || r.ID != c.LinkID ||
		r.Pairing != wantPairing || r.Mode != "quick" || !r.Sensitive || r.Path != path || !r.ProviderIdentity.valid() {
		return protocol.Resource{}, errors.New("protected creator receipt not confirmed; preserve selected handoff and reconcile")
	}
	preview, err := s.PreviewWireGuard(ctx, path)
	if err != nil {
		return protocol.Resource{}, err
	}
	expected := invertWireGuardPreview(preview.Resource)
	if preview.PairingSchema != wantPairing || !c.matchesPublicResource(expected) {
		return protocol.Resource{}, errors.New("protected creator handoff public intent differs; preserve for reconciliation")
	}
	expected.Link.WireGuard.ProviderIncarnation = r.ProviderIdentity.Incarnation
	return s.verifyPairedResource(ctx, expected)
}

// Compare the selected endpoint's reviewed public inputs with the
// provider-generated public projection; keys and native incarnation are
// readback, never fabricated creator inputs.
func (c WireGuardCreate) matchesPublicResource(v protocol.Resource) bool {
	if v.Instance != c.LinkID || v.Link == nil || v.Link.WireGuard == nil || v.Link.Backend != protocol.STLModeWireGuard {
		return false
	}
	l, w := v.Link, v.Link.WireGuard
	return l.UnderlayLocal == c.UnderlayLocal && l.UnderlayPeer == c.UnderlayPeer &&
		l.Local == c.Local && l.Peer == c.Peer && w.ListenPort == c.ListenPort && w.PeerPort == c.PeerPort &&
		w.LocalKeepalive == c.LocalKeepalive && w.PeerKeepalive == c.PeerKeepalive &&
		equalWireGuardPrefixes(w.LocalRoutedPrefixes, c.LocalRoutedPrefixes) && equalWireGuardPrefixes(w.PeerRoutedPrefixes, c.PeerRoutedPrefixes)
}

func (s STL) verifyPairedResource(ctx context.Context, expected protocol.Resource) (protocol.Resource, error) {
	actual, err := s.ReadWireGuardResource(ctx, expected.Instance)
	if err != nil {
		return protocol.Resource{}, err
	}
	if !sameWireGuardResource(expected, actual) {
		return protocol.Resource{}, ErrForeign
	}
	return actual, nil
}

// Resume uses the original sender-oriented handoff; Import uses the
// recipient projection. The caller must explicitly supply the earlier
// local preview and exact confirmation. A newly opened, changed file
// never silently replaces the reviewed selection.
func (s STL) applyWireGuardHandoff(ctx context.Context, path string, review WireGuardPreview, sender bool) (protocol.Resource, error) {
	f, err := openSTLHandoff(path)
	if err != nil {
		return protocol.Resource{}, err
	}
	defer f.Close()
	return s.applyWireGuardHandoffReader(ctx, f, review, sender)
}

func (s STL) applyWireGuardHandoffReader(ctx context.Context, f io.ReadSeeker, review WireGuardPreview, sender bool) (protocol.Resource, error) {
	if !protocol.ValidDigest(review.Confirmation) || review.Resource.Validate() != nil || review.Resource.Link == nil ||
		review.Resource.Link.Backend != protocol.STLModeWireGuard {
		return protocol.Resource{}, errors.New("select exact reviewed protected WireGuard handoff")
	}
	current, err := s.previewWireGuardFile(ctx, f)
	if err != nil {
		return protocol.Resource{}, err
	}
	if current.Confirmation != review.Confirmation || current.PairingSchema != review.PairingSchema ||
		!sameWireGuardResource(review.Resource, current.Resource) {
		return protocol.Resource{}, errors.New("original handoff differs from selected preview; reconcile before import or resume")
	}
	// Exact supported creator/pairing schemas are discovered from the
	// selected provider. Default protected v3 remains usable.
	cap, err := s.providerCapabilities(ctx)
	if err != nil {
		return protocol.Resource{}, err
	}
	mode, ok := cap.mode("wireguard", "udp")
	if !ok || cap.IntentSchema != 1 || cap.ResponseSchema != 1 ||
		mode.PairingFormat != "quick_link" || !slices.Contains(mode.PairingSchemas, current.PairingSchema) ||
		(current.PairingSchema == 5 && !providerAdvertises(mode.RoutedPeerPrefixes)) {
		return protocol.Resource{}, errors.New("selected provider does not advertise this native protected pairing")
	}
	op, expected := "import", current.Resource
	if sender {
		op, expected = "resume-wireguard", invertWireGuardPreview(current.Resource)
	}
	if _, err = f.Seek(0, io.SeekStart); err != nil {
		return protocol.Resource{}, err
	}
	raw, err := s.pairingCall(ctx, f, "link", op, "--stdin", "--confirm", review.Confirmation)
	if err != nil {
		return protocol.Resource{}, err
	}
	var r struct {
		Schema           int                 `json:"schema_version"`
		Operation        string              `json:"operation"`
		ID               string              `json:"link_id"`
		Removed          bool                `json:"removed"`
		ProviderIdentity stlProviderIdentity `json:"provider_identity"`
	}
	wantOp := "link_import"
	if sender {
		wantOp = "link_resume_wireguard"
	}
	if json.Unmarshal(raw, &r) != nil || r.Schema != 1 || r.Operation != wantOp || r.ID != expected.Instance || r.Removed || !r.ProviderIdentity.valid() {
		return protocol.Resource{}, errors.New("native protected effect not confirmed; preserve original handoff and reconcile")
	}
	expected.Link.WireGuard.ProviderIncarnation = r.ProviderIdentity.Incarnation
	return s.verifyPairedResource(ctx, expected)
}

func (s STL) ImportWireGuard(ctx context.Context, path string, review WireGuardPreview) (protocol.Resource, error) {
	return s.applyWireGuardHandoff(ctx, path, review, false)
}
func (s STL) ResumeWireGuard(ctx context.Context, path string, review WireGuardPreview) (protocol.Resource, error) {
	return s.applyWireGuardHandoff(ctx, path, review, true)
}
