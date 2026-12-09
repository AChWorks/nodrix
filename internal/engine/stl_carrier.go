package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"path/filepath"
	"reflect"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// These are the published native command families, not a replacement
// carrier implementation. A native pairing is local operator work;
// its receipt is not a managed Resource, authority or peer-health proof.
// STLCarrierBackend resolves the published local command family to its native backend.
func STLCarrierBackend(mode string) string {
	switch mode {
	case "wss":
		return "wireguard-wss"
	case "quic":
		return "wireguard-quic"
	case "masque", "spoof":
		return mode
	}
	return ""
}

func carrierPairingMode(mode string) bool {
	return STLCarrierBackend(mode) != "" && mode != "spoof"
}

// The local TLS options are passed unchanged to the selected MASQUE
// provider. The provider owns certificate, role and origin validation.
type STLCarrierLocalOptions struct {
	CertificateFile string
	PrivateKeyFile  string
	WebOrigin       string
}

func (o STLCarrierLocalOptions) args(mode, action string) ([]string, error) {
	if o == (STLCarrierLocalOptions{}) {
		return nil, nil
	}
	if mode != "masque" || action != "create" && action != "import" {
		return nil, errors.New("local listener options belong to MASQUE create/import")
	}
	var args []string
	if o.CertificateFile != "" || o.PrivateKeyFile != "" {
		args = append(args, "--certificate-file", o.CertificateFile, "--private-key-file", o.PrivateKeyFile)
	}
	if o.WebOrigin != "" {
		args = append(args, "--web-origin", o.WebOrigin)
	}
	return args, nil
}

// The provider's preview is the public review, not the private offer.
// WSS intentionally exposes fewer fields than QUIC/MASQUE at present;
// do not decode the private offer to manufacture missing public facts.
type STLCarrierReceiver struct {
	Role      string `json:"receiver_role"`
	Underlay  string `json:"receiver_underlay"`
	PrivateIP string `json:"receiver_private_ip"`
}
type STLWSSPreview struct {
	STLCarrierReceiver
	PublicTLS *bool `json:"public_tls"`
}
type STLQUICPreview struct {
	STLCarrierReceiver
	PeerRole           string `json:"peer_role"`
	PeerUnderlay       string `json:"receiver_peer_underlay"`
	PeerPrivateIP      string `json:"receiver_peer_private_ip"`
	UDPPort            uint16 `json:"quic_udp_port"`
	ForwardUDPPort     uint16 `json:"receiver_forward_udp_port"`
	PeerForwardUDPPort uint16 `json:"peer_forward_udp_port"`
	WGListenPort       uint16 `json:"receiver_wireguard_udp_port"`
	WGPeerPort         uint16 `json:"peer_wireguard_udp_port"`
	TLSListener        string `json:"tls_listener_name"`
	Obfuscation        string `json:"obfuscation"`
	PublicHTTP3        *bool  `json:"public_http3"`
}
type STLMASQUEPreview struct {
	LocalUnderlay            string `json:"local_underlay"`
	PeerUnderlay             string `json:"peer_underlay"`
	LocalPrivate             string `json:"local_private"`
	PeerPrivate              string `json:"peer_private"`
	Role                     string `json:"role"`
	TCPPort                  uint16 `json:"tcp_port,omitempty"`
	UDPPort                  uint16 `json:"udp_port,omitempty"`
	Transport                string `json:"transport"`
	TLSServerName            string `json:"tls_server_name"`
	PublicTLS                *bool  `json:"public_tls"`
	ServerTrust              string `json:"server_trust"`
	LocalCertificateRequired *bool  `json:"local_certificate_required"`
}
type STLCarrierPreview struct {
	Schema       int               `json:"schema_version"`
	ID           string            `json:"link_id"`
	Backend      string            `json:"backend"`
	Confirmation string            `json:"confirmation_sha256"`
	Sensitive    bool              `json:"sensitive"`
	WSS          *STLWSSPreview    `json:"wss,omitempty"`
	QUIC         *STLQUICPreview   `json:"quic,omitempty"`
	MASQUE       *STLMASQUEPreview `json:"masque,omitempty"`
}

func decodeCarrierPreview(mode string, raw []byte) (STLCarrierPreview, error) {
	var p STLCarrierPreview
	invalid := diagnostic.Known("stl.carrier.preview", "unknown", errors.New("native carrier public preview is incomplete or unsupported; inspect selected provider and original handoff"))
	// Decode the header separately: additive upstream fields (including
	// a hypothetical nested private payload) cannot populate our output.
	var h struct {
		Schema       int    `json:"schema_version"`
		ID           string `json:"link_id"`
		Backend      string `json:"backend"`
		Confirmation string `json:"confirmation_sha256"`
		Sensitive    bool   `json:"sensitive"`
	}
	if !carrierPairingMode(mode) || json.Unmarshal(raw, &h) != nil || h.Schema != 1 ||
		h.Backend != STLCarrierBackend(mode) || !protocol.ValidSTLLinkID(h.ID) ||
		!protocol.ValidDigest(h.Confirmation) || !h.Sensitive {
		return p, invalid
	}
	p.Schema, p.ID, p.Backend, p.Confirmation, p.Sensitive = h.Schema, h.ID, h.Backend, h.Confirmation, h.Sensitive
	switch mode {
	case "wss":
		var v STLWSSPreview
		if json.Unmarshal(raw, &v) != nil || v.Role == "" || v.Underlay == "" || v.PrivateIP == "" || v.PublicTLS == nil {
			return STLCarrierPreview{}, invalid
		}
		p.WSS = &v
	case "quic":
		var v STLQUICPreview
		if json.Unmarshal(raw, &v) != nil || v.Role == "" || v.Underlay == "" || v.PrivateIP == "" ||
			v.PeerRole == "" || v.PeerUnderlay == "" || v.PeerPrivateIP == "" || v.PublicHTTP3 == nil {
			return STLCarrierPreview{}, invalid
		}
		p.QUIC = &v
	case "masque":
		var v STLMASQUEPreview
		if json.Unmarshal(raw, &v) != nil || v.Role == "" || v.LocalUnderlay == "" || v.PeerUnderlay == "" ||
			v.LocalPrivate == "" || v.PeerPrivate == "" || v.Transport == "" || v.PublicTLS == nil || v.LocalCertificateRequired == nil {
			return STLCarrierPreview{}, invalid
		}
		p.MASQUE = &v
	}
	return p, nil
}

type STLCarrierReceipt struct {
	Schema       int    `json:"schema_version"`
	Operation    string `json:"operation"`
	ID           string `json:"link_id"`
	Changed      *bool  `json:"changed"`
	Sensitive    bool   `json:"sensitive"`
	HandoffFile  string `json:"handoff_file,omitempty"`
	Confirmation string `json:"confirmation_sha256,omitempty"`
}

func decodeCarrierReceipt(raw []byte, op, id, output string) (STLCarrierReceipt, error) {
	var r STLCarrierReceipt
	if json.Unmarshal(raw, &r) != nil || r.Schema != 1 || r.Operation != op ||
		!protocol.ValidSTLLinkID(r.ID) || id != "" && id != r.ID ||
		r.Changed == nil || !r.Sensitive || r.HandoffFile != output ||
		r.Confirmation != "" && !protocol.ValidDigest(r.Confirmation) {
		return STLCarrierReceipt{}, diagnostic.Known("stl.carrier.receipt", "unknown", errors.New("native carrier receipt unconfirmed; preserve original handoff and inspect saved intent"))
	}
	return r, nil
}

// Use the existing verified-binary, redacted native execution boundary.
// The narrow interface allows testing actual command and file selection
// without requiring privileges or implementing a second native engine.
type carrierPairingCaller interface {
	pairingCall(context.Context, io.Reader, ...string) ([]byte, error)
}

// The original native public creator document goes directly to STL.
// Native schema validation, optional fields, defaults, ID allocation and
// protected no-clobber publication remain the provider's responsibility.
func (s STL) CreateCarrier(ctx context.Context, mode string, request io.Reader, output string, local STLCarrierLocalOptions) (STLCarrierReceipt, error) {
	return createCarrier(ctx, s, mode, request, output, local)
}
func createCarrier(ctx context.Context, s carrierPairingCaller, mode string, request io.Reader, output string, local STLCarrierLocalOptions) (STLCarrierReceipt, error) {
	if !carrierPairingMode(mode) || request == nil || !filepath.IsAbs(output) {
		return STLCarrierReceipt{}, errors.New("select a native carrier creator document and absolute handoff destination")
	}
	flags, err := local.args(mode, "create")
	if err != nil {
		return STLCarrierReceipt{}, err
	}
	op := "create-" + mode
	args := append([]string{"link", op, "--stdin", "--output", output}, flags...)
	// Capture only the document the native parser consumes, without
	// interpreting or rebuilding the native configuration. On success
	// bind an explicitly selected Link ID to its receipt; omission lets
	// STL allocate the identity. No second admission parser is involved.
	var consumed bytes.Buffer
	defer func() { clear(consumed.Bytes()) }()
	raw, err := s.pairingCall(ctx, io.TeeReader(request, &consumed), args...)
	if err != nil {
		return STLCarrierReceipt{}, err
	}
	var selected struct {
		ID string `json:"link_id"`
	}
	if json.Unmarshal(consumed.Bytes(), &selected) != nil {
		return STLCarrierReceipt{}, diagnostic.Known("stl.carrier.receipt", "unknown", errors.New("native creator receipt selection unconfirmed; preserve original handoff"))
	}
	return decodeCarrierReceipt(raw, op, selected.ID, output)
}

func previewCarrierFile(ctx context.Context, s carrierPairingCaller, mode string, f io.ReadSeeker) (STLCarrierPreview, error) {
	if !carrierPairingMode(mode) {
		return STLCarrierPreview{}, errors.New("selected native carrier does not use a supported public preview contract")
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return STLCarrierPreview{}, err
	}
	raw, err := s.pairingCall(ctx, f, "link", "preview-"+mode, "--stdin")
	if err != nil {
		return STLCarrierPreview{}, err
	}
	return decodeCarrierPreview(mode, raw)
}

func (s STL) PreviewCarrier(ctx context.Context, mode, path string) (STLCarrierPreview, error) {
	f, err := openSTLHandoff(path)
	if err != nil {
		return STLCarrierPreview{}, err
	}
	defer f.Close()
	return previewCarrierFile(ctx, s, mode, f)
}

func (s STL) ApplyCarrierHandoff(ctx context.Context, mode, action, path string, review STLCarrierPreview, local STLCarrierLocalOptions) (STLCarrierReceipt, error) {
	return applyCarrierHandoff(ctx, s, mode, action, path, review, local)
}

func applyCarrierHandoff(ctx context.Context, s carrierPairingCaller, mode, action, path string, review STLCarrierPreview, local STLCarrierLocalOptions) (STLCarrierReceipt, error) {
	f, err := openSTLHandoff(path)
	if err != nil {
		return STLCarrierReceipt{}, err
	}
	defer f.Close()
	return applyCarrierHandoffReader(ctx, s, mode, action, f, review, local)
}

func applyCarrierHandoffReader(ctx context.Context, s carrierPairingCaller, mode, action string, f io.ReadSeeker, review STLCarrierPreview, local STLCarrierLocalOptions) (STLCarrierReceipt, error) {
	if !carrierPairingMode(mode) || action != "import" && action != "resume" {
		return STLCarrierReceipt{}, errors.New("select native import or sender resume")
	}
	flags, err := local.args(mode, action)
	if err != nil {
		return STLCarrierReceipt{}, err
	}
	current, err := previewCarrierFile(ctx, s, mode, f)
	if err != nil {
		return STLCarrierReceipt{}, err
	}
	if !reflect.DeepEqual(current, review) {
		return STLCarrierReceipt{}, diagnostic.Known("stl.carrier.review", "conflict", errors.New("original protected carrier handoff differs from reviewed selection; preview original file again before an explicit retry"))
	}
	if _, err = f.Seek(0, io.SeekStart); err != nil {
		return STLCarrierReceipt{}, err
	}
	// The provider checks the confirmation against the bytes it actually
	// consumes. Resume uses the original sender intent, not the receiver.
	op := action + "-" + mode
	args := append([]string{"link", op, "--stdin", "--confirm", review.Confirmation}, flags...)
	raw, err := s.pairingCall(ctx, f, args...)
	if err != nil {
		return STLCarrierReceipt{}, err
	}
	return decodeCarrierReceipt(raw, op, review.ID, "")
}

// A saved public projection does not claim NODRIX ownership or any
// current native runtime state. Pending/absent records have no committed
// backend identity. Keep them observable for original-handoff recovery.
type STLProtectedIntent struct {
	SelectedBackend string         `json:"selected_backend"`
	Intent          stlSavedIntent `json:"intent"`
}

func (s STL) ReadCarrierIntent(ctx context.Context, mode, id string) (STLProtectedIntent, error) {
	if STLCarrierBackend(mode) == "" {
		return STLProtectedIntent{}, errors.New("unknown native carrier selection")
	}
	return s.ReadProtectedIntent(ctx, mode, id)
}

// ReadProtectedIntent is also valid for a pending/removed Quick Link.
// Do not require live activation or read any protected credential.
func (s STL) ReadProtectedIntent(ctx context.Context, mode, id string) (STLProtectedIntent, error) {
	backend := protectedBackend(mode)
	if backend == "" {
		return STLProtectedIntent{}, errors.New("unknown native carrier selection")
	}
	i, err := s.savedIntent(ctx, id)
	if err != nil {
		return STLProtectedIntent{}, err
	}
	if i.Link != nil && i.Link.Backend != backend {
		return STLProtectedIntent{}, ErrForeign
	}
	return STLProtectedIntent{backend, i}, nil
}

// Keep the provider's evidence class explicit. QUIC reports equal saved
// records at observation boundaries, not a canonical lease; Spoof need
// not publish a local activation transition. Do not loosen the existing
// managed adapter's lease/ownership proof to make those modes appear ready.
type STLCarrierStatus struct {
	SelectedBackend          string                 `json:"selected_backend"`
	Intent                   stlSavedIntent         `json:"intent"`
	Consistency              string                 `json:"saved_observation_consistency"`
	InterfaceVerified        bool                   `json:"interface_verified"`
	LocalActivation          *stlLocalActivation    `json:"local_activation,omitempty"`
	Connectivity             string                 `json:"connectivity,omitempty"`
	LocalActivationSupported *bool                  `json:"local_activation_supported,omitempty"`
	TXQueue                  *stlTXQueueObservation `json:"tx_queue,omitempty"`
	WSS                      *stlWSSStatus          `json:"wss_state,omitempty"`
	QUIC                     *stlQUICStatus         `json:"quic_state,omitempty"`
	MASQUE                   *stlMASQUEStatus       `json:"masque_state,omitempty"`
	MASQUEMTU                *stlMASQUEMTUStatus    `json:"masque_mtu,omitempty"`
	Spoof                    *stlSpoofStatus        `json:"spoof_state,omitempty"`
}

func projectCarrierStatus(v STLProtectedIntent, status stlResult) (STLCarrierStatus, error) {
	i := v.Intent
	if i.State != "committed" || i.Link == nil || i.Link.ProviderIdentity == (stlProviderIdentity{}) ||
		i.Link.Backend != v.SelectedBackend || !status.MachineDecoded || status.Schema != 1 ||
		status.Link.ID != i.ID || status.Link.Backend != i.Link.Backend || status.Link.Encapsulation != i.Link.Encapsulation ||
		status.Link.ProviderIdentity != i.Link.ProviderIdentity || status.Link.DesiredLifecycle != i.Link.DesiredLifecycle ||
		status.Link.Local != i.Link.Local || status.Link.Peer != i.Link.Peer || status.Link.ThroughputInterface != i.Link.ThroughputInterface || !stlStatusOK(status) {
		return STLCarrierStatus{}, ErrForeign
	}
	if status.SavedConsistency != "canonical_link_lease" &&
		!(v.SelectedBackend == "wireguard-quic" && status.SavedConsistency == "same_saved_record_at_boundaries") {
		return STLCarrierStatus{}, diagnostic.Known("stl.carrier.status", "unknown", errors.New("native carrier observation consistency unconfirmed"))
	}
	o := STLCarrierStatus{SelectedBackend: v.SelectedBackend, Intent: i, Consistency: status.SavedConsistency,
		InterfaceVerified: status.Verified, LocalActivation: status.LocalActivation, Connectivity: status.Connectivity}
	o.attachNativeDiagnostics(status)
	return o, nil
}

func (s STL) ObserveCarrier(ctx context.Context, mode, id string) (STLCarrierStatus, error) {
	v, err := s.ReadCarrierIntent(ctx, mode, id)
	if err != nil {
		return STLCarrierStatus{}, err
	}
	if v.Intent.Link == nil {
		return STLCarrierStatus{}, diagnostic.Known("stl.carrier.status", "not_found", errors.New("no committed native carrier; inspect saved intent for pending or removal evidence"))
	}
	status, err := s.call(ctx, nil, "link", "status", id)
	if err != nil {
		return STLCarrierStatus{}, err
	}
	return projectCarrierStatus(v, status)
}
