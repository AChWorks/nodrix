// Package protocol defines the experimental versioned management contract.
// The external public API remains subject to compatibility/security review.
package protocol

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

const Version = 1

// IDs are used as stable identifiers, not filesystem paths. STL Link IDs
// follow upstream's intrinsic format; other instance IDs use a unit-safe name.
var idPattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]*$`)
var linkPattern = regexp.MustCompile(`^lnk_[0-9a-f]{32}$`)

func ValidID(s string) bool        { return idPattern.MatchString(s) }
func ValidSTLLinkID(s string) bool { return linkPattern.MatchString(s) }
func Digest(b []byte) string       { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }
func ValidDigest(s string) bool {
	b, e := hex.DecodeString(s)
	return e == nil && len(b) == sha256.Size && strings.ToLower(s) == s
}

const (
	BackhaulTCP    = "tcp"
	BackhaulServer = "server"
	BackhaulClient = "client"
)

type Link struct {
	UnderlayLocal string          `json:"underlay_local"`
	UnderlayPeer  string          `json:"underlay_peer"`
	Local         string          `json:"local"`
	Peer          string          `json:"peer"`
	Backend       string          `json:"backend"`
	Key           *uint32         `json:"key,omitempty"`
	UDPPort       uint16          `json:"udp_port,omitempty"`
	WireGuard     *WireGuardLink  `json:"wireguard,omitempty"`
	IPsec         *STLIPsecLink   `json:"ipsec,omitempty"`
	Carrier       *STLCarrierLink `json:"carrier,omitempty"`
	Native        *STLPlainConfig `json:"native,omitempty"`
}
type Backhaul struct {
	Role       string                `json:"role"`
	Transport  string                `json:"transport"`
	Tunnel     string                `json:"tunnel"`
	Entry      string                `json:"entry,omitempty"`
	Backend    string                `json:"backend,omitempty"`
	Credential string                `json:"credential"`
	UDP        bool                  `json:"udp,omitempty"`
	TLS        *BackhaulTLS          `json:"tls,omitempty"`
	Native     *BackhaulNativeConfig `json:"native,omitempty"`
}

// LogicalAddress is a stable, separately managed IPv4 loopback host address.
// Its lifecycle is independent of any individual tunnel or route.
type LogicalAddress struct {
	IP string `json:"ip"`
}

// RouteBinding is one explicit native IPv4 host route to a logical peer.
// The source may be NODRIX-managed or externally provisioned. The route
// adapter does not change it. Independent metrics allow staged alternatives.
type RouteBinding struct {
	LinkID        string         `json:"link_id,omitempty"`
	AttachmentRef *AttachmentRef `json:"attachment,omitempty"`
	Source        string         `json:"source"`
	Destination   string         `json:"destination"`
	Metric        *uint32        `json:"metric"`
}

// AttachmentRef identifies a node-local engine resource, not a kernel
// device name or a grant of ownership. The configured provider must verify
// the native attachment independently.
type AttachmentRef struct {
	Engine   string `json:"engine"`
	Instance string `json:"instance"`
}

func (a AttachmentRef) Key() string { return a.Engine + ":" + a.Instance }

func (a AttachmentRef) Valid() bool {
	return ValidID(a.Engine) && ValidID(a.Instance) &&
		(a.Engine != "stl" || ValidSTLLinkID(a.Instance))
}

// Attachment projects either wire representation onto the same resource
// identity. This projection must never replace stored specs/fingerprints.
func (r RouteBinding) Attachment() AttachmentRef {
	if r.AttachmentRef != nil {
		return *r.AttachmentRef
	}
	return AttachmentRef{Engine: "stl", Instance: r.LinkID}
}

func (r RouteBinding) ValidAttachment() bool {
	if r.AttachmentRef != nil {
		return r.LinkID == "" && r.AttachmentRef.Valid()
	}
	return ValidSTLLinkID(r.LinkID)
}

func (r Resource) UsesTypedAttachment() bool {
	return r.Route != nil && r.Route.AttachmentRef != nil
}

// Include the guard: it is an independent exact managed specification
// even when the target uses the historical representation.
func (c Command) UsesTypedAttachment() bool {
	return c.Resource.UsesTypedAttachment() ||
		(c.RouteTransition != nil && c.RouteTransition.Guard.UsesTypedAttachment())
}

type Resource struct {
	Relay    *ManagedRelay    `json:"relay,omitempty"`
	Engine   string           `json:"engine"`
	Instance string           `json:"instance"`
	Link     *Link            `json:"link,omitempty"`
	Backhaul *Backhaul        `json:"backhaul,omitempty"`
	Route    *RouteBinding    `json:"route,omitempty"`
	Address  *LogicalAddress  `json:"address,omitempty"`
	Probe    *ProbeDefinition `json:"probe,omitempty"`
	FRP      *FRP             `json:"frp,omitempty"`
}

func (r Resource) Key() string { return r.Engine + ":" + r.Instance }
func (r Resource) Validate() error {
	if !ValidID(r.Instance) {
		return errors.New("invalid instance identity")
	}
	if r.Engine != "relay" && r.Relay != nil {
		return errors.New("relay payload requires the relay adapter")
	}
	if r.Engine != "probe" && r.Probe != nil {
		return errors.New("probe definition belongs to a monitoring resource")
	}
	if r.Engine != "frp" && r.FRP != nil {
		return errors.New("FRP payload belongs to an FRP resource")
	}
	switch r.Engine {
	case "relay":
		if r.Relay == nil || r.Link != nil || r.Backhaul != nil || r.Route != nil || r.Address != nil {
			return errors.New("exact managed relay payload required")
		}
		return r.Relay.Validate()
	case "frp":
		if r.FRP == nil || r.Link != nil || r.Backhaul != nil || r.Route != nil || r.Address != nil {
			return errors.New("exact FRP endpoint payload required")
		}
		return r.FRP.Validate()
	case "probe":
		if r.Probe == nil || r.Link != nil || r.Backhaul != nil || r.Route != nil || r.Address != nil || r.Probe.Spec.ID != r.Instance {
			return errors.New("exact monitoring definition and resource identity required")
		}
		return r.Probe.Validate()
	case "stl":
		if !ValidSTLLinkID(r.Instance) || r.Link == nil || r.Backhaul != nil || r.Route != nil || r.Address != nil {
			return errors.New("STL link identity or payload invalid")
		}
		l := r.Link
		if l.IsCarrier() {
			return l.validateCarrier()
		}
		if l.Carrier != nil {
			return errors.New("carrier configuration belongs to its native carrier mode")
		}
		if l.IsIPsec() {
			return l.validateIPsec()
		}
		if l.IPsec != nil {
			return errors.New("IPsec public identity belongs to IPsec")
		}
		if l.Backend != STLModeWireGuard && !slices.Contains(STLPlainModes(), l.Backend) {
			return errors.New("native STL adapter does not implement this backend")
		}
		if l.Backend == STLModeWireGuard {
			if l.WireGuard == nil || l.Key != nil || l.Native != nil && l.Native.GRE != nil || l.UDPPort != 0 {
				return errors.New("native WireGuard requires its public peer configuration, not GRE options")
			}
			if err := l.validateNativeTuning(); err != nil {
				return err
			}
			if err := l.WireGuard.Validate(); err != nil {
				return err
			}
		} else if l.WireGuard != nil {
			return errors.New("WireGuard configuration belongs to native WireGuard")
		}
		if l.Backend != STLModeWireGuard {
			if err := l.validatePlain(); err != nil {
				return err
			}
		}
		if err := ValidateSTLIPv4Endpoints(l.UnderlayLocal, l.UnderlayPeer, l.Local, l.Peer); err != nil {
			return err
		}
	case "backhaul":
		if r.Backhaul == nil || r.Link != nil || r.Route != nil || r.Address != nil {
			return errors.New("Backhaul payload required")
		}
		return r.Backhaul.Validate()
	case "address":
		if r.Address == nil || r.Link != nil || r.Backhaul != nil || r.Route != nil {
			return errors.New("logical address payload required")
		}
		a, e := netip.ParseAddr(r.Address.IP)
		if e != nil || !a.Is4() || !a.IsGlobalUnicast() {
			return errors.New("logical address requires unicast IPv4")
		}
	case "route":
		if r.Route == nil || r.Route.Metric == nil || r.Link != nil || r.Backhaul != nil || r.Address != nil || !r.Route.ValidAttachment() || r.Route.Attachment().Key() == r.Key() {
			return errors.New("native route requires exactly one valid, non-self attachment identity")
		}
		a, e := netip.ParseAddr(r.Route.Source)
		b, f := netip.ParseAddr(r.Route.Destination)
		if e != nil || f != nil || !a.Is4() || !b.Is4() || !a.IsGlobalUnicast() || !b.IsGlobalUnicast() || a == b {
			return errors.New("route binding requires distinct unicast IPv4 logical addresses")
		}
	default:
		return errors.New("engine adapter not implemented")
	}
	return nil
}

// ParseBindEndpoint represents a native TCP/UDP bind profile.
// Its upstream calls use the generic "tcp"/"udp" network, not a guaranteed
// family-exclusive socket. All unspecified forms therefore mean a wildcard
// claim, potentially covering both families. Actual family availability is
// an installed-runtime property, not an assertion made by this parser.
func ParseBindEndpoint(v string) (netip.AddrPort, error) {
	host, port, err := net.SplitHostPort(v)
	if err != nil {
		return netip.AddrPort{}, err
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil || n == 0 {
		return netip.AddrPort{}, errors.New("invalid bind port")
	}
	if host == "" {
		host = "::"
	}
	a, err := netip.ParseAddr(host)
	if err != nil || a.Zone() != "" {
		return netip.AddrPort{}, errors.New("bind requires numeric unscoped IP or wildcard")
	}
	a = a.Unmap()
	if a.IsMulticast() {
		return netip.AddrPort{}, errors.New("multicast bind is not a managed TCP/UDP listener")
	}
	if a.IsUnspecified() {
		a = netip.IPv6Unspecified()
	}
	return netip.AddrPortFrom(a, uint16(n)), nil
}

func BindEndpointsOverlap(a, b netip.AddrPort) bool {
	return a.IsValid() && b.IsValid() && a.Port() == b.Port() &&
		(a.Addr().IsUnspecified() || b.Addr().IsUnspecified() || a.Addr() == b.Addr())
}

// CanonicalNumericEndpoint is the shared identity of a concrete numeric
// Backhaul endpoint. Check the zone before Unmap (which can discard it)
// and address class afterward (mapped wildcard/multicast are not peers).
// This is not a bind parser, DNS resolver, or proof of reachability.
func CanonicalNumericEndpoint(v netip.AddrPort) (netip.AddrPort, bool) {
	if !v.IsValid() || v.Port() == 0 || v.Addr().Zone() != "" {
		return netip.AddrPort{}, false
	}
	a := v.Addr().Unmap()
	if a.IsUnspecified() || a.IsMulticast() {
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(a, v.Port()), true
}

// ParseNumericEndpoint accepts the numeric host:port syntax of managed
// destinations, preserving address equivalence without rewriting intent.
func ParseNumericEndpoint(v string) (netip.AddrPort, bool) {
	host, port, err := net.SplitHostPort(v)
	if err != nil {
		return netip.AddrPort{}, false
	}
	a, err := netip.ParseAddr(host)
	if err != nil {
		return netip.AddrPort{}, false
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil {
		return netip.AddrPort{}, false
	}
	return CanonicalNumericEndpoint(netip.AddrPortFrom(a, uint16(n)))
}

// Validate destination syntax, not DNS availability or a peer's health.
// DNS lookup belongs to the engine at connection time (including reconnect).
func dialEndpoint(v string) bool {
	host, port, err := net.SplitHostPort(v)
	if err != nil || host == "" {
		return false
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil || n == 0 {
		return false
	}
	if a, err := netip.ParseAddr(host); err == nil {
		_, ok := CanonicalNumericEndpoint(netip.AddrPortFrom(a, uint16(n)))
		return ok
	}
	// An ASCII DNS hostname (including single-label and absolute names).
	// Do not resolve it centrally or turn transient DNS errors into a
	// permanent compatibility restriction. Exclude configuration syntax.
	host = strings.TrimSuffix(host, ".")
	if len(host) == 0 || len(host) > 253 {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}

type Command struct {
	WriterGeneration         string                          `json:"writer_generation,omitempty"`
	Version                  int                             `json:"version"`
	ID                       string                          `json:"id"`
	Node                     string                          `json:"node"`
	Epoch                    string                          `json:"epoch"`
	Fence                    int64                           `json:"fence"`
	Actor                    string                          `json:"actor"`
	Action                   string                          `json:"action"`
	Resource                 Resource                        `json:"resource"`
	PreviousProbeRevision    string                          `json:"previous_probe_revision,omitempty"`
	RepairRevision           string                          `json:"repair_revision,omitempty"`
	Path                     *PathTask                       `json:"path_workload,omitempty"`
	RouteTransition          *RouteTransition                `json:"route_transition,omitempty"`
	EngineMigration          *EngineMigration                `json:"engine_migration,omitempty"`
	InstanceLifecycle        *InstanceLifecycleSelection     `json:"instance_lifecycle,omitempty"`
	CertificateApplication   *CertificateApplication         `json:"certificate_application,omitempty"`
	CertificateRecovery      *CertificateRecovery            `json:"certificate_recovery,omitempty"`
	STLTuning                *STLTuning                      `json:"stl_tuning,omitempty"`
	QuickPairing             *STLQuickPairingOperation       `json:"quick_pairing,omitempty"`
	ConfigurationApplication *NativeConfigurationApplication `json:"configuration_application,omitempty"`
	ConfigurationRecovery    *NativeConfigurationRecovery    `json:"configuration_recovery,omitempty"`
	CreationMaterial         *CreationMaterial               `json:"creation_material,omitempty"`
	CreationCleanup          *CreationCleanupSelection       `json:"creation_cleanup,omitempty"`
}

// Distinct wire actions prevent a direct-only Controller from stripping
// the optional translated service fields and dispatching different traffic.
const PathDirectAction = "path_measure"
const PathServiceAction = "path_service_measure"

func (c Command) IsPathWorkload() bool {
	return c.Action == PathDirectAction || c.Action == PathServiceAction
}

func (c Command) Validate() error {
	if c.Version != c.WireVersion() || !ValidID(c.ID) || !ValidID(c.Node) || !ValidID(c.Epoch) || c.Fence < 0 || c.Actor == "" || !ValidWriterGeneration(c.WriterGeneration) {
		return errors.New("invalid operation envelope")
	}
	if c.Resource.Engine == "relay" && !slices.Contains([]string{"ensure", "remove", "reconcile", "inspect", "takeover", "release"}, c.Action) {
		return errors.New("unsupported relay operation")
	}
	if err := c.validateCreationMaterial(); err != nil {
		return err
	}
	if err := c.validateCreationCleanup(); err != nil {
		return err
	}
	if err := c.validateNativeConfiguration(); err != nil {
		return err
	}
	if c.QuickPairing != nil {
		return c.validateQuickPairing(false)
	}
	if c.IsPathWorkload() {
		if c.Path == nil || c.Path.Validate() != nil || c.Action != c.Path.Action() || c.ID != c.Path.OperationID() || c.Node != c.Path.Endpoint().Node || c.Fence != 0 || c.Resource != (Resource{}) || c.PreviousProbeRevision != "" || c.RepairRevision != "" || c.RouteTransition != nil || c.EngineMigration != nil || c.InstanceLifecycle != nil || c.CertificateApplication != nil || c.CertificateRecovery != nil || c.STLTuning != nil {
			return errors.New("invalid exact coordinated measurement command")
		}
		for _, d := range c.Path.Endpoint().Dependencies {
			if d.Epoch != c.Epoch {
				return errors.New("path dependency epoch mismatch")
			}
		}
		return nil
	}
	if c.Path != nil {
		return errors.New("path workload requires its typed action")
	}
	switch c.Action {
	case "ensure", "adopt", "inspect", "remove", "takeover", "release", "reconcile", "measure", "repair", "start", "stop", "restart", "detach", RoutePrepareAction, RouteSwitchAction, EngineMigrateAction, CertificateApplyAction, STLTuneAction, NativeConfigurationAction:
	default:
		return errors.New("unknown typed operation")
	}
	if err := c.validateSTLTuning(); err != nil {
		return err
	}
	if err := c.validateCertificateApplication(); err != nil {
		return err
	}
	if err := c.validateInstanceLifecycle(); err != nil {
		return err
	}
	if c.Action == EngineMigrateAction {
		if c.EngineMigration == nil || c.EngineMigration.Validate(c.Resource) != nil {
			return errors.New("exact native engine migration selection required")
		}
	} else if c.EngineMigration != nil {
		return errors.New("unexpected native engine migration selection")
	}
	if c.IsRouteTransition() {
		if c.RouteTransition == nil {
			return errors.New("typed route transition required")
		}
		if err := c.RouteTransition.Validate(c.Resource, c.Action); err != nil {
			return err
		}
	} else if c.RouteTransition != nil {
		return errors.New("unexpected route transition")
	}
	if c.Action == "repair" {
		if !ValidDigest(c.RepairRevision) || c.Resource.Engine == "probe" {
			return errors.New("repair requires the exact managed native revision")
		}
	} else if c.RepairRevision != "" {
		return errors.New("repair revision applies only to repair")
	}
	if c.PreviousProbeRevision != "" && (c.Resource.Engine != "probe" || !ValidDigest(c.PreviousProbeRevision) ||
		!slices.Contains([]string{"ensure", "adopt", "remove", "measure"}, c.Action)) {
		return errors.New("previous probe revision applies to an exact monitoring configuration mutation")
	}
	if c.Action == "measure" {
		switch c.Resource.Engine {
		case "probe":
			if !ValidDigest(c.PreviousProbeRevision) {
				return errors.New("measurement requires an exact effective probe revision")
			}
		case "stl":
			// The selected managed specification and authority fence bind
			// the native link diagnosis; no probe definition is required.
		default:
			return errors.New("native measurement capability not implemented for selected resource; use an applicable probe")
		}
	}
	return c.Resource.Validate()
}

// Local operation identity is independent of any Controller generation.
// Keep the historical remote generation valid for evidence reconciliation;
// current remote admission is a separate Agent/Controller decision.
func (c Command) ValidateSource(source string) error {
	if source != "local" && source != "remote" {
		return errors.New("invalid evidence source")
	}
	if source == "local" && c.Resource.Engine == "relay" && c.Action == "ensure" && c.Actor != "local-recovery:boot" {
		return errors.New("relay endpoints require authenticated Controller selection")
	}
	if source == "local" && c.CreationMaterial != nil {
		return errors.New("generated material requires authenticated central workflow admission")
	}
	if source == "local" && c.CreationCleanup != nil {
		return errors.New("guarded cleanup requires central workflow admission")
	}
	if source == "local" && c.WriterGeneration != "" {
		return errors.New("local command must have an empty writer generation")
	}
	return nil
}

func (c Command) Scope() string {
	if c.IsPathWorkload() && c.Path != nil {
		return c.Path.Scope()
	}
	return c.Resource.Key()
}
func (c Command) Fingerprint() string { b, _ := json.Marshal(c); return Digest(b) }

type Receipt struct {
	Version                       int                    `json:"version"`
	ID                            string                 `json:"id"`
	Node                          string                 `json:"node"`
	Epoch                         string                 `json:"epoch"`
	Fence                         int64                  `json:"fence"`
	CurrentFence                  int64                  `json:"current_fence"`
	LocalAuthority                bool                   `json:"local_authority"`
	Fingerprint                   string                 `json:"fingerprint"`
	Actor                         string                 `json:"actor"`
	Resource                      string                 `json:"resource"`
	State                         string                 `json:"state"`
	Detail                        string                 `json:"detail"`
	Observed                      string                 `json:"observed,omitempty"`
	DesiredLifecycle              string                 `json:"desired_lifecycle,omitempty"`
	NativeLifecycle               string                 `json:"native_lifecycle,omitempty"`
	LifecycleRevision             string                 `json:"lifecycle_revision,omitempty"`
	NativeInstanceIdentity        string                 `json:"native_instance_identity,omitempty"`
	NativeInstanceRevision        string                 `json:"native_instance_revision,omitempty"`
	PreviousCertificateGeneration string                 `json:"previous_certificate_generation,omitempty"`
	ProbeRevision                 string                 `json:"probe_revision,omitempty"`
	ProbeResult                   *ProbeAttempt          `json:"probe_result,omitempty"`
	LinkDiagnosis                 *LinkDiagnosisAttempt  `json:"link_diagnosis,omitempty"`
	PathResult                    *PathAttempt           `json:"path_result,omitempty"`
	RouteTransition               *RouteTransitionResult `json:"route_transition,omitempty"`
	QuickPairingResource          *Resource              `json:"quick_pairing_resource,omitempty"`
	CreationNativeIdentity        string                 `json:"creation_native_identity,omitempty"`
	CreationNativeRevision        string                 `json:"creation_native_revision,omitempty"`
	EnsureContinuity              string                 `json:"ensure_continuity,omitempty"`
}

func NewReceipt(c Command, state, detail string) Receipt {
	return Receipt{Version: Version, ID: c.ID, Node: c.Node, Epoch: c.Epoch, Fence: c.Fence, CurrentFence: c.Fence, Fingerprint: c.Fingerprint(), Actor: c.Actor, Resource: c.Scope(), State: state, Detail: detail}
}
func (r Receipt) Match(c Command) bool {
	return r.Version == Version && r.ID == c.ID && r.Node == c.Node && r.Epoch == c.Epoch && r.Fence == c.Fence && r.Fingerprint == c.Fingerprint() && r.Actor == c.Actor && r.Resource == c.Scope()
}

// Equal compares the same typed receipt across serialization/replay.
func (r Receipt) Equal(other Receipt) bool {
	a, b := r.ProbeResult, other.ProbeResult
	x, y := r.LinkDiagnosis, other.LinkDiagnosis
	p, q := r.PathResult, other.PathResult
	u, v := r.RouteTransition, other.RouteTransition
	j, k := r.QuickPairingResource, other.QuickPairingResource
	r.QuickPairingResource, other.QuickPairingResource = nil, nil
	r.RouteTransition, other.RouteTransition = nil, nil
	r.PathResult, other.PathResult = nil, nil
	r.ProbeResult, other.ProbeResult = nil, nil
	r.LinkDiagnosis, other.LinkDiagnosis = nil, nil
	if r != other {
		return false
	}
	if a == nil && b == nil && x == nil && y == nil && p == nil && q == nil && u == nil && v == nil && j == nil && k == nil {
		return true
	}
	left, le := json.Marshal(struct {
		Probe *ProbeAttempt
		Link  *LinkDiagnosisAttempt
		Path  *PathAttempt
		Route *RouteTransitionResult
		Pair  *Resource
	}{a, x, p, u, j})
	right, re := json.Marshal(struct {
		Probe *ProbeAttempt
		Link  *LinkDiagnosisAttempt
		Path  *PathAttempt
		Route *RouteTransitionResult
		Pair  *Resource
	}{b, y, q, v, k})
	return le == nil && re == nil && string(left) == string(right)
}

func (r Receipt) Validate() error {
	if (r.CreationNativeIdentity != "" || r.CreationNativeRevision != "") && (!ValidDigest(r.CreationNativeIdentity) || !ValidDigest(r.CreationNativeRevision)) {
		return errors.New("invalid fresh creation proof")
	}
	if r.ProbeRevision != "" && !ValidDigest(r.ProbeRevision) {
		return errors.New("invalid monitoring configuration revision")
	}

	if r.Observed != "" && r.Observed != "present" && r.Observed != "absent" {
		return errors.New("invalid observation")
	}
	if r.CurrentFence < 0 {
		return errors.New("invalid current fence")
	}

	switch r.State {
	case "verified", "rejected", "uncertain":
	default:
		return fmt.Errorf("invalid receipt state")
	}
	return nil
}

// ValidateFor binds authority transitions to the admitted action. Historical
// rejected stale commands may legitimately observe a different current fence.
func (r Receipt) ValidateFor(c Command, source string) error {
	if e := r.Validate(); e != nil {
		return e
	}
	if !r.Match(c) {
		return errors.New("receipt identity mismatch")
	}
	if e := c.ValidateSource(source); e != nil {
		return e
	}
	if e := r.validateCreationProof(c, source); e != nil {
		return e
	}
	if e := r.validateQuickPairing(c); e != nil {
		return e
	}
	if e := r.validateCertificateApplication(c); e != nil {
		return e
	}
	if e := r.validateInstanceLifecycle(c); e != nil {
		return e
	}
	if r.RouteTransition != nil {
		if r.State != "verified" || r.RouteTransition.ValidateFor(c, r.Observed) != nil {
			return errors.New("invalid typed route transition evidence")
		}
	} else if c.Action == RoutePrepareAction && r.State == "verified" {
		return errors.New("verified preparation requires typed native evidence")
	}
	if c.IsPathWorkload() {
		if c.Path == nil || c.Validate() != nil || source != "remote" || r.CurrentFence != 0 || r.LocalAuthority || r.Observed != "" || r.ProbeRevision != "" || r.ProbeResult != nil || r.LinkDiagnosis != nil {
			return errors.New("invalid coordinated measurement receipt scope")
		}
		if r.PathResult != nil {
			if r.State != "verified" || r.PathResult.Validate(*c.Path) != nil {
				return errors.New("invalid typed workload result")
			}
		} else if r.State == "verified" {
			return errors.New("completed workload lacks attempt evidence")
		}
		return nil
	}
	if r.PathResult != nil {
		return errors.New("unexpected workload receipt")
	}
	if r.ProbeRevision != "" && (c.Resource.Engine != "probe" || !ValidDigest(r.ProbeRevision)) {
		return errors.New("invalid monitoring configuration revision")
	}
	if r.ProbeResult != nil {
		if c.Action != "measure" || c.Resource.Probe == nil || r.State != "verified" || r.Observed != "" ||
			r.ProbeRevision != c.PreviousProbeRevision || r.ProbeResult.ConfigurationRevision != r.ProbeRevision ||
			r.ProbeResult.StartedAt.IsZero() || r.ProbeResult.ObservedAt.IsZero() ||
			r.ProbeResult.Validate(c.Resource.Probe.Spec) != nil {
			return errors.New("measurement receipt does not bind an exact completed probe attempt")
		}
	} else if c.Action == "measure" && c.Resource.Engine == "probe" && r.State == "verified" {
		return errors.New("completed measurement lacks typed probe result")
	}
	if r.LinkDiagnosis != nil {
		if c.Action != "measure" || c.Resource.Engine != "stl" || r.State != "verified" || r.Observed != "" ||
			r.ProbeResult != nil || r.ProbeRevision != "" || r.LinkDiagnosis.Validate(c.Resource) != nil {
			return errors.New("measurement receipt does not bind an exact native link diagnosis")
		}
	}
	if c.Action == "measure" && r.State == "verified" && r.ProbeResult == nil && r.LinkDiagnosis == nil {
		return errors.New("completed measurement lacks typed result")
	}
	if r.State != "verified" {
		return nil
	}
	if c.Resource.Engine == "probe" && slices.Contains([]string{"ensure", "adopt", "remove"}, c.Action) &&
		r.ProbeRevision != c.Fingerprint() {
		return errors.New("verified probe configuration requires the exact committed revision")
	}
	switch c.Action {
	case "takeover", "release":
		if source != "local" || r.CurrentFence <= c.Fence || r.CurrentFence-c.Fence != 1 || r.LocalAuthority != (c.Action == "takeover") {
			return errors.New("invalid local authority transition")
		}
		if c.Action == "release" && r.Observed == "" {
			return errors.New("authority return needs exact observed state")
		}
	default:
		if r.CurrentFence != c.Fence {
			return errors.New("verified result has wrong fence")
		}
		if source == "remote" && r.LocalAuthority && !c.ReadOnlyOperation() {
			return errors.New("remote mutation under local authority")
		}
	}
	// Central desired state is advanced only by a verified mutation with
	// the corresponding exact observation. Old local history predating
	// structured observations can still be uploaded as historical evidence;
	// it does not establish central desired state.
	switch c.Action {
	case RouteSwitchAction:
		if c.RouteTransition == nil || (c.RemovesResource() && r.Observed != "absent") || (!c.RemovesResource() && r.Observed != "present") {
			return errors.New("verified transition requires exact local effect readback")
		}
	case "repair", EngineMigrateAction, CertificateApplyAction, STLTuneAction, NativeConfigurationAction:
		if r.Observed != "present" {
			return errors.New("verified native effect requires exact present observation")
		}
	case "ensure", "adopt":
		if r.Observed != "present" && (source == "remote" || r.Observed != "") {
			return errors.New("verified creation requires exact present observation")
		}
	case "remove":
		if r.Observed != "absent" && (source == "remote" || r.Observed != "") {
			return errors.New("verified removal requires exact absent observation")
		}
	}
	return nil
}

// ValidJoinSecret retains the existing Controller join admission condition.
// Local enrollment preparation can diagnose the same condition before
// transferring a registration. No new credential policy is introduced.
func ValidJoinSecret(secret string) bool { return len(secret) >= 32 }

type NodeRegistration struct {
	Node              string `json:"node"`
	CertificateSHA256 string `json:"certificate_sha256"`
	JoinSHA256        string `json:"join_sha256"`
	ExpiresAt         string `json:"expires_at,omitempty" jsonschema:"Optional one-use enrollment deadline in RFC3339; omit for no deadline. Independent of TLS certificate validity."`
}
type Join struct {
	FreshEnrollment  bool   `json:"fresh_enrollment,omitempty"`
	WriterGeneration string `json:"writer_generation,omitempty"`
	Version          int    `json:"version"`
	Node             string `json:"node"`
	Epoch            string `json:"epoch"`
	Secret           string `json:"secret"`
}
type JoinResult struct {
	// InitialWriter is a selection only. No enrollment or session was granted.
	InitialWriter         string   `json:"initial_writer,omitempty"`
	CredentialRenewal     bool     `json:"credential_renewal,omitempty"`
	ProtectedHandoff      bool     `json:"protected_handoff,omitempty"`
	WriterGeneration      string   `json:"writer_generation,omitempty"`
	Version               int      `json:"version"`
	Node                  string   `json:"node"`
	Epoch                 string   `json:"epoch"`
	ProbeControl          bool     `json:"probe_control,omitempty"`
	ProbeCatalog          bool     `json:"probe_catalog,omitempty"`
	LinkDiagnosis         bool     `json:"link_diagnosis,omitempty"`
	PathWorkload          bool     `json:"path_workload,omitempty"`
	PathService           bool     `json:"path_service,omitempty"`
	NativeRepair          bool     `json:"native_repair,omitempty"`
	RouteTransition       bool     `json:"route_transition,omitempty"`
	RouteCancellation     bool     `json:"route_cancellation,omitempty"`
	RouteRecovery         bool     `json:"route_recovery,omitempty"`
	TypedRouteAttachment  bool     `json:"typed_route_attachment,omitempty"`
	ResourceFeatures      []string `json:"resource_features,omitempty"`
	AgentRuntime          bool     `json:"agent_runtime,omitempty"`
	TelemetryRuntime      bool     `json:"telemetry_runtime,omitempty"`
	TelemetryChanges      bool     `json:"telemetry_changes,omitempty"`
	ManagementPaths       bool     `json:"management_paths,omitempty"`
	ManagementChanges     bool     `json:"management_changes,omitempty"`
	AgentUpdate           bool     `json:"agent_update,omitempty"`
	AgentUpdateResolution bool     `json:"agent_update_resolution,omitempty"`
	GuidedUpdates         bool     `json:"guided_updates,omitempty"`
	PathSTLNativeReport   bool     `json:"path_stl_native_report,omitempty"`
	PathToolReport        bool     `json:"path_tool_report,omitempty"`
}

// PollRequest reports the configured adapter set, not engine health,
// installed-version qualification, authorization or a compatibility promise.
// An empty array is valid for a management-only node.
type PollRequest struct {
	ProtectedHandoff     bool                `json:"protected_handoff,omitempty"`
	WriterGeneration     string              `json:"writer_generation,omitempty"`
	Version              int                 `json:"version"`
	Node                 string              `json:"node"`
	Epoch                string              `json:"epoch"`
	ConfiguredAdapters   []string            `json:"configured_adapters"`
	ProbeControl         bool                `json:"probe_control,omitempty"`
	ProbeCatalog         bool                `json:"probe_catalog,omitempty"`
	ProbeCatalogDigest   string              `json:"probe_catalog_digest,omitempty"`
	LinkDiagnosis        bool                `json:"link_diagnosis,omitempty"`
	PathWorkload         bool                `json:"path_workload,omitempty"`
	PathService          bool                `json:"path_service,omitempty"`
	NativeRepair         bool                `json:"native_repair,omitempty"`
	RouteTransition      bool                `json:"route_transition,omitempty"`
	RouteCancellation    bool                `json:"route_cancellation,omitempty"`
	RouteRecovery        bool                `json:"route_recovery,omitempty"`
	TypedRouteAttachment bool                `json:"typed_route_attachment,omitempty"`
	ResourceFeatures     []string            `json:"resource_features,omitempty"`
	Runtime              *AgentRuntimeReport `json:"agent_runtime,omitempty"`
	AgentUpdate          bool                `json:"agent_update,omitempty"`
	ManagementChanges    bool                `json:"management_changes,omitempty"`
	TelemetryChanges     bool                `json:"telemetry_changes,omitempty"`
	// An Agent can reconcile a durable local resolution without runtime evidence.
	AgentUpdateResolution bool        `json:"agent_update_resolution,omitempty"`
	PathReady             []PathReady `json:"path_ready,omitempty"`
}

func (p PollRequest) Validate() error {
	if (p.ProbeCatalogDigest != "" && (!p.ProbeCatalog || !ValidDigest(p.ProbeCatalogDigest))) || p.Version != Version || !ValidID(p.Node) || !ValidID(p.Epoch) || p.ConfiguredAdapters == nil || !ValidWriterGeneration(p.WriterGeneration) {
		return errors.New("invalid poll identity or missing adapter inventory")
	}
	seen := make(map[string]bool, len(p.ConfiguredAdapters))
	for _, name := range p.ConfiguredAdapters {
		if !ValidID(name) || seen[name] {
			return errors.New("invalid or duplicate adapter identity")
		}
		seen[name] = true
	}
	return nil
}

// NodeInventory distinguishes never reported (null) from a reported empty
// adapter set. LastSeen is Controller time, not proof of current reachability.
// Optional Controller-owned organizational metadata. No Agent grant or
// native effect is derived from these labels and stable group IDs.
type NodeMetadata struct {
	Revision  int64             `json:"revision"`
	Labels    map[string]string `json:"labels"`
	Groups    []string          `json:"groups"`
	UpdatedAt time.Time         `json:"updated_at"`
	UpdatedBy string            `json:"updated_by"`
}

type NodeInventory struct {
	Metadata                   *NodeMetadata            `json:"metadata,omitempty"`
	WriterGeneration           string                   `json:"writer_generation,omitempty"`
	ControllerWriterGeneration string                   `json:"controller_writer_generation,omitempty"`
	Node                       string                   `json:"node"`
	Enrolled                   bool                     `json:"enrolled"`
	Revoked                    bool                     `json:"revoked"`
	LastSeen                   *time.Time               `json:"last_seen"`
	LastRuntime                *AgentRuntimeObservation `json:"last_runtime,omitempty"`
	ConfiguredAdapters         []string                 `json:"configured_adapters"`
}

type PollResult struct {
	ProtectedHandoffPending bool                      `json:"protected_handoff_pending,omitempty"`
	WriterGeneration        string                    `json:"writer_generation,omitempty"`
	Version                 int                       `json:"version"`
	Epoch                   string                    `json:"epoch"`
	AgentUpdate             *AgentUpdateRequest       `json:"agent_update,omitempty"`
	Commands                []Command                 `json:"commands"`
	CreationMaterials       map[string]MaterialBundle `json:"creation_materials,omitempty"`
	CancelMeasurements      []string                  `json:"cancel_measurements,omitempty"`
	CancelRouteTransitions  []string                  `json:"cancel_route_transitions,omitempty"`
	PathDispatch            map[string]PathDispatch   `json:"path_dispatch,omitempty"`
	ProbeCatalogSequence    int64                     `json:"probe_catalog_sequence,omitempty"`
	ProbeCatalogDigest      string                    `json:"probe_catalog_digest,omitempty"`
	TelemetryKinds          []string                  `json:"telemetry_kinds,omitempty"`
	TelemetryFeatures       []string                  `json:"telemetry_features,omitempty"`
	// Optional advisory causal anchor from this authenticated Controller.
	// It is neither a credential nor a prerequisite for telemetry.
	SourceAnchor SourceAnchor `json:"source_anchor,omitempty"`
}
type LocalEvidence struct {
	Command Command `json:"command"`
	Receipt Receipt `json:"receipt"`
}
