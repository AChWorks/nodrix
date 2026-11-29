// Package protocol defines the experimental versioned management contract.
// The external public API remains subject to compatibility/security review.
package protocol

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strings"
	"time"
)

const Version = 1

// IDs are used as stable identifiers, not filesystem paths. STL Link IDs
// follow upstream's intrinsic format; other instance IDs use a unit-safe name.
var idPattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]*$`)
var linkPattern = regexp.MustCompile(`^lnk_[0-9a-f]{32}$`)

func ValidID(s string) bool  { return idPattern.MatchString(s) }
func Digest(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }
func ValidDigest(s string) bool {
	b, e := hex.DecodeString(s)
	return e == nil && len(b) == sha256.Size && strings.ToLower(s) == s
}

type Link struct {
	UnderlayLocal string  `json:"underlay_local"`
	UnderlayPeer  string  `json:"underlay_peer"`
	Local         string  `json:"local"`
	Peer          string  `json:"peer"`
	Backend       string  `json:"backend"`
	Key           *uint32 `json:"key,omitempty"`
}
type Backhaul struct {
	Role       string `json:"role"`
	Transport  string `json:"transport"`
	Tunnel     string `json:"tunnel"`
	Entry      string `json:"entry,omitempty"`
	Backend    string `json:"backend,omitempty"`
	Credential string `json:"credential"`
	UDP        bool   `json:"udp,omitempty"`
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
	LinkID      string  `json:"link_id"`
	Source      string  `json:"source"`
	Destination string  `json:"destination"`
	Metric      *uint32 `json:"metric"`
}
type Resource struct {
	Engine   string          `json:"engine"`
	Instance string          `json:"instance"`
	Link     *Link           `json:"link,omitempty"`
	Backhaul *Backhaul       `json:"backhaul,omitempty"`
	Route    *RouteBinding   `json:"route,omitempty"`
	Address  *LogicalAddress `json:"address,omitempty"`
}

func (r Resource) Key() string { return r.Engine + ":" + r.Instance }
func (r Resource) Validate() error {
	if !ValidID(r.Instance) {
		return errors.New("invalid instance identity")
	}
	switch r.Engine {
	case "stl":
		if !linkPattern.MatchString(r.Instance) || r.Link == nil || r.Backhaul != nil || r.Route != nil || r.Address != nil {
			return errors.New("STL link identity or payload invalid")
		}
		l := r.Link
		if l.Backend != "gre" && l.Backend != "ipip" {
			return errors.New("native STL adapter does not implement this backend")
		}
		if l.Backend == "ipip" && l.Key != nil {
			return errors.New("GRE key not applicable to IPIP")
		}
		a, e := netip.ParseAddr(l.UnderlayLocal)
		b, f := netip.ParseAddr(l.UnderlayPeer)
		c, g := netip.ParsePrefix(l.Local)
		d, h := netip.ParsePrefix(l.Peer)
		if e != nil || f != nil || g != nil || h != nil || !a.Is4() || !b.Is4() || !c.Addr().Is4() || !d.Addr().Is4() || a == b || c.Addr() == d.Addr() {
			return errors.New("invalid native IPv4 endpoint pair")
		}
		if a.IsUnspecified() || b.IsUnspecified() || a.IsMulticast() || b.IsMulticast() {
			return errors.New("invalid unicast underlay")
		}
	case "backhaul":
		if r.Backhaul == nil || r.Link != nil || r.Route != nil || r.Address != nil {
			return errors.New("Backhaul payload required")
		}
		b := r.Backhaul
		if b.Transport != "tcp" {
			return errors.New("initial Backhaul adapter has qualified TCP configuration only")
		}
		if !ValidID(b.Credential) {
			return errors.New("invalid local credential reference")
		}
		if !endpoint(b.Tunnel) {
			return errors.New("tunnel endpoint must be an explicit IP and port")
		}
		switch b.Role {
		case "server":
			if !endpoint(b.Entry) || !endpoint(b.Backend) || b.Entry == b.Tunnel {
				return errors.New("invalid server entry/backend")
			}
		case "client":
			if b.Entry != "" || b.Backend != "" || b.UDP {
				return errors.New("server-only fields on client")
			}
		default:
			return errors.New("invalid Backhaul role")
		}
	case "address":
		if r.Address == nil || r.Link != nil || r.Backhaul != nil || r.Route != nil {
			return errors.New("logical address payload required")
		}
		a, e := netip.ParseAddr(r.Address.IP)
		if e != nil || !a.Is4() || !a.IsGlobalUnicast() {
			return errors.New("logical address requires unicast IPv4")
		}
	case "route":
		if r.Route == nil || r.Route.Metric == nil || r.Link != nil || r.Backhaul != nil || r.Address != nil || !linkPattern.MatchString(r.Route.LinkID) {
			return errors.New("native STL route binding payload required")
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
func endpoint(v string) bool {
	a, e := netip.ParseAddrPort(v)
	return e == nil && a.Port() != 0 && !a.Addr().IsUnspecified() && !a.Addr().IsMulticast() && a.Addr().Zone() == ""
}

type Command struct {
	Version  int      `json:"version"`
	ID       string   `json:"id"`
	Node     string   `json:"node"`
	Epoch    string   `json:"epoch"`
	Fence    int64    `json:"fence"`
	Actor    string   `json:"actor"`
	Action   string   `json:"action"`
	Resource Resource `json:"resource"`
}

func (c Command) Validate() error {
	if c.Version != Version || !ValidID(c.ID) || !ValidID(c.Node) || !ValidID(c.Epoch) || c.Fence < 0 || c.Actor == "" {
		return errors.New("invalid operation envelope")
	}
	switch c.Action {
	case "ensure", "adopt", "inspect", "remove", "takeover", "release", "reconcile":
	default:
		return errors.New("unknown typed operation")
	}
	return c.Resource.Validate()
}
func (c Command) Fingerprint() string { b, _ := json.Marshal(c); return Digest(b) }

type Receipt struct {
	Version        int    `json:"version"`
	ID             string `json:"id"`
	Node           string `json:"node"`
	Epoch          string `json:"epoch"`
	Fence          int64  `json:"fence"`
	CurrentFence   int64  `json:"current_fence"`
	LocalAuthority bool   `json:"local_authority"`
	Fingerprint    string `json:"fingerprint"`
	Actor          string `json:"actor"`
	Resource       string `json:"resource"`
	State          string `json:"state"`
	Detail         string `json:"detail"`
	Observed       string `json:"observed,omitempty"`
}

func NewReceipt(c Command, state, detail string) Receipt {
	return Receipt{Version: Version, ID: c.ID, Node: c.Node, Epoch: c.Epoch, Fence: c.Fence, CurrentFence: c.Fence, Fingerprint: c.Fingerprint(), Actor: c.Actor, Resource: c.Resource.Key(), State: state, Detail: detail}
}
func (r Receipt) Match(c Command) bool {
	return r.Version == Version && r.ID == c.ID && r.Node == c.Node && r.Epoch == c.Epoch && r.Fence == c.Fence && r.Fingerprint == c.Fingerprint() && r.Actor == c.Actor && r.Resource == c.Resource.Key()
}
func (r Receipt) Validate() error {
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
	if source != "local" && source != "remote" {
		return errors.New("invalid evidence source")
	}
	if r.State != "verified" {
		return nil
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
		if source == "remote" && r.LocalAuthority && c.Action != "inspect" {
			return errors.New("remote mutation under local authority")
		}
	}
	// Central desired state is advanced only by a verified mutation with
	// the corresponding exact observation. Old local history predating
	// structured observations can still be uploaded as historical evidence;
	// it does not establish central desired state.
	switch c.Action {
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

type NodeRegistration struct {
	Node              string `json:"node"`
	CertificateSHA256 string `json:"certificate_sha256"`
	JoinSHA256        string `json:"join_sha256"`
	ExpiresAt         string `json:"expires_at"`
}
type Join struct {
	Version int    `json:"version"`
	Node    string `json:"node"`
	Epoch   string `json:"epoch"`
	Secret  string `json:"secret"`
}
type JoinResult struct {
	Version int    `json:"version"`
	Node    string `json:"node"`
	Epoch   string `json:"epoch"`
}

// PollRequest reports the configured adapter set, not engine health,
// installed-version qualification, authorization or a compatibility promise.
// An empty array is valid for a management-only node.
type PollRequest struct {
	Version            int      `json:"version"`
	Node               string   `json:"node"`
	Epoch              string   `json:"epoch"`
	ConfiguredAdapters []string `json:"configured_adapters"`
}

func (p PollRequest) Validate() error {
	if p.Version != Version || !ValidID(p.Node) || !ValidID(p.Epoch) || p.ConfiguredAdapters == nil {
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
type NodeInventory struct {
	Node               string     `json:"node"`
	Enrolled           bool       `json:"enrolled"`
	Revoked            bool       `json:"revoked"`
	LastSeen           *time.Time `json:"last_seen"`
	ConfiguredAdapters []string   `json:"configured_adapters"`
}

type PollResult struct {
	Version  int       `json:"version"`
	Epoch    string    `json:"epoch"`
	Commands []Command `json:"commands"`
}
type LocalEvidence struct {
	Command Command `json:"command"`
	Receipt Receipt `json:"receipt"`
}
