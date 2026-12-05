package engine

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os/exec"
	"slices"
	"strings"

	"github.com/AChWorks/nodrix/internal/protocol"
)

// The public provider contract is a separate read model, not STL State.
// Discover actual schemas and modes, not a minimum release version. These
// advertisements do not qualify an installed interface or native traffic.
type stlProviderMode struct {
	Backend             string   `json:"backend"`
	Encapsulation       string   `json:"encapsulation"`
	Implementation      string   `json:"implementation"`
	UnderlayFamilies    []string `json:"underlay_families"`
	LinkAddressFamilies []string `json:"link_address_families"`
	EnsureSchemas       []int    `json:"ensure_schema_versions"`
	CreateCommand       string   `json:"create_command"`
	CreateSchemas       []int    `json:"create_schema_versions"`
	PairingFormat       string   `json:"pairing_format"`
	PairingSchemas      []int    `json:"pairing_schema_versions"`
	RoutedPeerPrefixes  bool     `json:"routed_peer_prefixes"`
	LocalActivation     bool     `json:"local_activation"`
}

type stlProviderCapabilities struct {
	Schema                      int               `json:"schema_version"`
	IntentSchema                int               `json:"intent_schema_version"`
	ResponseSchema              int               `json:"response_schema_version"`
	ConditionalOperations       []string          `json:"conditional_operations"`
	ExpectedAbsentOperations    []string          `json:"expected_absent_operations"`
	ExpectedDependentOperations []string          `json:"expected_dependent_operations"`
	ReplacementExpectedPhase    bool              `json:"replacement_expected_phase"`
	Modes                       []stlProviderMode `json:"modes"`
}

func decodeSTLProviderCapabilities(raw []byte) (stlProviderCapabilities, error) {
	var c stlProviderCapabilities
	if json.Unmarshal(raw, &c) != nil || c.Schema != 1 || c.Modes == nil ||
		c.ConditionalOperations == nil || c.ExpectedAbsentOperations == nil || c.ExpectedDependentOperations == nil {
		return stlProviderCapabilities{}, errors.New("unavailable compatible STL provider capability schema")
	}
	seen := map[[2]string]bool{}
	for _, m := range c.Modes {
		key := [2]string{m.Backend, m.Encapsulation}
		if !protocol.ValidID(m.Backend) || !protocol.ValidID(m.Encapsulation) || seen[key] {
			return stlProviderCapabilities{}, errors.New("ambiguous STL provider mode inventory")
		}
		seen[key] = true
	}
	return c, nil
}

func (c stlProviderCapabilities) mode(backend, encapsulation string) (stlProviderMode, bool) {
	for _, m := range c.Modes {
		if m.Backend == backend && m.Encapsulation == encapsulation && m.Implementation == "supported" {
			return m, true
		}
	}
	return stlProviderMode{}, false
}

// Do not let a capability of WSS/QUIC or another mode qualify native WG.
func (c stlProviderCapabilities) routedWireGuard() bool {
	m, ok := c.mode("wireguard", "udp")
	return ok && c.IntentSchema == 1 && c.ResponseSchema == 1 &&
		slices.Contains(m.UnderlayFamilies, "ipv4") && slices.Contains(m.LinkAddressFamilies, "ipv4") &&
		m.RoutedPeerPrefixes && m.CreateCommand == "create-wireguard" &&
		slices.Contains(m.CreateSchemas, 3) && m.PairingFormat == "quick_link" &&
		slices.Contains(m.PairingSchemas, 5)
}

type stlProviderIdentity struct {
	Incarnation string `json:"incarnation,omitempty"`
	Revision    string `json:"revision,omitempty"`
}

func validSTLProviderToken(token, prefix string) bool {
	if len(token) != len(prefix)+32 || !strings.HasPrefix(token, prefix) {
		return false
	}
	raw, err := hex.DecodeString(token[len(prefix):])
	return err == nil && hex.EncodeToString(raw) == token[len(prefix):]
}
func (i stlProviderIdentity) valid() bool {
	return i == (stlProviderIdentity{}) || (validSTLProviderToken(i.Incarnation, "i1:") && validSTLProviderToken(i.Revision, "r1:"))
}

// Only selected nonsecret public intent fields. Unknown additive fields
// and upstream private payloads do not enter the NODRIX journal/telemetry.
type stlSavedLink struct {
	stlLink
	UnderlayLocal string `json:"local_underlay"`
	UnderlayPeer  string `json:"peer_underlay"`
	GRE           *struct {
		KeyEnabled bool   `json:"key_enabled"`
		Key        uint32 `json:"key"`
		UDPPort    uint16 `json:"udp_port"`
	} `json:"gre,omitempty"`
	WireGuard *struct {
		LocalPublicKey      string   `json:"local_public_key"`
		PeerPublicKey       string   `json:"peer_public_key"`
		ListenPort          uint16   `json:"listen_port"`
		PeerPort            uint16   `json:"peer_port"`
		LocalKeepalive      uint16   `json:"local_keepalive"`
		PeerKeepalive       uint16   `json:"peer_keepalive"`
		LocalRoutedPrefixes []string `json:"local_routed_prefixes"`
		PeerRoutedPrefixes  []string `json:"peer_routed_prefixes"`
		ExpectedAllowedIPs  []string `json:"expected_allowed_ips"`
	} `json:"wireguard,omitempty"`
}

type stlSavedIntent struct {
	Schema            int           `json:"schema_version"`
	ID                string        `json:"link_id"`
	State             string        `json:"saved_state"`
	RetainedIdentity  *bool         `json:"retained_identity"`
	KnownDependents   []string      `json:"known_dependent_links"`
	PendingOperations []string      `json:"pending_operations"`
	RemovalReceipts   []string      `json:"removal_receipts"`
	RecoveryReceipts  []string      `json:"recovery_receipts"`
	Link              *stlSavedLink `json:"link,omitempty"`
}

func decodeSTLSavedIntent(raw []byte, id string) (stlSavedIntent, error) {
	var i stlSavedIntent
	if !protocol.ValidSTLLinkID(id) || json.Unmarshal(raw, &i) != nil || i.Schema != 1 || i.ID != id ||
		i.RetainedIdentity == nil || i.KnownDependents == nil || i.PendingOperations == nil || i.RemovalReceipts == nil || i.RecoveryReceipts == nil {
		return stlSavedIntent{}, errors.New("unavailable exact STL saved-intent response")
	}
	switch i.State {
	case "committed":
		if i.Link == nil || i.Link.ID != id || !i.Link.ProviderIdentity.valid() ||
			i.Link.Backend == "" || i.Link.Encapsulation == "" || i.Link.Local == "" || i.Link.Peer == "" ||
			i.Link.UnderlayLocal == "" || i.Link.UnderlayPeer == "" ||
			i.Link.DesiredLifecycle == "" {
			return stlSavedIntent{}, errors.New("incomplete selected committed STL intent")
		}
	case "pending":
		if i.Link != nil || len(i.PendingOperations) == 0 {
			return stlSavedIntent{}, errors.New("inconsistent pending STL intent")
		}
	case "absent":
		if i.Link != nil || len(i.PendingOperations) != 0 {
			return stlSavedIntent{}, errors.New("inconsistent absent STL intent")
		}
	default:
		return stlSavedIntent{}, errors.New("unknown STL saved-intent state")
	}
	seen := map[string]bool{}
	for _, d := range i.KnownDependents {
		if !protocol.ValidSTLLinkID(d) || d == id || seen[d] {
			return stlSavedIntent{}, errors.New("ambiguous STL dependent inventory")
		}
		seen[d] = true
	}
	return i, nil
}

func (s STL) providerRead(ctx context.Context, args ...string) ([]byte, error) {
	if err := verifyBinary(ctx, s.Binary, s.Digest); err != nil {
		return nil, err
	}
	raw, err := exec.CommandContext(ctx, s.Binary, append(args, "--json")...).Output()
	if err != nil {
		return nil, err
	}
	if err = verifyBinary(ctx, s.Binary, s.Digest); err != nil {
		return nil, err
	}
	return raw, nil
}
func (s STL) providerCapabilities(ctx context.Context) (stlProviderCapabilities, error) {
	raw, err := s.providerRead(ctx, "link", "capabilities")
	if err != nil {
		return stlProviderCapabilities{}, err
	}
	return decodeSTLProviderCapabilities(raw)
}
func (s STL) savedIntent(ctx context.Context, id string) (stlSavedIntent, error) {
	if !protocol.ValidSTLLinkID(id) {
		return stlSavedIntent{}, errors.New("invalid selected STL link ID")
	}
	raw, err := s.providerRead(ctx, "link", "intent", id)
	if err != nil {
		return stlSavedIntent{}, err
	}
	return decodeSTLSavedIntent(raw, id)
}

// An explicit guard belongs to a selected operation; a historical missing
// provider identity must not be fabricated. Nil preserves legacy operation.
type STLSavedPrecondition struct {
	LinkID              string
	ExpectedIncarnation string
	ExpectedRevision    string
	ExpectedAbsent      bool
}

func (p STLSavedPrecondition) args(c stlProviderCapabilities, operation, id string) ([]string, error) {
	if !protocol.ValidSTLLinkID(id) || p.LinkID != id || c.ResponseSchema != 1 {
		return nil, errors.New("selected STL guard scope or response schema differs")
	}
	if p.ExpectedAbsent {
		if p.ExpectedIncarnation != "" || p.ExpectedRevision != "" || !slices.Contains(c.ExpectedAbsentOperations, operation) {
			return nil, errors.New("selected STL absence guard unavailable or inconsistent")
		}
		return []string{"--expected-absent"}, nil
	}
	if !slices.Contains(c.ConditionalOperations, operation) || (p.ExpectedIncarnation == "" && p.ExpectedRevision == "") {
		return nil, errors.New("selected STL conditional operation unavailable")
	}
	var args []string
	if p.ExpectedIncarnation != "" {
		if !validSTLProviderToken(p.ExpectedIncarnation, "i1:") {
			return nil, errors.New("invalid selected STL incarnation")
		}
		args = append(args, "--expected-incarnation", p.ExpectedIncarnation)
	}
	if p.ExpectedRevision != "" {
		if !validSTLProviderToken(p.ExpectedRevision, "r1:") {
			return nil, errors.New("invalid selected STL revision")
		}
		args = append(args, "--expected-revision", p.ExpectedRevision)
	}
	return args, nil
}

type stlOperationEvidence struct {
	Stage               string `json:"stage"`
	HostMutation        string `json:"host_mutation"`
	DesiredState        string `json:"desired_state"`
	Rollback            string `json:"rollback"`
	CredentialProvision string `json:"credential_provision,omitempty"`
}

func (r stlResult) guardedNoEffect(id string) bool {
	if !r.MachineDecoded || r.Schema != 1 || r.Error.Code != "conflict" || r.Error.ObjectID != id ||
		r.Error.Evidence == nil || r.Outcome != "unconfirmed" || !r.ReconciliationRequired ||
		(len(r.PartialResult) != 0 && string(r.PartialResult) != "null") {
		return false
	}
	e := r.Error.Evidence
	return r.Error.Reason == "saved_link_precondition_failed" && e.Stage == "preflight" &&
		e.HostMutation == "not_attempted" && e.DesiredState == "no_commit_attempted" &&
		e.Rollback == "not_required" && e.CredentialProvision == ""
}

func (s STL) callSelected(ctx context.Context, input []byte, id, operation string, p *STLSavedPrecondition, args ...string) (stlResult, error) {
	if p == nil {
		return s.call(ctx, input, args...)
	}
	c, err := s.providerCapabilities(ctx)
	if err != nil {
		return stlResult{}, NoEffect(err)
	}
	guard, err := p.args(c, operation, id)
	if err != nil {
		return stlResult{}, NoEffect(err)
	}
	r, err := s.call(ctx, input, append(args, guard...)...)
	if err != nil && ctx.Err() == nil && r.guardedNoEffect(id) {
		return r, NoEffect(errors.New("STL saved intent changed; reconcile the selected operation"))
	}
	return r, err
}
