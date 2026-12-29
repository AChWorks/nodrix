package engine

import (
	"context"
	"encoding/json"
	"errors"
	"os/exec"
	"slices"
	"syscall"

	"github.com/AChWorks/nodrix/internal/protocol"
)

// The public provider contract is a separate read model, not STL State.
// Discover actual schemas and modes, not a minimum release version. These
// advertisements do not qualify an installed interface or native traffic.
// STLProviderMode is the advertised public contract for a native mode.
// Optional observations distinguish missing metadata from an explicit false.
type STLProviderMode struct {
	Backend                       string   `json:"backend"`
	Encapsulation                 string   `json:"encapsulation"`
	Implementation                string   `json:"implementation"`
	UnderlayFamilies              []string `json:"underlay_families"`
	LinkAddressFamilies           []string `json:"link_address_families"`
	RoleSemantics                 string   `json:"role_semantics,omitempty"`
	EnsureSchemas                 []int    `json:"ensure_schema_versions"`
	CreateCommand                 string   `json:"create_command"`
	CreateSchemas                 []int    `json:"create_schema_versions"`
	PairingFormat                 string   `json:"pairing_format"`
	PairingSchemas                []int    `json:"pairing_schema_versions"`
	RoutedPeerPrefixes            *bool    `json:"routed_peer_prefixes,omitempty"`
	LocalActivation               *bool    `json:"local_activation,omitempty"`
	LocalMTUEdit                  *bool    `json:"local_mtu_edit,omitempty"`
	LocalTXQueueEdit              *bool    `json:"local_tx_queue_edit,omitempty"`
	LocalPrerequisites            string   `json:"local_prerequisites,omitempty"`
	PrerequisiteScope             string   `json:"prerequisite_scope,omitempty"`
	PrerequisiteReason            string   `json:"prerequisite_reason,omitempty"`
	PrerequisitePlanCommand       string   `json:"prerequisite_plan_command,omitempty"`
	RuntimePreparationPlanCommand string   `json:"runtime_preparation_plan_command,omitempty"`
}

// STLProviderCapabilities contains only typed, public provider metadata.
// It does not grant authority or qualify any mode for operational use.
type STLProviderCapabilities struct {
	Schema                      int               `json:"schema_version"`
	IntentSchema                int               `json:"intent_schema_version"`
	ResponseSchema              int               `json:"response_schema_version"`
	ConditionalOperations       []string          `json:"conditional_operations"`
	ExpectedAbsentOperations    []string          `json:"expected_absent_operations"`
	ExpectedDependentOperations []string          `json:"expected_dependent_operations"`
	ReplacementExpectedPhase    *bool             `json:"replacement_expected_phase,omitempty"`
	ThroughputDiscoveryCommand  string            `json:"throughput_discovery_command,omitempty"`
	Modes                       []STLProviderMode `json:"modes"`
}

func decodeSTLProviderCapabilities(raw []byte) (STLProviderCapabilities, error) {
	var c STLProviderCapabilities
	if err := json.Unmarshal(raw, &c); err != nil {
		return STLProviderCapabilities{}, errors.New("unavailable compatible STL provider capability schema")
	}
	if err := c.Validate(); err != nil {
		return STLProviderCapabilities{}, err
	}
	// Project only the known public prerequisite command. Never retain arbitrary provider command text.
	for i := range c.Modes {
		m := &c.Modes[i]
		prefix := "stl link prerequisites --backend " + m.Backend + " --encapsulation " + m.Encapsulation
		if m.PrerequisitePlanCommand != prefix+" --json" {
			m.PrerequisitePlanCommand = ""
		}
		if m.RuntimePreparationPlanCommand != prefix+" --runtime --json" {
			m.RuntimePreparationPlanCommand = ""
		}
	}
	return c, nil
}

// Validate checks the shape at both discovery and retained evidence boundaries.
// Unknown future mode names remain valid; there is no mode/version allowlist.
func (c STLProviderCapabilities) Validate() error {
	if c.Schema != 1 || c.Modes == nil || c.ConditionalOperations == nil || c.ExpectedAbsentOperations == nil || c.ExpectedDependentOperations == nil {
		return errors.New("unavailable compatible STL provider capability schema")
	}
	seen := map[[2]string]bool{}
	for _, m := range c.Modes {
		key := [2]string{m.Backend, m.Encapsulation}
		if !protocol.ValidID(m.Backend) || !protocol.ValidID(m.Encapsulation) || seen[key] {
			return errors.New("ambiguous STL provider mode inventory")
		}
		seen[key] = true
	}
	return nil
}

// Clone preserves a detached snapshot, including nil versus empty slices and
// missing versus explicitly false provider flags.
func (c STLProviderCapabilities) Clone() *STLProviderCapabilities {
	c.ConditionalOperations = slices.Clone(c.ConditionalOperations)
	c.ExpectedAbsentOperations = slices.Clone(c.ExpectedAbsentOperations)
	c.ExpectedDependentOperations = slices.Clone(c.ExpectedDependentOperations)
	c.ReplacementExpectedPhase = cloneProviderFlag(c.ReplacementExpectedPhase)
	c.Modes = slices.Clone(c.Modes)
	for i := range c.Modes {
		m := &c.Modes[i]
		m.UnderlayFamilies = slices.Clone(m.UnderlayFamilies)
		m.LinkAddressFamilies = slices.Clone(m.LinkAddressFamilies)
		m.EnsureSchemas = slices.Clone(m.EnsureSchemas)
		m.CreateSchemas = slices.Clone(m.CreateSchemas)
		m.PairingSchemas = slices.Clone(m.PairingSchemas)
		m.RoutedPeerPrefixes = cloneProviderFlag(m.RoutedPeerPrefixes)
		m.LocalActivation = cloneProviderFlag(m.LocalActivation)
		m.LocalMTUEdit = cloneProviderFlag(m.LocalMTUEdit)
		m.LocalTXQueueEdit = cloneProviderFlag(m.LocalTXQueueEdit)
	}
	return &c
}

func cloneProviderFlag(flag *bool) *bool {
	if flag == nil {
		return nil
	}
	value := *flag
	return &value
}

func providerAdvertises(flag *bool) bool {
	return flag != nil && *flag
}

func (c STLProviderCapabilities) mode(backend, encapsulation string) (STLProviderMode, bool) {
	for _, m := range c.Modes {
		if m.Backend == backend && m.Encapsulation == encapsulation && m.Implementation == "supported" {
			return m, true
		}
	}
	return STLProviderMode{}, false
}

// Do not let a capability of WSS/QUIC or another mode qualify native WG.
func (c STLProviderCapabilities) routedWireGuard() bool {
	m, ok := c.mode("wireguard", "udp")
	return ok && c.IntentSchema == 1 && c.ResponseSchema == 1 &&
		slices.Contains(m.UnderlayFamilies, "ipv4") && slices.Contains(m.LinkAddressFamilies, "ipv4") &&
		providerAdvertises(m.RoutedPeerPrefixes) && m.CreateCommand == "create-wireguard" &&
		slices.Contains(m.CreateSchemas, 3) && m.PairingFormat == "quick_link" &&
		slices.Contains(m.PairingSchemas, 5)
}

type stlProviderIdentity struct {
	Incarnation string `json:"incarnation,omitempty"`
	Revision    string `json:"revision,omitempty"`
}

func (i stlProviderIdentity) valid() bool {
	return i == (stlProviderIdentity{}) || (protocol.ValidSTLProviderToken(i.Incarnation, "i1:") && protocol.ValidSTLProviderToken(i.Revision, "r1:"))
}

// Only selected nonsecret public intent fields. Unknown additive fields
// and upstream private payloads do not enter the NODRIX journal/telemetry.
type stlSavedLink struct {
	stlLink
	UnderlayLocal string                     `json:"local_underlay"`
	UnderlayPeer  string                     `json:"peer_underlay"`
	GRE           *stlSavedGRE               `json:"gre,omitempty"`
	MTU           *protocol.STLMTUPolicy     `json:"mtu,omitempty"`
	TXQueue       *protocol.STLTXQueuePolicy `json:"tx_queue,omitempty"`
	IPIP          *struct {
		Configured uint16 `json:"configured_udp_port"`
		Planned    uint16 `json:"planned_udp_port"`
	} `json:"ipip,omitempty"`
	WSS    *protocol.STLWSSConfig  `json:"wss,omitempty"`
	QUIC   *protocol.STLQUICConfig `json:"quic,omitempty"`
	MASQUE *struct {
		protocol.STLMASQUEConfig
		MaterialMTU       int `json:"material_mtu"`
		PlannedRuntimeMTU int `json:"planned_runtime_mtu"`
	} `json:"masque,omitempty"`
	Spoof *struct {
		OuterProtocol    string                `json:"outer_protocol"`
		TxProfile        string                `json:"tx_profile"`
		Role             string                `json:"role"`
		LocalAlternates  string                `json:"local_alternates"`
		PeerAlternates   string                `json:"peer_alternates"`
		PrivateMTU       protocol.STLMTUPolicy `json:"private_mtu"`
		ManageIngress    bool                  `json:"manage_ingress"`
		DiscoveryPPS     int                   `json:"discovery_pps"`
		BackgroundPPS    int                   `json:"background_pps"`
		ListenPort       uint16                `json:"listen_port"`
		PeerPort         uint16                `json:"peer_port"`
		BindIPv4         string                `json:"bind_ipv4"`
		BindPort         uint16                `json:"bind_port"`
		BindAlternates   string                `json:"bind_alternates"`
		IngressInterface string                `json:"ingress_interface"`
		Interface        string                `json:"interface"`
		LocalPublicKey   string                `json:"local_public_key"`
		PeerPublicKey    string                `json:"peer_public_key"`
	} `json:"spoof,omitempty"`
	WireGuard *struct {
		LocalPublicKey      string   `json:"local_public_key"`
		PeerPublicKey       string   `json:"peer_public_key"`
		ListenPort          uint16   `json:"listen_port"`
		PeerPort            uint16   `json:"peer_port"`
		LocalKeepalive      *uint16  `json:"local_keepalive"`
		PeerKeepalive       *uint16  `json:"peer_keepalive"`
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

// Keep failed machine stdout private to consumers that understand its
// exact typed contract. Ordinary callers still receive no failed output.
func (s STL) providerReadResult(ctx context.Context, args ...string) ([]byte, error) {
	return s.providerCommandResult(ctx, false, args...)
}

// Selected runtime preparation has its own graceful signal contract. Let
// native package/installer phases settle; cancellation stops later phases
// instead of killing a child transaction or reporting successful readiness.
func (s STL) providerCommandResult(ctx context.Context, graceful bool, args ...string) ([]byte, error) {
	if err := verifyBinary(ctx, s.Binary, s.Digest); err != nil {
		return nil, err
	}
	cmd := exec.CommandContext(ctx, s.Binary, append(args, "--json")...)
	if graceful {
		cmd.Cancel = func() error {
			return cmd.Process.Signal(syscall.SIGTERM)
		}
	}
	raw, err := cmd.Output()
	verifyCtx := ctx
	if graceful {
		verifyCtx = context.WithoutCancel(ctx)
	}
	if identityErr := verifyBinary(verifyCtx, s.Binary, s.Digest); identityErr != nil {
		return nil, identityErr
	}
	if graceful && ctx.Err() != nil {
		err = errors.Join(err, ctx.Err())
	}
	return raw, err
}
func (s STL) providerRead(ctx context.Context, args ...string) ([]byte, error) {
	raw, err := s.providerReadResult(ctx, args...)
	if err != nil {
		return nil, err
	}
	return raw, nil
}
func (s STL) providerCapabilities(ctx context.Context) (STLProviderCapabilities, error) {
	raw, err := s.providerRead(ctx, "link", "capabilities")
	if err != nil {
		return STLProviderCapabilities{}, err
	}
	return decodeSTLProviderCapabilities(raw)
}
func (s STL) savedIntent(ctx context.Context, id string) (stlSavedIntent, error) {
	if !protocol.ValidSTLLinkID(id) {
		return stlSavedIntent{}, errors.New("invalid selected STL link ID")
	}
	r, err := s.readSelectedIntent(ctx, id)
	return r, err
}

// An explicit guard belongs to a selected operation; a historical missing
// provider identity must not be fabricated. Nil preserves legacy operation.
type STLSavedPrecondition struct {
	LinkID              string
	ExpectedIncarnation string
	ExpectedRevision    string
	ExpectedAbsent      bool
}

func (p STLSavedPrecondition) args(c STLProviderCapabilities, operation, id string) ([]string, error) {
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
		if !protocol.ValidSTLProviderToken(p.ExpectedIncarnation, "i1:") {
			return nil, errors.New("invalid selected STL incarnation")
		}
		args = append(args, "--expected-incarnation", p.ExpectedIncarnation)
	}
	if p.ExpectedRevision != "" {
		if !protocol.ValidSTLProviderToken(p.ExpectedRevision, "r1:") {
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

func (r stlResult) conflictWithoutMutation(id string) bool {
	if !r.MachineDecoded || r.Schema != 1 || r.Error.Code != "conflict" || r.Error.ObjectID != id ||
		r.Error.Evidence == nil || r.Outcome != "unconfirmed" || !r.ReconciliationRequired ||
		(len(r.PartialResult) != 0 && string(r.PartialResult) != "null") {
		return false
	}
	e := r.Error.Evidence
	return e.HostMutation == "not_attempted" && e.DesiredState == "no_commit_attempted" &&
		e.Rollback == "not_required" && e.CredentialProvision == ""
}

func (r stlResult) guardedNoEffect(id string) bool {
	return r.conflictWithoutMutation(id) && r.Error.Reason == "saved_link_precondition_failed" && r.Error.Evidence.Stage == "preflight"
}

// A guarded plain Ensure may pass the saved-intent check but conflict
// during planning. Never infer absence of side effects from the reason alone.
func (r stlResult) rejectedCreatePlan(id string) bool {
	return r.conflictWithoutMutation(id) && r.Error.Operation == "link_ensure" &&
		r.Error.Reason == "rejected_before_host_apply" && r.Error.Evidence.Stage == "plan" &&
		!r.Changed && !r.Removed && r.Operation == "" && r.ID == ""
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
	if err != nil && ctx.Err() == nil && operation == "ensure" && p.ExpectedAbsent && r.rejectedCreatePlan(id) {
		return r, NoEffect(errors.New("STL link plan conflicts with existing settings; inspect the native link and correct the selection before retrying"))
	}
	if err != nil && ctx.Err() == nil && r.guardedNoEffect(id) {
		return r, NoEffect(errors.New("STL saved intent changed; reconcile the selected operation"))
	}
	return r, err
}

var errSTLIntentUnavailable = errors.New("native saved-intent command not implemented")

func (s STL) readSelectedIntent(ctx context.Context, id string) (stlSavedIntent, error) {
	if err := verifyBinary(ctx, s.Binary, s.Digest); err != nil {
		return stlSavedIntent{}, err
	}
	raw, err := exec.CommandContext(ctx, s.Binary, "link", "intent", id, "--json").Output()
	if err != nil {
		if ctx.Err() != nil {
			return stlSavedIntent{}, ctx.Err()
		}
		if legacyIntentUnsupported(raw) {
			return stlSavedIntent{}, errSTLIntentUnavailable
		}
		return stlSavedIntent{}, err
	}
	if err = verifyBinary(ctx, s.Binary, s.Digest); err != nil {
		return stlSavedIntent{}, err
	}
	return decodeSTLSavedIntent(raw, id)
}

// A fixed valid intent request returning the old generic Link dispatcher
// error is evidence of the missing command, not a version allowlist.
// Modern link_intent errors (including lock failures) never downgrade.
func legacyIntentUnsupported(raw []byte) bool {
	var response struct {
		Schema int                              `json:"schema_version"`
		Error  struct{ Code, Operation string } `json:"error"`
	}
	return json.Unmarshal(raw, &response) == nil && response.Schema == 1 &&
		response.Error.Code == "invalid" && response.Error.Operation == "link"
}
