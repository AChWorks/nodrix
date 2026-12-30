package controller

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

// Suggestions are optional read-side values. They never reserve a port,
// allocate a network, authorize a command, or enter retained creation
// history. The ordinary typed review/confirmation owns those contracts.
type ConnectionSuggestionSelection struct {
	WorkflowID            string       `json:"workflow_id"`
	Pair                  CreationPair `json:"pair"`
	Connectivity          string       `json:"connectivity"`
	Mode                  string       `json:"mode"`
	Transfer              string       `json:"transfer"`
	FRPProtocol           string       `json:"frp_client_protocol,omitempty"`
	ServerSide            string       `json:"server_side,omitempty"`
	UnderlayA             string       `json:"underlay_a,omitempty"`
	UnderlayB             string       `json:"underlay_b,omitempty"`
	PrefixA               string       `json:"prefix_a,omitempty"`
	PrefixB               string       `json:"prefix_b,omitempty"`
	UDPPortA              string       `json:"udp_port_a,omitempty"`
	UDPPortB              string       `json:"udp_port_b,omitempty"`
	CarrierPort           string       `json:"carrier_port,omitempty"`
	CarrierForwardUDPPort string       `json:"carrier_forward_udp_port,omitempty"`
	ControlPort           string       `json:"control_port,omitempty"`
	ServerHost            string       `json:"server_host,omitempty"`
	ControlBind           string       `json:"control_bind,omitempty"`
	ControlDial           string       `json:"control_dial,omitempty"`
}

type ConnectionSuggestionNode struct {
	Node       string                     `json:"node"`
	State      string                     `json:"state"`
	Addresses  []engine.ConnectionAddress `json:"addresses"`
	ObservedAt *time.Time                 `json:"observed_at,omitempty"`
}

type ConnectionSuggestions struct {
	AsOf        time.Time                  `json:"as_of"`
	Nodes       []ConnectionSuggestionNode `json:"nodes"`
	Values      map[string]string          `json:"values"`
	PrefixState string                     `json:"prefix_state"`
	PortState   string                     `json:"port_state"`
}

type connectionPlanningNode struct {
	// Optional identity index for batch review. Suggestions need only the claims.
	resources map[string]bool
	view      ConnectionSuggestionNode
	network   *engine.ConnectionNetwork
	prefixes  []netip.Prefix
	binds     []string
	// Local authority may have unreported stopped/pending intent. A
	// suggestion based on a snapshot is never a certificate of availability.
	managedComplete bool
}

func (s *Store) SuggestConnection(ctx context.Context, v ConnectionSuggestionSelection) (ConnectionSuggestions, error) {
	return s.suggestConnection(ctx, v, nil)
}

// The optional task read follows the existing node capability grants.
// Independent manual creation does not gain any additional prerequisite.
func (h *HumanAccess) ConnectionSuggestions(ctx context.Context, session HumanAccessSession, v ConnectionSuggestionSelection) (ConnectionSuggestions, error) {
	p, err := h.store.humanSessionPrincipal(ctx, session)
	if err != nil {
		return ConnectionSuggestions{}, err
	}
	return h.store.suggestConnection(ctx, v, func(node string) bool {
		return p.allows("capabilities", node, "*", "")
	})
}

func (s *Store) suggestConnection(ctx context.Context, v ConnectionSuggestionSelection, allow func(string) bool) (ConnectionSuggestions, error) {
	if !protocol.ValidID(v.WorkflowID) || !v.Pair.valid() {
		return ConnectionSuggestions{}, catalogInvalid("connection.suggest")
	}
	tx, at, err := beginBrowse(ctx, s)
	if err != nil {
		return ConnectionSuggestions{}, err
	}
	defer tx.Rollback(ctx)
	policy := DefaultDiscoveryPolicy()
	var nodes [2]connectionPlanningNode
	for i, node := range []string{v.Pair.NodeA, v.Pair.NodeB} {
		n := &nodes[i]
		n.view = ConnectionSuggestionNode{Node: node, State: "unavailable", Addresses: []engine.ConnectionAddress{}}
		if allow != nil && !allow(node) {
			continue
		}
		var exists bool
		if err = tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM nodes WHERE id=$1)", node).Scan(&exists); err != nil {
			return ConnectionSuggestions{}, err
		}
		if !exists {
			continue
		}
		rr, e := readRetainedSelections[evidence.CapabilityEvidence](ctx, s, tx, at, []retainedScope{{node, s.epoch, protocol.TelemetryCapabilityResource}}, policy.SourceMaxAge, policy.ReceiptMaxAge)
		if e != nil {
			return ConnectionSuggestions{}, e
		}
		if len(rr) != 1 || rr[0].candidate == nil || rr[0].selection.State != "unique_retained" || !rr[0].selection.NodeEnrolled || rr[0].selection.NodeRevoked {
			continue
		}
		sample := rr[0].candidate
		if sample.Source.State != "recent" || sample.Receipt.State != "recent" {
			if sample.Source.State == "stale" || sample.Receipt.State == "stale" {
				n.view.State = "stale"
			}
			continue
		}
		report := sample.Observation.(evidence.CapabilityEvidence)
		if report.Network == nil || !report.Network.Valid() {
			continue
		}
		n.network = report.Network
		n.view.ObservedAt = &report.ObservedAt
		n.view.State = "observed"
		if report.Network.AddressState != "observed" || report.Network.RouteState != "observed" || report.Network.BindState != "observed" {
			n.view.State = "partial"
		}
		for _, a := range report.Network.Addresses {
			if a.Candidate {
				n.view.Addresses = append(n.view.Addresses, a)
			}
			n.addPrefix(a.Prefix)
		}
		for _, p := range report.Network.Routes {
			n.addPrefix(p)
		}
		n.binds = append(n.binds, report.Network.Binds...)
		n.managedComplete = true
		if e = readConnectionManagedClaims(ctx, tx, node, n); e != nil {
			return ConnectionSuggestions{}, e
		}
		if !n.managedComplete {
			n.view.State = "partial"
		}
	}
	out := proposeConnection(v, nodes)
	out.AsOf = at
	if err = tx.Commit(ctx); err != nil {
		return ConnectionSuggestions{}, err
	}
	return out, nil
}

func (n *connectionPlanningNode) addPrefix(raw string) {
	if a, e := netip.ParseAddr(raw); e == nil && a.Is4() {
		n.prefixes = append(n.prefixes, netip.PrefixFrom(a, 32))
		return
	}
	if p, e := netip.ParsePrefix(raw); e == nil && p.Addr().Is4() {
		n.prefixes = append(n.prefixes, p.Masked())
	}
}
func (n *connectionPlanningNode) addResource(r protocol.Resource) {
	if n.resources != nil {
		n.resources[r.Key()] = true
		if claim := exclusiveCreationClaim(r); claim != "" {
			n.resources[claim] = true
		}
	}
	if l := r.Link; l != nil {
		n.addPrefix(l.Local)
		n.addPrefix(l.Peer)
		n.addPrefix(l.UnderlayLocal)
		n.addPrefix(l.UnderlayPeer)
		if l.WireGuard != nil {
			for _, p := range l.WireGuard.LocalRoutedPrefixes {
				n.addPrefix(p)
			}
			for _, p := range l.WireGuard.PeerRoutedPrefixes {
				n.addPrefix(p)
			}
		}
	}
	if r.Address != nil {
		n.addPrefix(r.Address.IP)
	}
	if r.Route != nil {
		n.addPrefix(r.Route.Source)
		n.addPrefix(r.Route.Destination)
	}
}
func (n *connectionPlanningNode) addCommand(c protocol.Command) error {
	r := c.Resource
	if c.QuickPairing != nil {
		p, e := c.QuickPairing.Selection.Reservation(c.Node)
		if e != nil {
			return e
		}
		r = p
	}
	n.addResource(r)
	claims, e := creationBindClaims(c)
	if e != nil {
		return e
	}
	n.binds = append(n.binds, claims...)
	if next := c.ConfigurationTarget(); next != nil {
		n.addResource(*next)
		claims, e = creationBindClaims(protocol.Command{Resource: *next})
		if e != nil {
			return e
		}
		n.binds = append(n.binds, claims...)
	}
	return nil
}

// Use the effective retained intent selection used by repair and the
// existing native bind claim projection. Pending/uncertain intent is
// conservative evidence, never a second reservation/ownership table.
// Do not return other resources, specs, credentials or claims to callers.
func readConnectionManagedClaims(ctx context.Context, tx pgx.Tx, node string, n *connectionPlanningNode) error {
	rows, err := tx.Query(ctx, "SELECT a.resource,"+currentResourceRecordFields+currentResourceRecordTables+
		" WHERE a.node=$1 AND (a.resource LIKE 'stl:%' OR a.resource LIKE 'backhaul:%' OR a.resource LIKE 'frp:%' OR a.resource LIKE 'address:%' OR a.resource LIKE 'route:%' OR a.resource LIKE 'relay:%')", node)
	if err != nil {
		return err
	}
	for rows.Next() {
		var key string
		var r currentResourceRecord
		if err = rows.Scan(&key, &r.spec, &r.present, &r.source, &r.operation, &r.localAuthority); err != nil {
			rows.Close()
			return err
		}
		if r.localAuthority || r.present == nil {
			n.managedComplete = false
			continue
		}
		if !*r.present {
			continue
		}
		v, e := r.resource(key)
		if e != nil {
			rows.Close()
			return e
		}
		if e = n.addCommand(protocol.Command{Resource: v, Node: node}); e != nil {
			rows.Close()
			return e
		}
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	rows, err = tx.Query(ctx, "SELECT command FROM jobs WHERE node=$1 AND (state IN ('queued','dispatched') OR state='uncertain') AND (resource LIKE 'stl:%' OR resource LIKE 'backhaul:%' OR resource LIKE 'frp:%' OR resource LIKE 'address:%' OR resource LIKE 'route:%' OR resource LIKE 'relay:%') AND command->>'action' NOT IN ('inspect','measure')", node)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var raw []byte
		if err = rows.Scan(&raw); err != nil {
			return err
		}
		var c protocol.Command
		if err = json.Unmarshal(raw, &c); err != nil {
			return err
		}
		if c.Node != node {
			n.managedComplete = false
			continue
		}
		if err = n.addCommand(c); err != nil {
			return err
		}
	}
	return rows.Err()
}

func proposeConnection(v ConnectionSuggestionSelection, nodes [2]connectionPlanningNode) ConnectionSuggestions {
	out := ConnectionSuggestions{Nodes: []ConnectionSuggestionNode{nodes[0].view, nodes[1].view}, Values: map[string]string{}, PrefixState: "unavailable", PortState: "unavailable"}
	values := out.Values
	// No silent choice among multiple interfaces/addresses. Explicit
	// manual input may be externally routed, NATed or not yet observed.
	for i, n := range nodes {
		if v.Connectivity != "new" && (v.Connectivity != "direct" || v.Transfer == "" || v.Transfer == "none") {
			continue
		}
		if n.network == nil || n.network.AddressState != "observed" {
			continue
		}
		candidates := []string{}
		other := ""
		manual, key := v.UnderlayA, "underlay_a"
		if i == 1 {
			manual, key = v.UnderlayB, "underlay_b"
			other = v.UnderlayA
			if other == "" {
				other = values["underlay_a"]
			}
		} else {
			other = v.UnderlayB
		}
		if manual != "" {
			continue
		}
		for _, a := range n.view.Addresses {
			p, e := netip.ParsePrefix(a.Prefix)
			if e != nil {
				continue
			}
			ip := p.Addr()
			if v.Connectivity == "new" && other != "" {
				if remote, e := netip.ParseAddr(other); e == nil && (remote == ip || remote.BitLen() != ip.BitLen()) {
					continue
				}
			}
			if v.Connectivity == "new" && v.Mode != protocol.STLModeMASQUE && !ip.Is4() {
				continue
			}
			candidates = append(candidates, ip.String())
		}
		slices.Sort(candidates)
		if len(candidates) == 1 {
			values[key] = candidates[0]
		}
	}
	// Do not propose identical unselected addresses on both nodes.
	if v.Connectivity == "new" {
		a, b := v.UnderlayA, v.UnderlayB
		if a == "" {
			a = values["underlay_a"]
		}
		if b == "" {
			b = values["underlay_b"]
		}
		aa, ae := netip.ParseAddr(a)
		bb, be := netip.ParseAddr(b)
		if ae == nil && be == nil && (aa == bb || aa.BitLen() != bb.BitLen()) {
			delete(values, "underlay_a")
			delete(values, "underlay_b")
		}
	}
	if v.Connectivity != "new" {
		out.PrefixState = "not_applicable"
	} else if v.PrefixA != "" || v.PrefixB != "" {
		out.PrefixState = "manual"
	}
	if v.Connectivity == "new" && v.PrefixA == "" && v.PrefixB == "" {
		if nodes[0].network != nil && nodes[1].network != nil &&
			nodes[0].network.AddressState == "observed" && nodes[1].network.AddressState == "observed" &&
			nodes[0].network.RouteState == "observed" && nodes[1].network.RouteState == "observed" {
			blocked := append(slices.Clone(nodes[0].prefixes), nodes[1].prefixes...)
			for _, raw := range []string{v.UnderlayA, v.UnderlayB, v.ServerHost, values["underlay_a"], values["underlay_b"]} {
				if a, e := netip.ParseAddr(raw); e == nil && a.Is4() {
					blocked = append(blocked, netip.PrefixFrom(a, 32))
				}
			}
			a, b := suggestPrivatePair(v.WorkflowID+"|"+v.Pair.NodeA+"|"+v.Pair.NodeB, blocked, protocol.Link{Backend: v.Mode})
			if a != "" {
				values["prefix_a"], values["prefix_b"], out.PrefixState = a, b, "suggested"
			} else {
				out.PrefixState = "no_candidate"
			}
		}
	}
	// A role change should not silently invalidate a suggested port.
	// Suggest a number without a known overlapping wildcard/specific
	// bind on either selected node. Manual values are never restricted
	// to the dynamic/private range used for suggestions.
	canSuggestPort := nodes[0].network != nil && nodes[1].network != nil && nodes[0].network.BindState == "observed" && nodes[1].network.BindState == "observed"
	out.PortState = "not_applicable"
	used := append(slices.Clone(nodes[0].binds), nodes[1].binds...)
	avoid := []string{v.UDPPortA, v.UDPPortB, v.ControlPort, v.CarrierPort, v.CarrierForwardUDPPort}
	for _, endpoint := range []string{v.ControlBind, v.ControlDial} {
		if _, port, err := net.SplitHostPort(endpoint); err == nil {
			avoid = append(avoid, port)
		}
	}
	for _, raw := range avoid {
		if p, e := strconv.ParseUint(raw, 10, 16); e == nil && p != 0 {
			for _, network := range []string{"tcp", "udp"} {
				used = append(used, network+":0.0.0.0:"+raw)
			}
		}
	}
	next := func(field, existing string, networks ...string) {
		if existing != "" {
			if out.PortState == "not_applicable" {
				out.PortState = "manual"
			}
			return
		}
		if !canSuggestPort {
			out.PortState = "unavailable"
			return
		}
		port := suggestPort(v.WorkflowID+"|"+field, used, networks)
		if port == "" {
			out.PortState = "no_candidate"
			return
		}
		if out.PortState != "no_candidate" {
			out.PortState = "suggested"
		}
		values[field] = port
		// Keep independently selected suggested numbers distinct, even
		// across protocol families. No restriction on manual combinations.
		used = append(used, "tcp:0.0.0.0:"+port, "udp:0.0.0.0:"+port)
	}
	if v.Connectivity == "new" {
		backend, encap := (protocol.Link{Backend: v.Mode}).STLNativeMode()
		switch v.Mode {
		case protocol.STLModeWireGuard, protocol.STLModeSpoof:
			next("udp_port_a", v.UDPPortA, "udp")
			next("udp_port_b", v.UDPPortB, "udp")
		case protocol.STLModeWSS, protocol.STLModeQUIC, protocol.STLModeMASQUE:
			// The selected carrier may later switch between H2 and H3.
			next("carrier_port", v.CarrierPort, "tcp", "udp")
			if v.Mode != protocol.STLModeMASQUE {
				next("carrier_forward_udp_port", v.CarrierForwardUDPPort, "udp")
				next("udp_port_a", v.UDPPortA, "udp")
				next("udp_port_b", v.UDPPortB, "udp")
			}
		default:
			if (backend == "gre" || backend == "ipip") && (encap == "fou" || encap == "gue") {
				// Native FOU/GUE uses one port for both listener and destination.
				if v.UDPPortA == "" && v.UDPPortB == "" {
					next("udp_port_a", "", "udp")
					if port := values["udp_port_a"]; port != "" {
						values["udp_port_b"] = port
					}
				} else {
					out.PortState = mirrorEncapPort(v, nodes, canSuggestPort, values)
				}
			}
		}
	}
	if v.ControlBind != "" || v.ControlDial != "" {
		return out
	}
	if v.Transfer == "frp" {
		// The paired form proposes the same port for the TCP control and the
		// selected UDP listener. Explicit bind/dial overrides remain authoritative.
		if v.FRPProtocol == "quic" || v.FRPProtocol == "kcp" {
			next("control_port", v.ControlPort, "tcp", "udp")
		} else {
			next("control_port", v.ControlPort, "tcp")
		}
	} else if mode, ok := strings.CutPrefix(v.Transfer, "backhaul:"); ok {
		if p, valid := protocol.BackhaulProfile(mode); valid {
			if p.TunnelUDP {
				next("control_port", v.ControlPort, "tcp", "udp")
			} else {
				next("control_port", v.ControlPort, "tcp")
			}
		}
	}
	return out
}

// Select over all RFC1918 /30 slots, without hardcoding a deployment's
// subnet, scanning millions of addresses, or persisting an allocator.
// Merge occupied intervals and choose a stable hash-derived free slot.
type connectionSlotRange struct{ start, end uint64 } // half-open /30 slot numbers
func ipv4Number(a netip.Addr) uint64                 { b := a.As4(); return uint64(binary.BigEndian.Uint32(b[:])) }
func suggestPrivatePair(seed string, blocked []netip.Prefix, link protocol.Link) (string, string) {
	pools := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("172.16.0.0/12"), netip.MustParsePrefix("192.168.0.0/16")}
	var occupied []connectionSlotRange
	for _, p := range blocked {
		if !p.IsValid() || !p.Addr().Is4() {
			continue
		}
		begin := ipv4Number(p.Masked().Addr())
		end := begin + (uint64(1) << uint(32-p.Bits()))
		occupied = append(occupied, connectionSlotRange{begin / 4, (end + 3) / 4})
	}
	slices.SortFunc(occupied, func(a, b connectionSlotRange) int {
		if a.start < b.start {
			return -1
		}
		if a.start > b.start {
			return 1
		}
		return 0
	})
	var free []connectionSlotRange
	var count uint64
	add := func(a, b uint64) {
		if a < b {
			free = append(free, connectionSlotRange{a, b})
			count += b - a
		}
	}
	for _, p := range pools {
		begin := ipv4Number(p.Addr()) / 4
		end := begin + (uint64(1) << uint(30-p.Bits()))
		cursor := begin
		for _, r := range occupied {
			if r.end <= cursor {
				continue
			}
			if r.start >= end {
				break
			}
			add(cursor, min(r.start, end))
			cursor = max(cursor, min(r.end, end))
		}
		add(cursor, end)
	}
	if count == 0 {
		return "", ""
	}
	n := connectionSeed(seed) % count
	for _, r := range free {
		if n >= r.end-r.start {
			n -= r.end - r.start
			continue
		}
		base := (r.start + n) * 4
		mask := 30
		if link.IsIPsec() {
			mask = 31
		} else if link.Backend == protocol.STLModeMASQUE || link.Backend == protocol.STLModeSpoof {
			mask = 32
		}
		prefix := func(x uint64) string {
			var b [4]byte
			binary.BigEndian.PutUint32(b[:], uint32(x))
			return netip.PrefixFrom(netip.AddrFrom4(b), mask).String()
		}
		if link.IsIPsec() {
			return prefix(base), prefix(base + 1)
		}
		return prefix(base + 1), prefix(base + 2)
	}
	return "", ""
}
func connectionSeed(seed string) uint64 {
	n, _ := strconv.ParseUint(protocol.Digest([]byte(seed))[:16], 16, 64)
	return n
}

func suggestPort(seed string, used, networks []string) string {
	// RFC6335 dynamic/private ports are a suggestion policy, not a
	// permitted range. Project compact intervals once; do not expand
	// an FRP reservation per candidate or repeatedly parse each claim.
	const start, end = 49152, 65535
	changes := make([]int, end-start+2)
	for _, raw := range used {
		v, ok := engine.ParseBindInterval(raw)
		if !ok || !slices.Contains(networks, v.Network) {
			continue
		}
		lo, hi := max(start, int(v.Start)), min(end, int(v.End))
		if lo <= hi {
			changes[lo-start]++
			changes[hi-start+1]--
		}
	}
	unavailable := make([]bool, end-start+1)
	active := 0
	for i := range unavailable {
		active += changes[i]
		unavailable[i] = active > 0
	}
	offset := int(connectionSeed(seed) % uint64(len(unavailable)))
	for i := range unavailable {
		n := (offset + i) % len(unavailable)
		if !unavailable[n] {
			return strconv.Itoa(start + n)
		}
	}
	return ""
}

func mirrorEncapPort(v ConnectionSuggestionSelection, nodes [2]connectionPlanningNode, observed bool, values map[string]string) string {
	if v.UDPPortA != "" && v.UDPPortB != "" {
		return "manual"
	}
	if !observed {
		return "unavailable"
	}
	field, raw := "udp_port_b", v.UDPPortA
	if raw == "" {
		field, raw = "udp_port_a", v.UDPPortB
	}
	port, err := strconv.ParseUint(raw, 10, 16)
	if err != nil || port == 0 {
		return "manual"
	}
	for _, node := range nodes {
		for _, claim := range node.binds {
			b, ok := engine.ParseBindInterval(claim)
			if ok && b.Network == "udp" && port >= uint64(b.Start) && port <= uint64(b.End) {
				return "no_candidate"
			}
		}
	}
	values[field] = raw
	return "suggested"
}
