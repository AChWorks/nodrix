package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// The human-facing single-node and paired forms compile the same native
// endpoint configuration. Only endpoint selection and pairing belong to
// the connection task. Native validation and execution stay in protocol
// and the provider; there is no separate guided-mode capability list.
func nativeFormError(detail string) error {
	return diagnostic.Known("native.form", "validation", errors.New(detail))
}

func nativeFormPort(raw string) (uint16, error) {
	if raw == "" {
		return 0, nil
	}
	p, err := strconv.ParseUint(raw, 10, 16)
	if err != nil {
		return 0, nativeFormError("Invalid selected port.")
	}
	return uint16(p), nil
}

func stlModeGRE(m string) bool {
	backend, _ := (protocol.Link{Backend: m}).STLNativeMode()
	return backend == "gre"
}
func stlModeUDPPorts(m string) bool {
	_, encap := (protocol.Link{Backend: m}).STLNativeMode()
	return encap == "fou" || encap == "gue"
}

// Keep all attempted values on validation failure. Repeated fields are
// positional rows, not independent arrays that can silently lose a column.
func nativeFormRows(values url.Values, fields []string) ([]map[string]string, bool) {
	count := 0
	for _, k := range fields {
		count = max(count, len(values[k]))
	}
	rows := make([]map[string]string, count)
	complete := true
	for i := range rows {
		rows[i] = map[string]string{}
		for _, k := range fields {
			if len(values[k]) != count {
				complete = false
			}
			if i < len(values[k]) {
				rows[i][k] = values[k][i]
			}
		}
	}
	return rows, complete
}

func stlFieldName(key, side string) string {
	if side == "" {
		return key
	}
	return key + "_" + side
}

func parsePlainSTLForm(v url.Values, side, peer string) (*protocol.Link, error) {
	l := &protocol.Link{Backend: v.Get("backend"), UnderlayLocal: v.Get("underlay_local"), UnderlayPeer: v.Get("underlay_peer"), Local: v.Get("local"), Peer: v.Get("peer")}
	key, port := v.Get("key"), v.Get("udp_port")
	if side != "" {
		l = &protocol.Link{Backend: v.Get("mode"), UnderlayLocal: v.Get("underlay_" + side), UnderlayPeer: v.Get("underlay_" + peer), Local: v.Get("prefix_" + side), Peer: v.Get("prefix_" + peer)}
		key, port = "", ""
		if stlModeGRE(l.Backend) {
			key = v.Get("gre_key")
		}
		if stlModeUDPPorts(l.Backend) {
			port = v.Get("udp_port_" + side)
		}
	}
	if !slices.Contains(protocol.STLPlainModes(), l.Backend) {
		return l, nativeFormError("Select an implemented plain STL mode; use Connections for protected pairing.")
	}
	if key != "" {
		n, err := strconv.ParseUint(key, 10, 32)
		if err != nil {
			return l, nativeFormError("Invalid GRE key.")
		}
		k := uint32(n)
		l.Key = &k
	}
	var err error
	l.UDPPort, err = nativeFormPort(port)
	if err != nil {
		return l, err
	}
	backend, _ := l.STLNativeMode()
	l.Native, err = parsePlainSTLOptions(v, side, backend)
	return l, err
}

func plainSTLModesWhere(predicate func(string) bool) string {
	var modes []string
	for _, mode := range protocol.STLPlainModes() {
		if predicate(mode) {
			modes = append(modes, mode)
		}
	}
	return strings.Join(modes, ",")
}

func stlGREConditions() string { return "backend:" + plainSTLModesWhere(stlModeGRE) }
func stlUDPConditions() string { return "backend:" + plainSTLModesWhere(stlModeUDPPorts) }
func stlGREUDPConditions() string {
	return "backend:" + plainSTLModesWhere(func(mode string) bool { return stlModeGRE(mode) && stlModeUDPPorts(mode) })
}
func stlIPIPUDPConditions() string {
	return "backend:" + plainSTLModesWhere(func(mode string) bool { return !stlModeGRE(mode) && stlModeUDPPorts(mode) })
}

func fillPlainSTLFields(f map[string]string, l protocol.Link) {
	f["underlay_local"], f["underlay_peer"], f["local"], f["peer"], f["backend"] = l.UnderlayLocal, l.UnderlayPeer, l.Local, l.Peer, l.Backend
	if l.UDPPort != 0 {
		f["udp_port"] = fmt.Sprint(l.UDPPort)
	}
	if l.Key != nil {
		f["key"] = fmt.Sprint(*l.Key)
	}
	if l.Native == nil {
		return
	}
	if m := l.Native.MTU; m != nil {
		f["mtu_mode"] = m.Mode
		if m.Mode == "manual" {
			f["mtu_bytes"] = fmt.Sprint(m.Bytes)
		}
	}
	if q := l.Native.TXQueue; q != nil {
		f["tx_queue_mode"] = "unmanaged"
		if q.Managed {
			f["tx_queue_mode"], f["tx_queue_packets"] = "managed", fmt.Sprint(q.Packets)
		}
	}
	if g := l.Native.GRE; g != nil {
		f["gre_ttl"], f["gre_tos"] = fmt.Sprint(g.TTL), fmt.Sprint(g.TOS)
		for k, value := range map[string]bool{"gre_disable_pmtud": g.DisablePMTUD, "gre_checksum": g.Checksum, "gre_sequence": g.Sequence} {
			f[k] = "no"
			if value {
				f[k] = "yes"
			}
		}
	}
}

var plainSTLOptionFields = []string{"mtu_mode", "mtu_bytes", "tx_queue_mode", "tx_queue_packets", "gre_ttl", "gre_tos", "gre_disable_pmtud", "gre_checksum", "gre_sequence"}

var backhaulMappingFields = []string{"entry", "end_port", "backend"}

// Carry only the row number across presentation boundaries. Arbitrary
// parser diagnostics may include submitted data and must stay private.
type missingBackhaulEntry int

func (row missingBackhaulEntry) message(lang string) string {
	return fmt.Sprintf(panelText(lang, "backhaul_missing_entry"), int(row))
}

func (row missingBackhaulEntry) Error() string { return row.message("en") }

func backhaulEntryRow(err error) missingBackhaulEntry {
	var row missingBackhaulEntry
	errors.As(err, &row)
	return row
}

func needsBackhaulEntry(entry, end, backend string) bool {
	return entry == "" && (end != "" || backend != "")
}

func parseBackhaulMappings(v url.Values) ([]protocol.BackhaulMapping, error) {
	rows, complete := nativeFormRows(v, backhaulMappingFields)
	if !complete {
		return nil, nativeFormError("Incomplete Backhaul mapping row.")
	}
	var mappings []protocol.BackhaulMapping
	for i, row := range rows {
		if needsBackhaulEntry(row["entry"], row["end_port"], row["backend"]) {
			return nil, diagnostic.Known("native.form", "validation", missingBackhaulEntry(i+1))
		}
		if row["entry"] == "" {
			continue
		}
		end, err := nativeFormPort(row["end_port"])
		if err != nil {
			return nil, err
		}
		mappings = append(mappings, protocol.BackhaulMapping{Bind: row["entry"], EndPort: end, Backend: row["backend"]})
	}
	return mappings, nil
}

func backhaulMappingRows(b protocol.Backhaul) []map[string]string {
	var rows []map[string]string
	for _, m := range b.PortMappings() {
		end := ""
		if m.EndPort != 0 {
			end = fmt.Sprint(m.EndPort)
		}
		rows = append(rows, map[string]string{"entry": m.Bind, "end_port": end, "backend": m.Backend})
	}
	return rows
}

func backhaulOptionValues(b protocol.Backhaul) url.Values {
	v := make(url.Values)
	if b.Native != nil {
		for _, f := range b.Native.Options.Entries(b) {
			if f.Present {
				v.Set("bh_"+b.Role+"_"+f.Name, fmt.Sprint(f.Value))
			}
		}
	}
	return v
}

func parseBackhaulForm(v url.Values, mode, role, tunnel, credential string) (*protocol.Backhaul, error) {
	b := &protocol.Backhaul{Role: role, Transport: mode, Tunnel: tunnel, Credential: credential}
	profile, ok := protocol.BackhaulProfile(mode)
	if !ok {
		return b, nativeFormError("Select a supported Backhaul transport.")
	}
	opts, err := parseBackhaulOptions(v, mode, role)
	if err != nil {
		return b, err
	}
	if role == protocol.BackhaulServer {
		mappings, err := parseBackhaulMappings(v)
		if err != nil {
			return b, err
		}
		b.Native = &protocol.BackhaulNativeConfig{Mappings: mappings, Options: opts}
		b.UDP = v.Get("accept_udp") == "yes"
		if profile.TLS {
			b.TLS = &protocol.BackhaulTLS{Certificate: v.Get("certificate"), Key: v.Get("private_key")}
		}
	} else if opts != (protocol.BackhaulOptions{}) {
		b.Native = &protocol.BackhaulNativeConfig{Options: opts}
	}
	return b, nil
}

func backhaulTransportCondition(predicate func(protocol.BackhaulTransportProfile) bool) string {
	var modes []string
	for _, mode := range protocol.NativeBackhaulTransports() {
		p, ok := protocol.BackhaulProfile(mode)
		if ok && predicate(p) {
			modes = append(modes, mode)
		}
	}
	return "transport:" + strings.Join(modes, ",")
}

func backhaulTLSCondition() string {
	return backhaulTransportCondition(func(p protocol.BackhaulTransportProfile) bool { return p.TLS })
}
func backhaulUDPCondition() string {
	return backhaulTransportCondition(func(p protocol.BackhaulTransportProfile) bool { return p.AcceptUDP })
}

// Project each option once for the selected role, with applicability
// derived from the native profile. The UI switches without rebuilding a
// draft and without a second, manually maintained list of options.
func backhaulRoleFields(role string) []backhaulFormField {
	modesByOption := make(map[string][]string)
	for _, mode := range protocol.NativeBackhaulTransports() {
		for _, field := range backhaulFormFields(mode, role) {
			modesByOption[field.Name] = append(modesByOption[field.Name], mode)
		}
	}
	var fields []backhaulFormField
	for _, o := range (protocol.BackhaulOptions{}).Entries(protocol.Backhaul{Role: role}) {
		if modes := modesByOption[o.Name]; len(modes) != 0 {
			fields = append(fields, backhaulFormField{Key: "bh_" + role + "_" + o.Name, Name: o.Name, Type: o.Type, When: "transport:" + strings.Join(modes, ",")})
		}
	}
	return fields
}

func operationFormValues(f map[string]string) url.Values {
	v := make(url.Values, len(f))
	for k, s := range f {
		v.Set(k, s)
	}
	return v
}

// Native omission is represented by a blank field. Explicit zero and false
// are retained; provider-specific applicability is owned by protocol.
type backhaulFormField struct{ Key, Name, Type, When string }

func connectionBackhaulFields(transfer, role string) []backhaulFormField {
	mode, ok := strings.CutPrefix(transfer, "backhaul:")
	if !ok {
		return nil
	}
	return backhaulFormFields(mode, role)
}

func panelNativeOptionLabel(lang, name string) string {
	key := "native_option_" + name
	if label := panelText(lang, key); label != key {
		return label
	}
	return name
}

func backhaulFormFields(mode, role string) []backhaulFormField {
	var fields []backhaulFormField
	for _, o := range (protocol.BackhaulOptions{}).Entries(protocol.Backhaul{Role: role, Transport: mode}) {
		if o.Applicable {
			fields = append(fields, backhaulFormField{Key: "bh_" + role + "_" + o.Name, Name: o.Name, Type: o.Type})
		}
	}
	return fields
}
func parseBackhaulOptions(v url.Values, mode, role string) (protocol.BackhaulOptions, error) {
	var out protocol.BackhaulOptions
	prefix := "bh_" + role + "_"
	values := map[string]any{}
	// Parse every known field so invalid role/transport selections fail
	// explicitly instead of silently dropping the operator's intent.
	known := map[string]bool{}
	b := protocol.Backhaul{Role: role, Transport: mode}
	for _, o := range out.Entries(b) {
		key := prefix + o.Name
		known[key] = true
		raw := v.Get(key)
		if raw == "" {
			continue
		}
		if !o.Applicable {
			return out, nativeFormError("Backhaul option not applicable: " + o.Name)
		}
		switch o.Type {
		case "boolean":
			if raw != "true" && raw != "false" {
				return out, nativeFormError("Invalid Backhaul boolean: " + o.Name)
			}
			values[o.Name] = raw == "true"
		case "integer":
			n, e := strconv.Atoi(raw)
			if e != nil {
				return out, nativeFormError("Invalid Backhaul integer: " + o.Name)
			}
			values[o.Name] = n
		case "uint16":
			n, e := nativeFormPort(raw)
			if e != nil {
				return out, e
			}
			values[o.Name] = n
		case "string":
			values[o.Name] = raw
		default:
			return out, nativeFormError("Unknown Backhaul option type: " + o.Type)
		}
	}
	for key := range v {
		if strings.HasPrefix(key, prefix) && !known[key] && v.Get(key) != "" {
			return out, nativeFormError("Unknown Backhaul option: " + key)
		}
	}
	raw, err := json.Marshal(values)
	if err != nil {
		return out, err
	}
	if err = json.Unmarshal(raw, &out); err != nil {
		return out, err
	}
	return out, out.Validate(b)
}

func stlFormMTU(v url.Values, side string) (*protocol.STLMTUPolicy, error) {
	mode, raw := v.Get(stlFieldName("mtu_mode", side)), v.Get(stlFieldName("mtu_bytes", side))
	if mode == "" {
		mode, raw = v.Get("mtu_mode"), v.Get("mtu_bytes")
	}
	if mode != "" {
		mtu := 0
		if mode == "manual" && raw != "" {
			var err error
			mtu, err = strconv.Atoi(raw)
			if err != nil {
				return nil, nativeFormError("Invalid MTU.")
			}
		}
		return &protocol.STLMTUPolicy{Mode: mode, Bytes: mtu}, nil
	}
	return nil, nil
}

func parsePlainSTLOptions(v url.Values, side, backend string) (*protocol.STLPlainConfig, error) {
	var n protocol.STLPlainConfig
	var err error
	n.MTU, err = stlFormMTU(v, side)
	if err != nil {
		return nil, err
	}
	mode := v.Get(stlFieldName("tx_queue_mode", side))
	if mode != "" {
		q := protocol.STLTXQueuePolicy{Managed: mode == "managed"}
		if mode != "managed" && mode != "unmanaged" {
			return nil, nativeFormError("Invalid TX queue policy.")
		}
		if raw := v.Get(stlFieldName("tx_queue_packets", side)); q.Managed && raw != "" {
			x, err := strconv.ParseUint(raw, 10, 32)
			if err != nil {
				return nil, nativeFormError("Invalid TX queue count.")
			}
			q.Packets = uint32(x)
		}
		n.TXQueue = &q
	}
	if backend == "gre" {
		g := protocol.STLGREOptions{}
		selected := false
		for _, o := range []struct {
			key string
			dst *uint8
		}{{"ttl", &g.TTL}, {"tos", &g.TOS}} {
			if raw := v.Get(stlFieldName("gre_"+o.key, side)); raw != "" {
				x, err := strconv.ParseUint(raw, 10, 8)
				if err != nil {
					return nil, nativeFormError("Invalid GRE " + o.key)
				}
				*o.dst = uint8(x)
				selected = true
			}
		}
		for _, o := range []struct {
			key string
			dst *bool
		}{{"disable_pmtud", &g.DisablePMTUD}, {"checksum", &g.Checksum}, {"sequence", &g.Sequence}} {
			if raw := v.Get(stlFieldName("gre_"+o.key, side)); raw != "" {
				if raw != "yes" && raw != "no" {
					return nil, nativeFormError("Invalid GRE " + o.key)
				}
				*o.dst = raw == "yes"
				selected = true
			}
		}
		if selected {
			n.GRE = &g
		}
	}
	if n.MTU == nil && n.TXQueue == nil && n.GRE == nil {
		return nil, nil
	}
	return &n, nil
}

func connectionAcceptUDP(transfer string) bool {
	mode, ok := strings.CutPrefix(transfer, "backhaul:")
	p, found := protocol.BackhaulProfile(mode)
	return ok && found && p.AcceptUDP
}

func nativeOperationEngines() []string { return []string{"stl", "backhaul", "frp", "address", "route"} }
func nativeOperationActions() []string {
	return []string{"ensure", "inspect", "adopt", "remove", "reconcile"}
}

func nativeRecordForm(r protocol.Resource) bool {
	if r.Link != nil {
		return slices.Contains(protocol.STLPlainModes(), r.Link.Backend)
	}
	return r.Backhaul == nil || r.Backhaul.Role != protocol.BackhaulServer || r.Backhaul.Native != nil
}

func nativeResourceCatalogURL(node, resource string) string {
	return "/connectivity?" + (url.Values{"node": {node}, "q": {resource}}).Encode()
}
