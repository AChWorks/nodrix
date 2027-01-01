package protocol

import (
	"errors"
	"net"
	"net/netip"
	"strconv"
)

// The native configuration is an explicit alternative to the historical
// one-mapping shape. An empty mapping list is a native control-only server.
// Optional values retain native omission/zero/false distinctions.
type BackhaulNativeConfig struct {
	Mappings []BackhaulMapping `json:"mappings,omitempty"`
	Options  BackhaulOptions   `json:"options,omitzero"`
}

type BackhaulMapping struct {
	Bind    string `json:"bind"`
	EndPort uint16 `json:"end_port,omitempty"`
	// A bare destination port uses native loopback. Omission selects
	// the corresponding entry port, including for ranges.
	Backend string `json:"backend,omitempty"`
}

func (b Backhaul) PortMappings() []BackhaulMapping {
	if b.Role != BackhaulServer {
		return nil
	}
	if b.Native != nil {
		return b.Native.Mappings
	}
	return []BackhaulMapping{{Bind: b.Entry, Backend: b.Backend}}
}
func (m BackhaulMapping) Interval() (netip.AddrPort, uint16, error) {
	bind := m.Bind
	if n, err := strconv.ParseUint(bind, 10, 16); err == nil && n != 0 {
		bind = net.JoinHostPort("", strconv.FormatUint(n, 10))
	}
	a, err := ParseBindEndpoint(bind)
	if err != nil {
		return a, 0, err
	}
	end := m.EndPort
	if end == 0 {
		end = a.Port()
	}
	if end < a.Port() {
		return a, 0, errors.New("invalid native mapping port range")
	}
	return a, end, nil
}
func (m BackhaulMapping) Validate() error {
	if _, _, err := m.Interval(); err != nil {
		return err
	}
	if m.Backend == "" {
		return nil
	}
	if n, err := strconv.ParseUint(m.Backend, 10, 16); err == nil && n != 0 {
		return nil
	}
	if !dialEndpoint(m.Backend) {
		return errors.New("invalid native mapping destination")
	}
	return nil
}

// NativeBindAt keeps the explicitly selected address family/spelling.
// The canonical claims deliberately use conservative wildcard overlap.
func (m BackhaulMapping) NativeBindAt(port uint16) string {
	host, _, err := net.SplitHostPort(m.Bind)
	if err != nil {
		host = ""
	}
	return net.JoinHostPort(host, strconv.Itoa(int(port)))
}

// NativePortSpecs preserves Backhaul's native compact wildcard ranges.
// An explicitly scoped address range is represented as native individual
// mappings, because upstream's range grammar has no address-qualified form.
func (b Backhaul) NativePortSpecs() []string {
	var out []string
	for _, m := range b.PortMappings() {
		a, end, err := m.Interval()
		if err != nil {
			return nil
		}
		// Only bare ports/ranges have native compact wildcard syntax.
		// Explicit address-qualified ranges preserve each selected bind.
		host, _, _ := net.SplitHostPort(m.NativeBindAt(a.Port()))
		if host == "" && a.Port() != end {
			entry := strconv.Itoa(int(a.Port())) + "-" + strconv.Itoa(int(end))
			if m.Backend != "" {
				entry += "=" + m.Backend
			}
			out = append(out, entry)
			continue
		}
		for n := int(a.Port()); n <= int(end); n++ {
			port := strconv.Itoa(n)
			// Retained single-entry snapshots compare the original TOML byte
			// for byte on edits, including bare or zero-padded bind ports.
			entry := m.Bind
			if b.Native != nil {
				entry = m.NativeBindAt(uint16(n))
			}
			if host == "" && m.Backend == "" {
				out = append(out, port)
				continue
			}
			backend := m.Backend
			if backend == "" {
				backend = port
			}
			out = append(out, entry+"="+backend)
		}
	}
	return out
}

// BackendAt resolves only the native bare-port shorthand. DNS and actual
// reachability remain native runtime concerns, not management admission.
func (m BackhaulMapping) BackendAt(port uint16) string {
	if m.Backend == "" {
		return net.JoinHostPort("127.0.0.1", strconv.Itoa(int(port)))
	}
	if n, err := strconv.ParseUint(m.Backend, 10, 16); err == nil && n != 0 {
		return net.JoinHostPort("127.0.0.1", strconv.FormatUint(n, 10))
	}
	return m.Backend
}

type BackhaulOptions struct {
	LogLevel         *string `json:"log_level,omitempty"`
	SkipOptz         *bool   `json:"skip_optz,omitempty"`
	Nodelay          *bool   `json:"nodelay,omitempty"`
	Keepalive        *int    `json:"keepalive_period,omitempty"`
	ChannelSize      *int    `json:"channel_size,omitempty"`
	Heartbeat        *int    `json:"heartbeat,omitempty"`
	ConnectionPool   *int    `json:"connection_pool,omitempty"`
	RetryInterval    *int    `json:"retry_interval,omitempty"`
	DialTimeout      *int    `json:"dial_timeout,omitempty"`
	AggressivePool   *bool   `json:"aggressive_pool,omitempty"`
	MuxVersion       *int    `json:"mux_version,omitempty"`
	MuxFrameSize     *int    `json:"mux_framesize,omitempty"`
	MuxReceiveBuffer *int    `json:"mux_recievebuffer,omitempty"`
	MuxStreamBuffer  *int    `json:"mux_streambuffer,omitempty"`
	MuxCon           *int    `json:"mux_con,omitempty"`
	MSS              *int    `json:"mss,omitempty"`
	SOReceiveBuffer  *int    `json:"so_rcvbuf,omitempty"`
	SOSendBuffer     *int    `json:"so_sndbuf,omitempty"`
	ProxyProtocol    *bool   `json:"proxy_protocol,omitempty"`
	EdgeIP           *string `json:"edge_ip,omitempty"`
	PPROF            *bool   `json:"pprof,omitempty"`
	Sniffer          *bool   `json:"sniffer,omitempty"`
	WebPort          *uint16 `json:"web_port,omitempty"`
}

// One typed projection owns renderer applicability and capability metadata.
// Values are pointers in the public contract so zero/false differ from
// omitted defaults. Native range/default validation is not reimplemented.
type BackhaulOption struct {
	Name, Type          string
	Value               any
	Present, Applicable bool
}

func backhaulOption[T any](name, kind string, value *T, applicable bool) BackhaulOption {
	o := BackhaulOption{Name: name, Type: kind, Present: value != nil, Applicable: applicable}
	if value != nil {
		o.Value = *value
	}
	return o
}
func (o BackhaulOptions) Entries(b Backhaul) []BackhaulOption {
	server := b.Role == BackhaulServer
	client := b.Role == BackhaulClient
	tcp := b.Transport == BackhaulTCP || b.Transport == BackhaulTCPMux
	mux := b.Transport == BackhaulTCPMux || b.Transport == BackhaulWSMux || b.Transport == BackhaulWSSMux
	ws := b.Transport == BackhaulWS || b.Transport == BackhaulWSS || b.Transport == BackhaulWSMux || b.Transport == BackhaulWSSMux
	stream := b.Transport != BackhaulUDP
	return []BackhaulOption{
		backhaulOption("log_level", "string", o.LogLevel, true),
		backhaulOption("pprof", "boolean", o.PPROF, true),
		backhaulOption("sniffer", "boolean", o.Sniffer, true),
		backhaulOption("web_port", "uint16", o.WebPort, true),
		backhaulOption("skip_optz", "boolean", o.SkipOptz, true),
		backhaulOption("nodelay", "boolean", o.Nodelay, stream),
		backhaulOption("keepalive_period", "integer", o.Keepalive, stream),
		backhaulOption("channel_size", "integer", o.ChannelSize, server),
		backhaulOption("heartbeat", "integer", o.Heartbeat, server),
		backhaulOption("connection_pool", "integer", o.ConnectionPool, client),
		backhaulOption("retry_interval", "integer", o.RetryInterval, client),
		backhaulOption("dial_timeout", "integer", o.DialTimeout, client),
		backhaulOption("aggressive_pool", "boolean", o.AggressivePool, client),
		backhaulOption("mux_version", "integer", o.MuxVersion, mux),
		backhaulOption("mux_framesize", "integer", o.MuxFrameSize, mux),
		backhaulOption("mux_recievebuffer", "integer", o.MuxReceiveBuffer, mux),
		backhaulOption("mux_streambuffer", "integer", o.MuxStreamBuffer, mux),
		backhaulOption("mux_con", "integer", o.MuxCon, mux && server),
		backhaulOption("mss", "integer", o.MSS, tcp),
		backhaulOption("so_rcvbuf", "integer", o.SOReceiveBuffer, tcp),
		backhaulOption("so_sndbuf", "integer", o.SOSendBuffer, tcp),
		backhaulOption("proxy_protocol", "boolean", o.ProxyProtocol, server && (tcp || b.Transport == BackhaulWSMux || b.Transport == BackhaulWSSMux)),
		backhaulOption("edge_ip", "string", o.EdgeIP, client && ws),
	}
}
func (o BackhaulOptions) Validate(b Backhaul) error {
	for _, field := range o.Entries(b) {
		if field.Present && !field.Applicable {
			return errors.New("Backhaul native option not applicable to selected role/transport: " + field.Name)
		}
	}
	return nil
}

// Diagnostic listeners are explicit native options for either role. Native
// v0.7.2 starts its Web monitor only for a positive port. Its usage file is
// also read when sniffer is off; it is managed storage, not a path supplied
// by the remote command. No diagnostics are enabled by omission.
func (b Backhaul) HasUsageFile() bool {
	return b.Native != nil && b.Native.Options.WebPort != nil && *b.Native.Options.WebPort > 0
}
func (b Backhaul) DiagnosticBindings() []BackhaulBinding {
	if b.Native == nil {
		return nil
	}
	o := b.Native.Options
	var out []BackhaulBinding
	if b.HasUsageFile() {
		out = append(out, BackhaulBinding{Kind: BackhaulWebBind, Network: "tcp", Endpoint: net.JoinHostPort("", strconv.Itoa(int(*o.WebPort)))})
	}
	if o.PPROF != nil && *o.PPROF {
		// These are upstream's role-specific, nonconfigurable ports, not
		// management policy or chosen operational defaults.
		port := "6060"
		if b.Role == BackhaulClient {
			port = "6061"
		}
		out = append(out, BackhaulBinding{Kind: BackhaulPPROFBind, Network: "tcp", Endpoint: net.JoinHostPort("0.0.0.0", port)})
	}
	return out
}
