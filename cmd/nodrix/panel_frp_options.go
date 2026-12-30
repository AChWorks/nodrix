package main

import (
	"fmt"
	"maps"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/AChWorks/nodrix/internal/protocol"
)

// One explicit list of public fields for the panel, console and review.
// Scope shared option names by role so the two endpoints can differ.
type frpOption struct {
	Key    string
	target any
}

type frpOptions []frpOption

func frpServerOptions(s *protocol.FRPServerOptions) frpOptions {
	return frpOptions{
		{"frp_server_kcp_bind_port", &s.KCPBindPort},
		{"frp_server_quic_bind_port", &s.QUICBindPort},
		{"frp_server_quic_keepalive_period", &s.QUICKeepalivePeriod},
		{"frp_server_quic_max_idle_timeout", &s.QUICMaxIdleTimeout},
		{"frp_server_quic_max_incoming_streams", &s.QUICMaxIncomingStreams},
		{"frp_server_tcp_mux", &s.TCPMux},
		{"frp_server_tcp_mux_keepalive_interval", &s.TCPMuxKeepaliveInterval},
		{"frp_server_tcp_keepalive", &s.TCPKeepalive},
		{"frp_server_max_pool_count", &s.MaxPoolCount},
		{"frp_server_heartbeat_timeout", &s.HeartbeatTimeout},
		{"frp_server_udp_packet_size", &s.UDPPacketSize},
		{"frp_server_max_ports_per_client", &s.MaxPortsPerClient},
		{"frp_server_user_conn_timeout", &s.UserConnTimeout},
		{"frp_server_detailed_errors_to_client", &s.DetailedErrorsToClient},
		{"frp_server_vhost_http_port", &s.VhostHTTPPort},
		{"frp_server_vhost_http_timeout", &s.VhostHTTPTimeout},
		{"frp_server_vhost_https_port", &s.VhostHTTPSPort},
		{"frp_server_tcp_mux_http_connect_port", &s.TCPMuxHTTPConnectPort},
		{"frp_server_tcp_mux_passthrough", &s.TCPMuxPassthrough},
		{"frp_server_subdomain_host", &s.SubDomainHost},
	}
}

func frpClientOptions(c *protocol.FRPClientOptions) frpOptions {
	return frpOptions{
		{"frp_client_protocol", &c.Protocol},
		{"frp_client_wire_protocol", &c.WireProtocol},
		{"frp_client_quic_keepalive_period", &c.QUICKeepalivePeriod},
		{"frp_client_quic_max_idle_timeout", &c.QUICMaxIdleTimeout},
		{"frp_client_quic_max_incoming_streams", &c.QUICMaxIncomingStreams},
		{"frp_client_dial_server_timeout", &c.DialServerTimeout},
		{"frp_client_dial_server_keepalive", &c.DialServerKeepalive},
		{"frp_client_pool_count", &c.PoolCount},
		{"frp_client_tcp_mux", &c.TCPMux},
		{"frp_client_tcp_mux_keepalive_interval", &c.TCPMuxKeepaliveInterval},
		{"frp_client_heartbeat_interval", &c.HeartbeatInterval},
		{"frp_client_heartbeat_timeout", &c.HeartbeatTimeout},
		{"frp_client_disable_custom_tls_first_byte", &c.DisableCustomTLSFirstByte},
		{"frp_client_udp_packet_size", &c.UDPPacketSize},
	}
}

func frpProxyOptions(p *protocol.FRPProxyOptions) frpOptions {
	return frpOptions{
		{"frp_proxy_enabled", &p.Enabled},
		{"frp_proxy_use_encryption", &p.UseEncryption},
		{"frp_proxy_use_compression", &p.UseCompression},
		{"frp_proxy_bandwidth_limit", &p.BandwidthLimit},
		{"frp_proxy_bandwidth_limit_mode", &p.BandwidthLimitMode},
		{"frp_proxy_protocol_version", &p.ProxyProtocolVersion},
		{"frp_proxy_health_check_type", &p.HealthCheckType},
		{"frp_proxy_health_check_timeout", &p.HealthCheckTimeout},
		{"frp_proxy_health_check_max_failed", &p.HealthCheckMaxFailed},
		{"frp_proxy_health_check_interval", &p.HealthCheckInterval},
		{"frp_proxy_health_check_path", &p.HealthCheckPath},
	}
}

func frpOptionFields(scope string) frpOptions {
	switch scope {
	case "server":
		return frpServerOptions(&protocol.FRPServerOptions{})
	case "client":
		return frpClientOptions(&protocol.FRPClientOptions{})
	case "proxy":
		return frpProxyOptions(&protocol.FRPProxyOptions{})
	}
	return nil
}

func (opts frpOptions) keys() []string {
	keys := make([]string, len(opts))
	for i, o := range opts {
		keys[i] = o.Key
	}
	return keys
}

func (o frpOption) Choices() []string {
	if _, ok := o.target.(**bool); ok {
		return []string{"true", "false"}
	}
	switch o.Key {
	case "frp_client_protocol":
		return protocol.NativeFRPTransports()
	case "frp_client_wire_protocol", "frp_proxy_protocol_version":
		return []string{"v1", "v2"}
	case "frp_proxy_bandwidth_limit_mode":
		return []string{"client", "server"}
	case "frp_proxy_health_check_type":
		return []string{"tcp", "http"}
	}
	return nil
}

func frpOptionalValue[T any](v *T) string {
	if v == nil {
		return ""
	}
	return fmt.Sprint(*v)
}

func (o frpOption) value() string {
	switch p := o.target.(type) {
	case **bool:
		return frpOptionalValue(*p)
	case **int:
		return frpOptionalValue(*p)
	case **int64:
		return frpOptionalValue(*p)
	case *string:
		return *p
	case *uint16:
		if *p != 0 {
			return fmt.Sprint(*p)
		}
	}
	return ""
}

func (opts frpOptions) fill(row map[string]string) {
	for _, o := range opts {
		row[o.Key] = o.value()
	}
}

func (opts frpOptions) parse(row map[string]string) error {
	for _, o := range opts {
		raw := row[o.Key]
		if raw == "" {
			continue
		}
		if choices := o.Choices(); len(choices) > 0 && !slices.Contains(choices, raw) {
			return frpFormError("frp.options", "Invalid FRP choice: "+o.Key)
		}
		var err error
		switch p := o.target.(type) {
		case **bool:
			b := raw == "true"
			*p = &b
		case **int:
			var n int
			n, err = strconv.Atoi(raw)
			*p = &n
		case **int64:
			var n int64
			n, err = strconv.ParseInt(raw, 10, 64)
			*p = &n
		case *uint16:
			*p, err = nativeFormPort(raw)
		case *string:
			*p = raw
		default:
			return frpFormError("frp.options", "Unknown FRP option: "+o.Key)
		}
		if err != nil {
			return frpFormError("frp.options", "Invalid FRP number: "+o.Key)
		}
	}
	return nil
}

var frpServerOptionKeys = frpOptionFields("server").keys()
var frpClientOptionKeys = frpOptionFields("client").keys()
var frpProxyOptionKeys = slices.Concat(frpRouteFields, frpOptionFields("proxy").keys())

// Older drafts omit entire option columns. Every submitted column must
// still have one value per proxy, including blank values.
func frpProxyColumns(values url.Values, base []string) []string {
	fields := slices.Clone(base)
	for _, key := range frpProxyOptionKeys {
		if values.Has(key) {
			fields = append(fields, key)
		}
	}
	return fields
}

func (o frpOption) ListenerTransport() string {
	switch o.Key {
	case "frp_server_kcp_bind_port":
		return "kcp"
	case "frp_server_quic_bind_port":
		return "quic"
	}
	return ""
}

// Controls sharing a proxy row must submit one value per column even
// when a particular option is inapplicable. Retain populated options
// visibly for correction if the protocol changes.
func (o frpOption) When(pair bool) string {
	if transport := o.ListenerTransport(); transport != "" {
		if pair {
			return "frp_client_protocol:" + transport
		}
		return ""
	}
	switch o.Key {
	case "frp_server_vhost_http_timeout":
		return "frp_server_vhost_http_port:*"
	case "frp_server_tcp_mux_passthrough":
		return "frp_server_tcp_mux_http_connect_port:*"
	case "frp_proxy_bandwidth_limit_mode":
		return "frp_proxy_bandwidth_limit:*"
	case "frp_proxy_health_check_timeout", "frp_proxy_health_check_max_failed", "frp_proxy_health_check_interval":
		return "frp_proxy_health_check_type:tcp,http"
	case "frp_proxy_health_check_path":
		return "frp_proxy_health_check_type:http"
	default:
		if strings.HasPrefix(o.Key, "frp_server_quic_") && !pair {
			return "frp_server_quic_bind_port:*"
		}
		if strings.Contains(o.Key, "_quic_") {
			return "frp_client_protocol:quic"
		}
	}
	return ""
}

// Editors send explicit blanks to clear a setting. If an older form
// lacks a whole column, keep its observed setting on the matching proxy
// even when other rows were removed or reordered.
func retainFRPOptions(o *panelOperations, submitted url.Values) url.Values {
	v := make(url.Values, len(submitted))
	maps.Copy(v, submitted)
	fields := frpClientOptionKeys
	if o.Form["role"] == "server" {
		fields = frpServerOptionKeys
	}
	for _, key := range fields {
		if !v.Has(key) && o.Form[key] != "" {
			v.Set(key, o.Form[key])
		}
	}
	if len(o.FRPProxyRows) == 0 {
		return v
	}
	byName := map[string]map[string]string{}
	for _, row := range o.FRPProxyRows {
		byName[row["frp_proxy_name"]] = row
	}
	for _, key := range frpProxyOptionKeys {
		if !v.Has(key) {
			for _, name := range v["frp_proxy_name"] {
				v.Add(key, byName[name][key])
			}
		}
	}
	return v
}
