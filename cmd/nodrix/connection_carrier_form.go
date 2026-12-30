package main

import (
	"net/url"
	"strconv"

	"github.com/AChWorks/nodrix/internal/protocol"
)

func connectionCarrierMode(mode string) bool {
	return mode == protocol.STLModeWSS || mode == protocol.STLModeQUIC || mode == protocol.STLModeMASQUE || mode == protocol.STLModeSpoof
}

// Both guided surfaces render these same selected native fields.
// Choices are native values; a blank optional value preserves omission.
type connectionCarrierField struct {
	Key      string
	Choices  []string
	Required bool
}

func connectionCarrierFields(mode string) []connectionCarrierField {
	if !connectionCarrierMode(mode) {
		return nil
	}
	if mode == protocol.STLModeSpoof {
		return []connectionCarrierField{
			{Key: "udp_port_a", Required: true}, {Key: "udp_port_b", Required: true},
			{Key: "spoof_outer_protocol", Choices: append([]string{""}, protocol.STLSpoofOuterProtocols()...)},
			{Key: "spoof_alternates_a"}, {Key: "spoof_alternates_b"},
		}
	}
	fields := []connectionCarrierField{
		{Key: "carrier_listener_side", Choices: []string{"a", "b"}, Required: true},
		{Key: "carrier_port", Required: true},
		{Key: "carrier_tls_server_name", Required: mode == protocol.STLModeMASQUE},
	}
	if mode != protocol.STLModeMASQUE {
		fields = append(fields, connectionCarrierField{Key: "carrier_forward_udp_port", Required: true},
			connectionCarrierField{Key: "udp_port_a", Required: true}, connectionCarrierField{Key: "udp_port_b", Required: true},
			connectionCarrierField{Key: "keepalive_a"}, connectionCarrierField{Key: "keepalive_b"})
	}
	switch mode {
	case protocol.STLModeWSS:
		fields = append(fields, connectionCarrierField{Key: "carrier_public_tls", Choices: []string{"", "true", "false"}})
	case protocol.STLModeQUIC:
		fields = append(fields, connectionCarrierField{Key: "carrier_obfuscation", Choices: []string{"", "plain", "salamander"}},
			connectionCarrierField{Key: "carrier_public_http3", Choices: []string{"", "true", "false"}})
	case protocol.STLModeMASQUE:
		fields = append(fields, connectionCarrierField{Key: "carrier_transport", Choices: []string{"", "h2", "h3"}},
			connectionCarrierField{Key: "carrier_public_tls", Choices: []string{"", "true", "false"}},
			connectionCarrierField{Key: "carrier_server_trust", Choices: []string{"", "system"}},
			connectionCarrierField{Key: "carrier_certificate_generation"},
			connectionCarrierField{Key: "carrier_certificate_validity_days"})
	}
	return fields
}

func carrierFormBool(raw string) (*bool, error) {
	switch raw {
	case "":
		return nil, nil
	case "true", "false":
		b := raw == "true"
		return &b, nil
	}
	return nil, connectionFormError("Invalid native carrier boolean.")
}

func connectionCarrierCreate(v url.Values, id, mode, local, peer string) (*protocol.STLCarrierCreate, error) {
	c := &protocol.STLCarrierCreate{LinkID: id, UnderlayLocal: v.Get("underlay_" + local), UnderlayPeer: v.Get("underlay_" + peer), Local: v.Get("prefix_" + local), Peer: v.Get("prefix_" + peer)}
	if mode == protocol.STLModeSpoof {
		a, err := nativeFormPort(v.Get("udp_port_" + local))
		if err != nil {
			return nil, err
		}
		b, err := nativeFormPort(v.Get("udp_port_" + peer))
		if err != nil {
			return nil, err
		}
		c.Spoof = &protocol.STLSpoofCreate{ListenPort: a, PeerPort: b, OuterProtocol: v.Get("spoof_outer_protocol"), LocalAlternates: v.Get("spoof_alternates_" + local), PeerAlternates: v.Get("spoof_alternates_" + peer)}
		return c, c.Validate()
	}
	listener := v.Get("carrier_listener_side")
	if listener == "" {
		listener = "a"
	}
	if listener != "a" && listener != "b" {
		return nil, connectionFormError("Select the native listener endpoint.")
	}
	role := "dial"
	if listener == local {
		role = "listen"
	}
	port, err := nativeFormPort(v.Get("carrier_port"))
	if err != nil {
		return nil, err
	}
	name := v.Get("carrier_tls_server_name")
	if mode != protocol.STLModeMASQUE {
		a, err := nativeFormPort(v.Get("udp_port_" + local))
		if err != nil {
			return nil, err
		}
		b, err := nativeFormPort(v.Get("udp_port_" + peer))
		if err != nil {
			return nil, err
		}
		k, err := nativeFormPort(v.Get("keepalive_" + local))
		if err != nil {
			return nil, err
		}
		l, err := nativeFormPort(v.Get("keepalive_" + peer))
		if err != nil {
			return nil, err
		}
		c.WireGuard = &protocol.STLCarrierWireGuardCreate{ListenPort: a, PeerPort: b, LocalKeepalive: k, PeerKeepalive: l}
		forward, err := nativeFormPort(v.Get("carrier_forward_udp_port"))
		if err != nil {
			return nil, err
		}
		if role == "listen" {
			c.PeerForwardUDPPort = forward
			forward = 0
		}
		if mode == protocol.STLModeWSS {
			public, err := carrierFormBool(v.Get("carrier_public_tls"))
			if err != nil {
				return nil, err
			}
			c.WSS = &protocol.STLWSSConfig{Role: role, TCPPort: port, ForwardUDPPort: forward, TLSServerName: name, PublicTLS: public}
		} else {
			public, err := carrierFormBool(v.Get("carrier_public_http3"))
			if err != nil {
				return nil, err
			}
			c.QUIC = &protocol.STLQUICConfig{Role: role, UDPPort: port, ForwardUDPPort: forward, TLSServerName: name, Obfuscation: v.Get("carrier_obfuscation"), PublicHTTP3: public}
		}
	} else {
		public, err := carrierFormBool(v.Get("carrier_public_tls"))
		if err != nil {
			return nil, err
		}
		m := &protocol.STLMASQUEConfig{Role: role, Transport: v.Get("carrier_transport"), TLSServerName: name, PublicTLS: public, ServerTrust: v.Get("carrier_server_trust")}
		if m.Transport == "h3" {
			m.UDPPort = port
		} else {
			m.TCPPort = port
		}
		c.MASQUE = m
		c.ListenerCertificateGeneration = v.Get("carrier_certificate_generation")
		if raw := v.Get("carrier_certificate_validity_days"); raw != "" {
			c.CertificateValidityDays, err = strconv.Atoi(raw)
			if err != nil {
				return nil, connectionFormError("Invalid certificate validity days.")
			}
		}
		c.MTU, err = stlFormMTU(v, local)
		if err != nil {
			return nil, err
		}
	}
	return c, c.Validate()
}
