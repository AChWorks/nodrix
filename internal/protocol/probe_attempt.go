package protocol

import (
	"errors"
	"net/netip"
	"slices"
	"time"
)

// ProbeAttempt is the exact typed result of an explicit measurement. The
// command binds the definition, node, epoch, and resource. Its receipt
// distinguishes a completed acquisition from the actual network outcome.
type ProbeAttempt struct {
	StartedAt             time.Time    `json:"started_at"`
	ObservedAt            time.Time    `json:"observed_at"`
	SourceAnchor          SourceAnchor `json:"source_anchor,omitempty"`
	SpecSHA256            string       `json:"spec_sha256"`
	ConfigurationRevision string       `json:"configuration_revision,omitempty"`
	ConfigurationOrigin   string       `json:"configuration_origin,omitempty"`
	Outcome               string       `json:"outcome"`
	Stage                 string       `json:"stage"`
	Reason                string       `json:"reason"`
	ElapsedNS             int64        `json:"elapsed_ns"`
	LocalEndpoint         string       `json:"local_endpoint,omitempty"`
	Connected             bool         `json:"tcp_connected"`
	HTTPStatus            int          `json:"http_status,omitempty"`
	DNSRCode              *uint16      `json:"dns_rcode,omitempty"`
	DNSAnswers            int          `json:"dns_answers,omitempty"`
}

func (v ProbeAttempt) Validate(spec NativeProbeSpec) error {
	if (v.ConfigurationRevision != "" || v.ConfigurationOrigin != "") &&
		(!ValidDigest(v.ConfigurationRevision) || (v.ConfigurationOrigin != "local" && v.ConfigurationOrigin != "managed")) {
		return errors.New("invalid probe configuration provenance")
	}

	if spec.Validate() != nil || v.SpecSHA256 != spec.Revision() ||
		v.ElapsedNS < 0 || !slices.Contains([]string{"success", "no_reply", "timeout", "refused", "unexpected_response", "unavailable", "canceled"}, v.Outcome) ||
		!slices.Contains([]string{"prepare", "binding", "connect", "echo", "tls", "http", "dns"}, v.Stage) || !ValidID(v.Reason) {
		return errors.New("invalid probe evidence identity or outcome")
	}
	if v.LocalEndpoint != "" {
		endpoint, err := netip.ParseAddrPort(v.LocalEndpoint)
		if err != nil || spec.Kind == "icmp" || endpoint.Port() == 0 {
			return errors.New("invalid observed local socket identity")
		}
		local, err := ParseProbeAddress(endpoint.Addr().String())
		target := netip.MustParseAddr(spec.Address)
		if err != nil || local.Is4() != target.Is4() {
			return errors.New("observed local socket address family differs from target")
		}
		if spec.BindAddress != "" {
			bound := netip.MustParseAddr(spec.BindAddress)
			if local.WithZone("") != bound.WithZone("") {
				return errors.New("observed local socket differs from requested source address")
			}
			// A link-local source scope is part of its identity. The Agent
			// normalizes verified name/index aliases in this observed
			// endpoint to the requested representation. Do not try to
			// resolve a remote node's interface names on the Controller.
			// Linux may omit irrelevant scope IDs for global addresses.
			if bound.IsLinkLocalUnicast() && bound.Zone() != "" && local.Zone() != bound.Zone() {
				return errors.New("observed local socket differs from requested source scope")
			}
		}
	}
	isTCP := slices.Contains([]string{"tcp", "tls", "http", "https", "dns"}, spec.Kind)
	if v.Connected && (!isTCP || v.LocalEndpoint == "") {
		return errors.New("inapplicable TCP evidence")
	}
	if v.HTTPStatus != 0 && (!(spec.Kind == "http" || spec.Kind == "https") || !v.Connected || v.Stage != "http" || v.HTTPStatus < 100 || v.HTTPStatus > 599) {
		return errors.New("invalid HTTP response evidence")
	}
	if v.DNSAnswers < 0 || (v.DNSAnswers != 0 && v.DNSRCode == nil) || (v.DNSRCode != nil && (spec.Kind != "dns" || v.Stage != "dns")) {
		return errors.New("invalid DNS response evidence")
	}
	if v.Outcome == "success" {
		stage := map[string]string{"tcp": "connect", "icmp": "echo", "udp_echo": "echo", "tls": "tls", "http": "http", "https": "http", "dns": "dns"}[spec.Kind]
		if stage != v.Stage || v.Reason != "observed_response" || (spec.Kind != "icmp" && v.LocalEndpoint == "") || (isTCP && spec.Kind != "dns" && !v.Connected) ||
			((spec.Kind == "http" || spec.Kind == "https") && !spec.ExpectedHTTPStatus(v.HTTPStatus)) ||
			(spec.Kind == "dns" && (v.DNSRCode == nil || *v.DNSRCode != 0 || v.DNSAnswers == 0)) {
			return errors.New("success lacks protocol-specific evidence")
		}
	}
	return nil
}
