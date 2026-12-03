package evidence

import (
	"encoding/json"
	"errors"
	"net/netip"
	"slices"

	"github.com/AChWorks/nodrix/internal/protocol"
)

// Shared protocol definitions retain the same observation wire identity.
type ProbeLocation = protocol.ProbeLocation
type ProbeObjectRef = protocol.ProbeObjectRef
type ProbeDependency = protocol.ProbeDependency
type NativeProbeSpec = protocol.NativeProbeSpec
type ProbeFilters = protocol.ProbeFilters

func DependencyFor(e RuntimeExpectation) ProbeDependency {
	return ProbeDependency{Node: e.Node, Epoch: e.Epoch, Resource: e.Resource, Fence: e.Fence, SpecSHA256: e.SpecSHA256}
}

// A single bounded attempt, not a rate estimate or host/tunnel verdict.
// ElapsedNS is elapsed attempt time (including local work), not wire RTT.
// Connected is a successful TCP establishment even if a later layer fails.
// LocalEndpoint is actual socket address when available; ICMP does not
// fabricate it from the requested binding. No raw native error strings.
type ProbeEvidence struct {
	TelemetryIdentity
	Spec                  NativeProbeSpec `json:"spec"`
	SpecSHA256            string          `json:"spec_sha256"`
	ConfigurationRevision string          `json:"configuration_revision,omitempty"`
	ConfigurationOrigin   string          `json:"configuration_origin,omitempty"`
	Outcome               string          `json:"outcome"`
	Stage                 string          `json:"stage"`
	Reason                string          `json:"reason"`
	ElapsedNS             int64           `json:"elapsed_ns"`
	LocalEndpoint         string          `json:"local_endpoint,omitempty"`
	Connected             bool            `json:"tcp_connected"`
	HTTPStatus            int             `json:"http_status,omitempty"`
	DNSRCode              *uint16         `json:"dns_rcode,omitempty"`
	DNSAnswers            int             `json:"dns_answers,omitempty"`
}

func (v ProbeEvidence) ValidateReport() error {
	if (v.ConfigurationRevision != "" || v.ConfigurationOrigin != "") &&
		(!protocol.ValidDigest(v.ConfigurationRevision) || (v.ConfigurationOrigin != "local" && v.ConfigurationOrigin != "managed")) {
		return errors.New("invalid probe configuration provenance")
	}

	if v.Spec.Validate() != nil || v.Resource != v.Spec.Resource() || v.SpecSHA256 != v.Spec.Revision() ||
		v.ElapsedNS < 0 || !slices.Contains([]string{"success", "no_reply", "timeout", "refused", "unexpected_response", "unavailable", "canceled"}, v.Outcome) ||
		!slices.Contains([]string{"prepare", "binding", "connect", "echo", "tls", "http", "dns"}, v.Stage) || !protocol.ValidID(v.Reason) {
		return errors.New("invalid probe evidence identity or outcome")
	}
	if v.LocalEndpoint != "" {
		endpoint, err := netip.ParseAddrPort(v.LocalEndpoint)
		if err != nil || v.Spec.Kind == "icmp" || endpoint.Port() == 0 {
			return errors.New("invalid observed local socket identity")
		}
		local, err := protocol.ParseProbeAddress(endpoint.Addr().String())
		target := netip.MustParseAddr(v.Spec.Address)
		if err != nil || local.Is4() != target.Is4() {
			return errors.New("observed local socket address family differs from target")
		}
		if v.Spec.BindAddress != "" {
			bound := netip.MustParseAddr(v.Spec.BindAddress)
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
	isTCP := slices.Contains([]string{"tcp", "tls", "http", "https", "dns"}, v.Spec.Kind)
	if v.Connected && (!isTCP || v.LocalEndpoint == "") {
		return errors.New("inapplicable TCP evidence")
	}
	if v.HTTPStatus != 0 && (!(v.Spec.Kind == "http" || v.Spec.Kind == "https") || !v.Connected || v.Stage != "http" || v.HTTPStatus < 100 || v.HTTPStatus > 599) {
		return errors.New("invalid HTTP response evidence")
	}
	if v.DNSAnswers < 0 || (v.DNSAnswers != 0 && v.DNSRCode == nil) || (v.DNSRCode != nil && (v.Spec.Kind != "dns" || v.Stage != "dns")) {
		return errors.New("invalid DNS response evidence")
	}
	if v.Outcome == "success" {
		stage := map[string]string{"tcp": "connect", "icmp": "echo", "udp_echo": "echo", "tls": "tls", "http": "http", "https": "http", "dns": "dns"}[v.Spec.Kind]
		if stage != v.Stage || v.Reason != "observed_response" || (v.Spec.Kind != "icmp" && v.LocalEndpoint == "") || (isTCP && v.Spec.Kind != "dns" && !v.Connected) ||
			((v.Spec.Kind == "http" || v.Spec.Kind == "https") && !v.Spec.ExpectedHTTPStatus(v.HTTPStatus)) ||
			(v.Spec.Kind == "dns" && (v.DNSRCode == nil || *v.DNSRCode != 0 || v.DNSAnswers == 0)) {
			return errors.New("success lacks protocol-specific evidence")
		}
	}
	return nil
}

func cloneProbeSample(v ProbeEvidence) ProbeEvidence {
	v.Spec = v.Spec.Clone()
	v.DNSRCode = copyValue(v.DNSRCode)
	return v
}

// Shared typed admission decoder; no second dependency parsing rule.
func DecodeProbeEvidence(raw []byte) (ProbeEvidence, error) {
	var v ProbeEvidence
	if err := json.Unmarshal(raw, &v); err != nil {
		return v, err
	}
	_, err := TelemetrySampleIdentity(v)
	return v, err
}

type ProbeFinding struct {
	Code      string `json:"code"`
	NextCheck string `json:"next_check"`
}

// Interpret only this test. Never derive host-down, carrier-down,
// service-wide health or an automatic effect from one attempt.
func InterpretProbe(v *ProbeEvidence, qualified bool) ProbeFinding {
	if !qualified || v == nil {
		return ProbeFinding{"probe_evidence_unqualified", "obtain_recent_observation"}
	}
	switch v.Outcome {
	case "success":
		return ProbeFinding{"probe_observed_response", "continue_monitoring"}
	case "refused":
		return ProbeFinding{"probe_endpoint_refused", "check_listener_and_policy"}
	case "timeout", "no_reply":
		return ProbeFinding{"probe_response_unconfirmed", "compare_independent_directions"}
	case "unexpected_response":
		switch v.Stage {
		case "tls":
			return ProbeFinding{"probe_tls_issue", "check_tls_identity_and_service"}
		case "http":
			return ProbeFinding{"probe_http_issue", "check_application_response"}
		case "dns":
			return ProbeFinding{"probe_dns_issue", "check_resolver_response"}
		default:
			return ProbeFinding{"probe_response_mismatch", "check_test_responder"}
		}
	default:
		return ProbeFinding{"probe_acquisition_unavailable", "check_probe_source"}
	}
}
