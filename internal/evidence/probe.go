package evidence

import (
	"encoding/json"
	"errors"
	"net/netip"
	"slices"
	"strings"

	"github.com/AChWorks/nodrix/internal/protocol"
)

// Labels are operator assertions, not IP geolocation or an enforced role.
// Source and destination describe the initiation of this measurement,
// not the separately measured one-way payload directions of a service.
type ProbeLocation struct {
	Group   string `json:"group,omitempty"`
	Country string `json:"country,omitempty"`
	Network string `json:"network,omitempty"`
	ASN     uint32 `json:"asn,omitempty"`
}

// A stable logical object and its exact declared revision. The connector
// owns external inventory; a declaration alone does not establish a mapping.
type ProbeObjectRef struct {
	ID       string `json:"id"`
	Revision string `json:"revision"`
}
type ProbeDependency struct {
	Node       string `json:"node"`
	Epoch      string `json:"epoch"`
	Resource   string `json:"resource"`
	Fence      int64  `json:"fence"`
	SpecSHA256 string `json:"spec_sha256"`
}

func (d ProbeDependency) Matches(e RuntimeExpectation) bool {
	return d.Node == e.Node && d.Epoch == e.Epoch && d.Resource == e.Resource && d.Fence == e.Fence && d.SpecSHA256 == e.SpecSHA256
}

// A derived index key, not an independent relationship or permission.
func (d ProbeDependency) Key() string {
	raw, _ := json.Marshal(d)
	return protocol.Digest(raw)
}
func DependencyFor(e RuntimeExpectation) ProbeDependency {
	return ProbeDependency{Node: e.Node, Epoch: e.Epoch, Resource: e.Resource, Fence: e.Fence, SpecSHA256: e.SpecSHA256}
}

// NativeProbeSpec is an explicit measurement intent. Address is a numeric
// endpoint; Host is the DNS question or optional HTTP Host/TLS identity,
// never a second implicitly resolved destination. No credential-bearing
// URL, response body or client secrets are part of this observation.
type NativeProbeSpec struct {
	ID             string           `json:"id"`
	TargetID       string           `json:"target_id,omitempty"`
	Kind           string           `json:"kind"`
	Layer          string           `json:"layer"`
	Address        string           `json:"address"`
	Port           uint16           `json:"port,omitempty"`
	BindAddress    string           `json:"bind_address,omitempty"`
	Interface      string           `json:"interface,omitempty"`
	Host           string           `json:"host,omitempty"`
	Path           string           `json:"http_path,omitempty"`
	ExpectedStatus int              `json:"expected_status,omitempty"`
	DNSQuery       string           `json:"dns_query,omitempty"`
	SourceLocation ProbeLocation    `json:"source_location"`
	TargetLocation ProbeLocation    `json:"target_location"`
	Service        *ProbeObjectRef  `json:"service,omitempty"`
	PathRef        *ProbeObjectRef  `json:"path,omitempty"`
	Dependency     *ProbeDependency `json:"dependency,omitempty"`
}

func probeAddress(s string) (netip.Addr, error) {
	a, err := netip.ParseAddr(s)
	if err != nil || a.IsUnspecified() || a.IsMulticast() || a.Is4In6() || a.String() == "255.255.255.255" {
		return netip.Addr{}, errors.New("unicast numeric probe address required")
	}
	return a, nil
}
func validProbeHost(s string) bool {
	if s == "" {
		return false
	}
	if a, err := netip.ParseAddr(s); err == nil {
		return a.Zone() == ""
	}
	return strings.IndexFunc(s, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' || r == '.')
	}) < 0 && strings.Trim(s, ".") != ""
}
func (p NativeProbeSpec) Validate() error {
	if !protocol.ValidID(p.ID) || (p.TargetID != "" && !protocol.ValidID(p.TargetID)) || !slices.Contains([]string{"reachability", "underlay", "overlay", "endpoint", "application"}, p.Layer) {
		return errors.New("valid probe identity and measurement layer required")
	}
	a, err := probeAddress(p.Address)
	if err != nil {
		return err
	}
	if p.BindAddress != "" {
		b, err := probeAddress(p.BindAddress)
		if err != nil || a.Is4() != b.Is4() {
			return errors.New("source address must match target address family")
		}
	}
	if strings.ContainsAny(p.Interface, "\x00\n\r") {
		return errors.New("invalid interface identity")
	}
	if p.Host != "" && !validProbeHost(p.Host) {
		return errors.New("invalid probe host identity")
	}
	if p.Kind == "icmp" {
		if p.Port != 0 {
			return errors.New("ICMP probe has no port")
		}
	} else if p.Port == 0 {
		return errors.New("target port required")
	}
	switch p.Kind {
	case "icmp", "tcp", "udp_echo":
		if p.Host != "" || p.Path != "" || p.ExpectedStatus != 0 || p.DNSQuery != "" {
			return errors.New("fields not applicable to selected probe protocol")
		}
	case "tls":
		if p.Path != "" || p.ExpectedStatus != 0 || p.DNSQuery != "" {
			return errors.New("fields not applicable to TLS probe")
		}
	case "http", "https":
		if p.DNSQuery != "" || (p.Path != "" && (!strings.HasPrefix(p.Path, "/") || strings.ContainsAny(p.Path, "?#\r\n\x00"))) ||
			(p.ExpectedStatus != 0 && (p.ExpectedStatus < 100 || p.ExpectedStatus > 599)) {
			return errors.New("invalid non-secret HTTP path or expected status")
		}
	case "dns":
		if !validProbeHost(p.Host) || p.Path != "" || p.ExpectedStatus != 0 || (p.DNSQuery != "A" && p.DNSQuery != "AAAA") {
			return errors.New("DNS question name and A/AAAA query type required")
		}
	default:
		return errors.New("unsupported native probe kind")
	}
	for _, v := range []*ProbeObjectRef{p.Service, p.PathRef} {
		if v != nil && (!protocol.ValidID(v.ID) || v.Revision == "") {
			return errors.New("declared object identity and revision required")
		}
	}
	if d := p.Dependency; d != nil {
		if !protocol.ValidID(d.Node) || !protocol.ValidID(d.Epoch) || d.Fence < 0 || !protocol.ValidDigest(d.SpecSHA256) ||
			!slices.Contains([]string{protocol.TelemetrySTL, protocol.TelemetryBackhaul}, protocol.TelemetryKind(d.Resource)) {
			return errors.New("exact native resource dependency required")
		}
	}
	return nil
}
func (p NativeProbeSpec) Resource() string { return protocol.TelemetryProbePrefix + p.ID }
func (p NativeProbeSpec) Revision() string {
	raw, _ := json.Marshal(p)
	return protocol.Digest(raw)
}
func (p NativeProbeSpec) Clone() NativeProbeSpec {
	p.Service = copyValue(p.Service)
	p.PathRef = copyValue(p.PathRef)
	p.Dependency = copyValue(p.Dependency)
	return p
}

// A single bounded attempt, not a rate estimate or host/tunnel verdict.
// ElapsedNS is elapsed attempt time (including local work), not wire RTT.
// Connected is a successful TCP establishment even if a later layer fails.
// LocalEndpoint is actual socket address when available; ICMP does not
// fabricate it from the requested binding. No raw native error strings.
type ProbeEvidence struct {
	TelemetryIdentity
	Spec          NativeProbeSpec `json:"spec"`
	SpecSHA256    string          `json:"spec_sha256"`
	Outcome       string          `json:"outcome"`
	Stage         string          `json:"stage"`
	Reason        string          `json:"reason"`
	ElapsedNS     int64           `json:"elapsed_ns"`
	LocalEndpoint string          `json:"local_endpoint,omitempty"`
	Connected     bool            `json:"tcp_connected"`
	HTTPStatus    int             `json:"http_status,omitempty"`
	DNSRCode      *uint16         `json:"dns_rcode,omitempty"`
	DNSAnswers    int             `json:"dns_answers,omitempty"`
}

func (v ProbeEvidence) ValidateReport() error {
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
		local, err := probeAddress(endpoint.Addr().String())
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

func (p NativeProbeSpec) ExpectedHTTPStatus(status int) bool {
	if p.ExpectedStatus != 0 {
		return status == p.ExpectedStatus
	}
	return status >= 200 && status < 300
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

// Retained catalog projections contain only derived label keys, not a
// second authoritative definition. Match the selected typed spec again
// because a probe ID can be reconfigured after its older publications.
type ProbeFilters struct {
	SourceGroup, TargetGroup, Kind, SourceNetwork, TargetNetwork string
}

func (f ProbeFilters) Empty() bool { return f == ProbeFilters{} }
func (f ProbeFilters) Keys() []string {
	out := []string{}
	for _, v := range []struct{ k, v string }{{"source_group", f.SourceGroup}, {"target_group", f.TargetGroup}, {"kind", f.Kind}, {"source_network", f.SourceNetwork}, {"target_network", f.TargetNetwork}} {
		if v.v != "" {
			out = append(out, v.k+":"+protocol.Digest([]byte(v.v)))
		}
	}
	return out
}
func (p NativeProbeSpec) Filters() ProbeFilters {
	return ProbeFilters{SourceGroup: p.SourceLocation.Group, TargetGroup: p.TargetLocation.Group, Kind: p.Kind, SourceNetwork: p.SourceLocation.Network, TargetNetwork: p.TargetLocation.Network}
}
func (f ProbeFilters) Matches(p NativeProbeSpec) bool {
	x := p.Filters()
	return (f.SourceGroup == "" || f.SourceGroup == x.SourceGroup) && (f.TargetGroup == "" || f.TargetGroup == x.TargetGroup) &&
		(f.Kind == "" || f.Kind == x.Kind) && (f.SourceNetwork == "" || f.SourceNetwork == x.SourceNetwork) && (f.TargetNetwork == "" || f.TargetNetwork == x.TargetNetwork)
}
