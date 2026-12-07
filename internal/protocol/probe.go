package protocol

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"
)

// The measurement definition is shared by the management contract and
// evidence. Existing observation JSON and digest semantics stay identical.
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

// A derived index key, not an independent relationship or permission.
func (d ProbeDependency) Key() string {
	raw, _ := json.Marshal(d)
	return Digest(raw)
}

// NativeDependencies preserves the legacy single binding and extends it
// with independently exact components. The order is declarative, not a
// measured traversal, and distinct components can belong to many nodes.
func (p NativeProbeSpec) NativeDependencies() []ProbeDependency {
	out := make([]ProbeDependency, 0, len(p.Dependencies)+1)
	if p.Dependency != nil {
		out = append(out, *p.Dependency)
	}
	return append(out, p.Dependencies...)
}
func (d ProbeDependency) Validate() error {
	if !ValidID(d.Node) || !ValidID(d.Epoch) || d.Fence < 0 || !ValidDigest(d.SpecSHA256) ||
		!slices.Contains([]string{TelemetrySTL, TelemetryBackhaul, TelemetryFRP, TelemetryRoute}, TelemetryKind(d.Resource)) {
		return errors.New("exact native resource dependency required")
	}
	return nil
}
func (d ProbeDependency) ScopeKey() string { return "dependency:" + d.Key() }
func (p NativeProbeSpec) HasDependency(d ProbeDependency) bool {
	return (p.Dependency != nil && *p.Dependency == d) || slices.Contains(p.Dependencies, d)
}
func (p NativeProbeSpec) RetainedScopeKeys() []string {
	keys := p.Filters().Keys()
	// The primary binding already has its own indexed column. Retain
	// that layout and project only additional bindings into the GIN index.
	for _, d := range p.Dependencies {
		keys = append(keys, d.ScopeKey())
	}
	return keys
}

// NativeProbeSpec is an explicit measurement intent. Address is a numeric
// endpoint; Host is the DNS question or optional HTTP Host/TLS identity,
// never a second implicitly resolved destination. No credential-bearing
// URL, response body or client secrets are part of this observation.
type NativeProbeSpec struct {
	ID             string            `json:"id"`
	TargetID       string            `json:"target_id,omitempty"`
	Kind           string            `json:"kind"`
	Layer          string            `json:"layer"`
	Address        string            `json:"address"`
	Port           uint16            `json:"port,omitempty"`
	BindAddress    string            `json:"bind_address,omitempty"`
	Interface      string            `json:"interface,omitempty"`
	Host           string            `json:"host,omitempty"`
	Path           string            `json:"http_path,omitempty"`
	ExpectedStatus int               `json:"expected_status,omitempty"`
	DNSQuery       string            `json:"dns_query,omitempty"`
	SourceLocation ProbeLocation     `json:"source_location"`
	TargetLocation ProbeLocation     `json:"target_location"`
	Service        *ProbeObjectRef   `json:"service,omitempty"`
	PathRef        *ProbeObjectRef   `json:"path,omitempty"`
	Dependency     *ProbeDependency  `json:"dependency,omitempty"`
	Dependencies   []ProbeDependency `json:"dependencies,omitempty"`
}

func ParseProbeAddress(s string) (netip.Addr, error) {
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
	if !ValidID(p.ID) || (p.TargetID != "" && !ValidID(p.TargetID)) || !slices.Contains([]string{"reachability", "underlay", "overlay", "endpoint", "application"}, p.Layer) {
		return errors.New("valid probe identity and measurement layer required")
	}
	a, err := ParseProbeAddress(p.Address)
	if err != nil {
		return err
	}
	if p.BindAddress != "" {
		b, err := ParseProbeAddress(p.BindAddress)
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
		if v != nil && (!ValidID(v.ID) || v.Revision == "") {
			return errors.New("declared object identity and revision required")
		}
	}
	seen := map[[3]string]bool{}
	for _, d := range p.NativeDependencies() {
		if err := d.Validate(); err != nil {
			return err
		}
		key := [3]string{d.Node, d.Epoch, d.Resource}
		if seen[key] {
			return errors.New("duplicate or competing revisions for a native dependency")
		}
		seen[key] = true
	}
	return nil
}

// A legacy probe decoder understands only a singular STL/Backhaul
// dependency. Additional bindings change the canonical digest; a
// singular directed route is also outside its validation contract.
func (p NativeProbeSpec) UsesExtendedDependencies() bool {
	return len(p.Dependencies) > 0 || (p.Dependency != nil && (TelemetryKind(p.Dependency.Resource) == TelemetryRoute || TelemetryKind(p.Dependency.Resource) == TelemetryFRP))
}

func (p NativeProbeSpec) UsesFRPDependencies() bool {
	if p.Dependency != nil && TelemetryKind(p.Dependency.Resource) == TelemetryFRP {
		return true
	}
	for _, d := range p.Dependencies {
		if TelemetryKind(d.Resource) == TelemetryFRP {
			return true
		}
	}
	return false
}

func (p NativeProbeSpec) Resource() string { return TelemetryProbePrefix + p.ID }
func (p NativeProbeSpec) Revision() string {
	raw, _ := json.Marshal(p)
	return Digest(raw)
}
func (p NativeProbeSpec) Clone() NativeProbeSpec {
	p.Service = copyProbeValue(p.Service)
	p.PathRef = copyProbeValue(p.PathRef)
	p.Dependency = copyProbeValue(p.Dependency)
	p.Dependencies = slices.Clone(p.Dependencies)
	return p
}

func (p NativeProbeSpec) ExpectedHTTPStatus(status int) bool {
	if p.ExpectedStatus != 0 {
		return status == p.ExpectedStatus
	}
	return status >= 200 && status < 300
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
			out = append(out, v.k+":"+Digest([]byte(v.v)))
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

func copyProbeValue[T any](v *T) *T {
	if v == nil {
		return nil
	}
	out := *v
	return &out
}

// ProbeDefinition is the actual monitoring configuration. Pausing a
// schedule does not change the measurement spec's identity or erase history.
// A local explicit measurement may still use a paused definition.
type ProbeDefinition struct {
	Spec     NativeProbeSpec `json:"spec"`
	Interval string          `json:"interval"`
	Paused   bool            `json:"paused,omitempty"`
}

func (p ProbeDefinition) Validate() error {
	interval, err := time.ParseDuration(p.Interval)
	if err != nil || interval <= 0 {
		return errors.New("interval: positive duration required")
	}
	if err := p.Spec.Validate(); err != nil {
		return fmt.Errorf("spec: %w", err)
	}
	return nil
}

func (p ProbeDefinition) Clone() ProbeDefinition {
	p.Spec = p.Spec.Clone()
	return p
}

// Definition digest identifies content, not a mutable configuration
// revision. Operation fingerprints distinguish repeated A-B-A updates.
func (p ProbeDefinition) Digest() string {
	raw, _ := json.Marshal(p)
	return Digest(raw)
}
