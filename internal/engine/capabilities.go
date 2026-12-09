package engine

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"strings"
	"time"
	"unicode"

	"github.com/AChWorks/nodrix/internal/protocol"
)

// ModeProfile describes this adapter's implemented configuration, not what
// the currently installed engine/host/peer has been operationally qualified
// to do. A role is a connection-initiation role, never a traffic direction.
// Parameter fields name the existing typed Resource payload; they are
// advisory metadata, not a second validation or effect admission system.
type ModeProfile struct {
	Mode             string      `json:"mode"`
	Layer            string      `json:"layer"`
	Encapsulation    string      `json:"encapsulation,omitempty"`
	PayloadDirection string      `json:"payload_direction,omitempty"`
	Role             string      `json:"role,omitempty"`
	Initiation       string      `json:"initiation,omitempty"`
	Control          string      `json:"control,omitempty"`
	AddressFamily    string      `json:"address_family"`
	Payload          []string    `json:"payload,omitempty"`
	UDPCondition     string      `json:"udp_condition,omitempty"`
	Security         string      `json:"security,omitempty"`
	Dependency       string      `json:"dependency,omitempty"`
	Parameters       []Parameter `json:"parameters"`
}

type Parameter struct {
	Field    string `json:"field"`
	Type     string `json:"type"`
	Scope    string `json:"scope"`
	Access   string `json:"access"`
	Unit     string `json:"unit,omitempty"`
	Optional bool   `json:"optional,omitempty"`
}

// Check records one scoped observation, not overall readiness. Unknown is
// deliberately different from unsupported and from a failed data plane.
type CapabilityCheck struct {
	Name   string `json:"name"`
	State  string `json:"state"`
	Reason string `json:"reason,omitempty"`
	Detail string `json:"detail,omitempty"`
}

type ArtifactEvidence struct {
	Path             string `json:"path"`
	ConfiguredSHA256 string `json:"configured_sha256"`
	VerifiedSHA256   string `json:"verified_sha256,omitempty"`
	Version          string `json:"version,omitempty"`
	Commit           string `json:"commit,omitempty"`
	VersionSource    string `json:"version_source,omitempty"`
}

type RoleArtifactEvidence struct {
	Role     string           `json:"role"`
	Artifact ArtifactEvidence `json:"artifact"`
}

type AdapterCapability struct {
	Adapter       string                   `json:"adapter"`
	StartedAt     time.Time                `json:"started_at"`
	ObservedAt    time.Time                `json:"observed_at"`
	Profiles      []ModeProfile            `json:"implemented_profiles"`
	Artifact      *ArtifactEvidence        `json:"artifact,omitempty"`
	RoleArtifacts []RoleArtifactEvidence   `json:"role_artifacts,omitempty"`
	Checks        []CapabilityCheck        `json:"checks"`
	Qualification string                   `json:"operational_qualification"`
	STLProvider   *STLProviderCapabilities `json:"stl_provider,omitempty"`
}

type capabilityObserver interface {
	observeCapabilities(context.Context) AdapterCapability
}

// ObserveCapabilities returns only configured adapters in deterministic order.
// An empty registry is valid for management-only nodes. A partial observation
// on cancellation is returned with the context error, not as complete evidence.
// No read is used as authorization; existing effects reverify their own inputs.
func (r Registry) ObserveCapabilities(ctx context.Context) ([]AdapterCapability, error) {
	out := make([]AdapterCapability, 0, len(r))
	for _, name := range r.Configured() {
		if err := ctx.Err(); err != nil {
			return out, err
		}
		start := time.Now().UTC()
		report := AdapterCapability{Profiles: []ModeProfile{}, Checks: []CapabilityCheck{{Name: "discovery", State: "unknown", Reason: "not_implemented"}}, Qualification: "unknown"}
		if a, ok := r[name].(capabilityObserver); ok {
			report = a.observeCapabilities(ctx)
		}
		report.Adapter, report.StartedAt, report.ObservedAt = name, start, time.Now().UTC()
		out = append(out, report)
	}
	return out, ctx.Err()
}

func configParameter(field, kind, scope string) Parameter {
	return Parameter{Field: field, Type: kind, Scope: scope, Access: "configure"}
}

func stlProfiles() []ModeProfile {
	backends := protocol.STLPlainModes()
	out := make([]ModeProfile, 0, len(backends))
	for _, backend := range backends {
		params := []Parameter{
			configParameter("link.underlay_local", "ipv4_address", "link_end"),
			configParameter("link.underlay_peer", "ipv4_address", "link_end"),
			configParameter("link.local", "ipv4_prefix", "link_end"),
			configParameter("link.peer", "ipv4_prefix", "link_end"),
		}
		native, encapsulation := (protocol.Link{Backend: backend}).STLNativeMode()
		if native == "gre" {
			key := configParameter("link.key", "uint32", "link_end")
			key.Optional = true
			params = append(params, key)
			for _, field := range []string{"ttl", "tos", "disable_pmtud", "checksum", "sequence"} {
				kind := "boolean"
				if field == "ttl" || field == "tos" {
					kind = "uint8"
				}
				p := configParameter("link.native.gre."+field, kind, "link_end")
				p.Optional = true
				params = append(params, p)
			}
		}
		if encapsulation == "fou" || encapsulation == "gue" {
			p := configParameter("link.udp_port", "uint16", "link_end")
			p.Optional = native == "ipip"
			params = append(params, p)
		}
		policy := configParameter("link.native.mtu.mode", "native_mtu_policy", "link_end")
		policy.Optional = true
		bytes := configParameter("link.native.mtu.bytes", "integer", "link_end")
		bytes.Optional = true
		bytes.Unit = "bytes"
		params = append(params, policy, bytes)
		params = append(params, Parameter{Field: "mtu_bytes", Type: "positive_integer", Scope: "link_end", Access: "observe", Unit: "bytes", Optional: true})
		out = append(out, ModeProfile{Mode: backend, Layer: "l3", Encapsulation: encapsulation, PayloadDirection: "local_peer_both", Role: "peer", Initiation: "none", Control: "none", AddressFamily: "ipv4", Payload: []string{"ipv4"}, Security: "native_no_authentication_or_encryption", Parameters: params})
	}
	return out
}

func backhaulProfiles() []ModeProfile {
	var out []ModeProfile
	for _, mode := range protocol.NativeBackhaulTransports() {
		native, _ := protocol.BackhaulProfile(mode)
		for _, role := range []string{protocol.BackhaulServer, protocol.BackhaulClient} {
			p := ModeProfile{Mode: mode, Layer: "l4", PayloadDirection: "both_within_session", Role: role, AddressFamily: "endpoint_dependent", Control: native.Control, Security: native.Security, Parameters: []Parameter{
				configParameter("backhaul.tunnel", "endpoint", "instance"),
				configParameter("backhaul.credential", "local_credential_reference", "instance"),
			}}
			if native.EntryTCP {
				p.Payload = append(p.Payload, "tcp")
			}
			if native.EntryUDP || native.AcceptUDP {
				p.Payload = append(p.Payload, "udp")
			}
			if native.AcceptUDP {
				p.UDPCondition = "server_udp_enabled"
			}
			if role == protocol.BackhaulServer {
				p.Initiation = "listen"
				entry, backend := configParameter("backhaul.entry", "bind_endpoint", "instance"), configParameter("backhaul.backend", "dial_endpoint", "instance")
				entry.Optional, backend.Optional = true, true // legacy alternative to native mappings
				p.Parameters = append(p.Parameters, entry, backend)
				if native.AcceptUDP {
					udp := configParameter("backhaul.udp", "boolean", "instance")
					udp.Optional = true
					p.Parameters = append(p.Parameters, udp)
				}
				p.Parameters[0].Type = "bind_endpoint"
				if native.TLS {
					p.Parameters = append(p.Parameters, configParameter("backhaul.tls.certificate", "local_credential_reference", "instance"), configParameter("backhaul.tls.key", "local_credential_reference", "instance"))
				}
			} else {
				p.Initiation = "dial"
				p.Parameters[0].Type = "dial_endpoint"
			}
			if role == protocol.BackhaulServer {
				m := configParameter("backhaul.native.mappings", "port_mappings", "instance")
				m.Optional = true
				p.Parameters = append(p.Parameters, m)
			}
			for _, option := range (protocol.BackhaulOptions{}).Entries(protocol.Backhaul{Transport: mode, Role: role}) {
				if option.Applicable {
					param := configParameter("backhaul.native.options."+option.Name, option.Type, "instance")
					param.Optional = true
					p.Parameters = append(p.Parameters, param)
				}
			}
			out = append(out, p)
		}
	}
	return out
}

func observedCheck(ctx context.Context, name string, err error) CapabilityCheck {
	if err == nil {
		return CapabilityCheck{Name: name, State: "observed"}
	}
	reason := "observation_failed"
	switch {
	case ctx.Err() != nil, errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		reason = "context_ended"
	case errors.Is(err, os.ErrNotExist):
		reason = "not_found"
	case errors.Is(err, os.ErrPermission):
		reason = "permission_denied"
	}
	// Callers pass only trusted local prerequisite errors, decoded
	// machine error codes, or command exit errors, never version stdout,
	// resource contents or Backhaul credential data.
	return CapabilityCheck{Name: name, State: "unknown", Reason: reason, Detail: err.Error()}
}

func notObserved(name, reason string) CapabilityCheck {
	return CapabilityCheck{Name: name, State: "unknown", Reason: reason}
}

func versionToken(s string) bool {
	return s != "" && !strings.ContainsFunc(s, func(r rune) bool { return unicode.IsControl(r) || unicode.IsSpace(r) })
}

func stlVersion(raw []byte) (version, commit string, err error) {
	var v struct {
		Schema  int             `json:"schema_version"`
		Version string          `json:"version"`
		Commit  json.RawMessage `json:"commit"`
	}
	if json.Unmarshal(raw, &v) != nil || v.Schema != 1 || !versionToken(v.Version) {
		return "", "", errors.New("unrecognized STL version response")
	}
	var c string
	if json.Unmarshal(v.Commit, &c) == nil && versionToken(c) {
		commit = c
	}
	return v.Version, commit, nil
}

func backhaulVersion(raw []byte) (version, commit string, err error) {
	v := strings.TrimSpace(string(raw))
	if !versionToken(v) {
		return "", "", errors.New("unrecognized Backhaul version response")
	}
	return v, "", nil
}

// Use the same configured artifact verification as effect execution. A
// failed version query does not disqualify an independently verified binary
// or imply an unsupported version. No version allowlist or upgrade action.
func observeBinary(ctx context.Context, path, digest, source string, args []string, decode func([]byte) (string, string, error)) (*ArtifactEvidence, []CapabilityCheck) {
	return observeBinaryEvidence(ctx, path, digest, source, decode, func() error {
		return verifyBinary(ctx, path, digest)
	}, func(ctx context.Context) ([]byte, error) {
		return exec.CommandContext(ctx, path, args...).Output()
	})
}

// Check the same pinned artifact before and after a version observation.
// This catches ordinary external replacement during discovery without
// imposing a version policy or claiming the version of a running process.
func observeBinaryEvidence(ctx context.Context, path, digest, source string, decode func([]byte) (string, string, error), verify func() error, read func(context.Context) ([]byte, error)) (*ArtifactEvidence, []CapabilityCheck) {
	a := &ArtifactEvidence{Path: path, ConfiguredSHA256: digest}
	if err := ctx.Err(); err != nil {
		return a, []CapabilityCheck{observedCheck(ctx, "artifact_identity", err), notObserved("version", "context_ended")}
	}
	if err := verify(); err != nil {
		return a, []CapabilityCheck{observedCheck(ctx, "artifact_identity", err), notObserved("version", "artifact_unverified")}
	}
	a.VerifiedSHA256 = digest
	check := observedCheck(ctx, "artifact_identity", nil)
	if err := ctx.Err(); err != nil {
		return a, []CapabilityCheck{check, notObserved("version", "context_ended")}
	}
	raw, err := read(ctx)
	if ctx.Err() != nil {
		return a, []CapabilityCheck{check, observedCheck(ctx, "version", ctx.Err())}
	}
	if verifyErr := verify(); verifyErr != nil {
		a.VerifiedSHA256 = ""
		return a, []CapabilityCheck{observedCheck(ctx, "artifact_identity", verifyErr), notObserved("version", "artifact_changed_or_unverified")}
	}
	if err == nil {
		var version, commit string
		version, commit, err = decode(raw)
		if err == nil {
			a.Version, a.Commit, a.VersionSource = version, commit, source
		}
	}
	return a, []CapabilityCheck{check, observedCheck(ctx, "version", err)}
}

func (s STL) observeCapabilities(ctx context.Context) AdapterCapability {
	a, checks := observeBinary(ctx, s.Binary, s.Digest, "stl_version_json", []string{"version", "--json"}, stlVersion)
	report := AdapterCapability{Profiles: stlProfiles(), Artifact: a, Checks: checks, Qualification: "needs_validation"}
	// The canonical machine list is a separate observed contract, not proof
	// that the listed links are owned, active or usable. Do not expose their
	// contents through the capability report.
	if a.VerifiedSHA256 != "" && ctx.Err() == nil {
		list, err := s.call(ctx, nil, "link", "list")
		if err == nil && list.Links == nil {
			err = errors.New("missing STL link list")
		}
		report.Checks = append(report.Checks, observedCheck(ctx, "stl_machine_list", err))
		// Optional public provider discovery; legacy machine-list/engine
		// operation remains available even if this contract is unknown.
		provider, err := s.providerCapabilities(ctx)
		report.Checks = append(report.Checks, observedCheck(ctx, "stl_provider_contract", err))
		if err == nil {
			report.STLProvider = &provider
			state := "not_advertised"
			if provider.routedWireGuard() {
				state = "advertised"
			}
			report.Checks = append(report.Checks, CapabilityCheck{Name: "stl_provider_routed_wireguard", State: "observed", Reason: state})
		}

	} else {
		reason := "artifact_unverified"
		if ctx.Err() != nil {
			reason = "context_ended"
		}
		report.Checks = append(report.Checks, notObserved("stl_machine_list", reason), notObserved("stl_provider_contract", reason))
	}
	if ctx.Err() == nil {
		rows, err := s.kernel(ctx, false)
		if err == nil {
			if rows == nil {
				err = errors.New("missing native inventory")
			}
			for _, row := range rows {
				if row.Name == "" || positiveInt(row.Index) == nil {
					err = errors.New("invalid native interface identity")
					break
				}
			}
		}
		report.Checks = append(report.Checks, observedCheck(ctx, "kernel_link_inventory", err))
	} else {
		report.Checks = append(report.Checks, notObserved("kernel_link_inventory", "context_ended"))
	}
	return report
}

func (b Backhaul) observeCapabilities(ctx context.Context) AdapterCapability {
	a, checks := observeBinary(ctx, b.Binary, b.Digest, "backhaul_version_flag", []string{"-v"}, backhaulVersion)
	if ctx.Err() == nil {
		checks = append(checks, observedCheck(ctx, "configured_unit_template", b.verifyTemplate()))
	} else {
		checks = append(checks, notObserved("configured_unit_template", "context_ended"))
	}
	checks = append(checks, observeConfiguredNativeSelections(ctx, "", b.Instances, b.MigrationTargets, b.nativeUnit(), "backhaul_version_flag", []string{"-v"})...)
	return AdapterCapability{Profiles: backhaulProfiles(), Artifact: a, Checks: checks, Qualification: "needs_validation"}
}

func (a LogicalAddress) observeCapabilities(ctx context.Context) AdapterCapability {
	raw, err := a.ip(ctx, "-j", "-4", "address", "show")
	if err == nil {
		_, err = decodeAddressInventory(raw)
	}
	return AdapterCapability{Profiles: []ModeProfile{{Mode: "logical_loopback", Layer: "l3", AddressFamily: "ipv4", Parameters: []Parameter{configParameter("address.ip", "ipv4_address", "node")}}}, Checks: []CapabilityCheck{observedCheck(ctx, "native_address_inventory", err)}, Qualification: "needs_validation"}
}

func (r RouteBinding) observeCapabilities(ctx context.Context) AdapterCapability {
	raw, err := r.ip(ctx, "-j", "-d", "-N", "-4", "route", "show", "table", "main")
	if err == nil {
		var rows []routeRow
		if json.Unmarshal(raw, &rows) != nil || rows == nil {
			err = errors.New("invalid native route inventory")
		} else {
			for _, row := range rows {
				if row.Dst == "" {
					err = errors.New("missing native route destination")
					break
				}
			}
		}
	}
	return AdapterCapability{Profiles: []ModeProfile{{Mode: "native_host_route", Layer: "l3", PayloadDirection: "local_to_destination", AddressFamily: "ipv4", Dependency: "verified_l3_attachment", Parameters: []Parameter{
		Parameter{Field: "route.link_id", Type: "stl_link_id", Scope: "route", Access: "configure", Optional: true}, Parameter{Field: "route.attachment", Type: "engine_resource_reference", Scope: "route", Access: "configure", Optional: true}, configParameter("route.source", "ipv4_address", "route"), configParameter("route.destination", "ipv4_address", "route"), configParameter("route.metric", "uint32", "route"),
	}}}, Checks: []CapabilityCheck{observedCheck(ctx, "native_route_inventory", err)}, Qualification: "needs_validation"}
}
