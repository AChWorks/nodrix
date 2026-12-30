package engine

import (
	"context"
	"errors"
	"slices"
	"sort"
	"strings"

	"github.com/AChWorks/nodrix/internal/protocol"
)

// FRP observed listeners are sockets of the independently verified local
// process, not named proxy registrations or management ownership claims.
// Reservation is descriptive membership in an explicit server range.
type FRPObservedListener struct {
	Bind     string `json:"bind"`
	Scoped   bool   `json:"scoped,omitempty"`
	Reserved bool   `json:"within_reservation"`
}
type FRPSocketReading struct {
	Complete bool                  `json:"complete"`
	Control  ListenerEvidence      `json:"control"`
	Observed []FRPObservedListener `json:"observed_listeners,omitempty"`
}
type FRPRuntimeReading struct {
	ServiceTraffic     *ServiceTraffic         `json:"service_traffic,omitempty"`
	Role               string                  `json:"role"`
	UnitActiveState    string                  `json:"unit_active_state,omitempty"`
	UnitFileState      string                  `json:"unit_file_state,omitempty"`
	ConfigurationState string                  `json:"configuration_state"`
	MainPID            *int                    `json:"main_pid,omitempty"`
	ProcessState       string                  `json:"process_state"`
	Sockets            *FRPSocketReading       `json:"sockets,omitempty"`
	Reason             string                  `json:"reason,omitempty"`
	Registration       *FRPRegistrationReading `json:"registration,omitempty"`
}
type FRPRuntimeObserver interface {
	ObserveFRPRuntime(context.Context, protocol.Resource) (FRPRuntimeReading, error)
}

// Keep the existing local control evidence contract. A server is ready
// only if the same process owns all control and shared route listeners.
func frpControlEvidence(controls []frpControlBind, expected map[string]*ListenerEvidence) ListenerEvidence {
	if len(controls) == 1 {
		return *expected[controls[0].claim()]
	}
	result := ListenerEvidence{State: "absent", ExpectedPorts: uint32(len(controls))}
	for _, bind := range controls {
		ev := expected[bind.claim()]
		if ev.OwnedMatch {
			result.ObservedPorts++
		}
		// A known conflict takes precedence over incomplete ownership evidence.
		if ev.State == "conflict" || ev.State == "unknown" && result.State != "conflict" {
			result.State, result.Reason = ev.State, bind.transport+"_"+ev.Reason
		} else if ev.State == "absent" && result.Reason == "" {
			result.Reason = bind.transport + "_control_absent"
		}
	}
	result.OwnedMatch = result.ExpectedPorts != 0 && result.ObservedPorts == result.ExpectedPorts
	if result.State == "absent" {
		if result.OwnedMatch {
			result.State = "verified"
		} else if result.ObservedPorts > 0 {
			result.State = "partial"
		}
	}
	return result
}

func readFRPSockets(raw string, controls []frpControlBind, pid int, reservations []string, inventory bool, excluded ...string) FRPSocketReading {
	var r FRPSocketReading
	expected := make(map[string]*ListenerEvidence, len(controls))
	for _, bind := range controls {
		expected[bind.claim()] = &ListenerEvidence{State: "absent"}
	}
	r.Complete, _ = readOwnedListeners(raw, expected, pid)
	r.Control = frpControlEvidence(controls, expected)
	if !inventory {
		return r
	}
	// Reuse canonical bind parsing and exclusive process socket attribution.
	// Only independently observed sockets enter this list, not potential
	// ports expanded from a range. Unknown/shared ownership is not promoted.
	seen := map[string]bool{}
	ranges := make([]BindInterval, 0, len(reservations))
	for _, claim := range reservations {
		if x, ok := ParseBindInterval(claim); ok {
			ranges = append(ranges, x)
		}
	}
	for _, line := range strings.Split(raw, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 6 || fields[0] != "tcp" && fields[0] != "udp" {
			continue
		}
		if listenerOwner(line, pid) != "verified" {
			continue
		}
		key, scoped := observedBind(fields[0], fields[4])
		if key == "" || (expected[key] != nil || slices.Contains(excluded, key)) && !scoped {
			continue
		}
		id := key
		if scoped {
			id += "%scoped"
		}
		if seen[id] {
			continue
		}
		seen[id] = true
		item := FRPObservedListener{Bind: key, Scoped: scoped}
		if b, ok := ParseBindInterval(key); ok && !scoped {
			for _, x := range ranges {
				if x.Network == b.Network && (x.Address == b.Address || x.Address.IsUnspecified()) && x.Start <= b.Start && x.End >= b.End {
					item.Reserved = true
					break
				}
			}
		}
		r.Observed = append(r.Observed, item)
	}
	sort.Slice(r.Observed, func(i, j int) bool {
		a, b := r.Observed[i], r.Observed[j]
		if a.Bind == b.Bind {
			return !a.Scoped && b.Scoped
		}
		return a.Bind < b.Bind
	})
	return r
}

func frpSocketReadiness(r FRPSocketReading) (bool, string) {
	if !r.Complete || r.Control.State != "verified" || !r.Control.OwnedMatch {
		return false, "FRP server listener absent, conflicting or unverified"
	}
	return true, "FRP server listeners verified; remote proxy registration and payload not measured"
}

func (b FRP) ObserveFRPRuntime(ctx context.Context, v protocol.Resource) (FRPRuntimeReading, error) {
	i, err := b.instance(v)
	if err != nil {
		return FRPRuntimeReading{}, err
	}
	_, s, err := i.readback(ctx, true)
	if i.registrationEndpoint != "" {
		r := i.observeRegistration(ctx, s)
		s.reading.Registration = &r
	}
	if err != nil && ctx.Err() != nil && !errors.Is(err, ctx.Err()) {
		err = errors.Join(ctx.Err(), err)
	}
	return s.reading, err
}

func frpProfile(role, transport string) ModeProfile {
	p := ModeProfile{Mode: transport, Layer: "l4", Role: role, Control: transport, AddressFamily: "endpoint_dependent", PayloadDirection: "both_within_session", Payload: protocol.NativeFRPProxyTypes(), Security: "configured_token_and_explicit_tls", Dependency: "independent_client_registration", Parameters: []Parameter{configParameter("frp.credential", "local_credential_reference", "instance")}}
	switch transport {
	case "tcp":
		p.Control = "tcp_session"
	case "wss":
		p.Control = "tls_websocket"
	}
	opt := func(field, kind string) Parameter {
		x := configParameter(field, kind, "instance")
		x.Optional = true
		return x
	}
	if role == "server" {
		p.Initiation = "listen"
		p.Parameters = append(p.Parameters, configParameter("frp.server.control", "bind_endpoint", "instance"), opt("frp.server.proxy_bind", "numeric_address"), opt("frp.server.allow_ports", "port_ranges"), configParameter("frp.server.force_tls", "boolean", "instance"), opt("frp.server.tls", "local_material_references"), opt("frp.server.registration", "local_registration_observer"), opt("frp.server.options", "server_options"))
	} else {
		p.Initiation = "dial"
		p.Parameters = append(p.Parameters, configParameter("frp.client.server", "dial_endpoint", "instance"), opt("frp.client.source", "numeric_address"), configParameter("frp.client.enable_tls", "boolean", "instance"), opt("frp.client.tls", "local_material_references"), opt("frp.client.server_name", "tls_server_name"), opt("frp.client.use_system_ca", "boolean"), opt("frp.client.login_fail_exit", "boolean"), configParameter("frp.client.proxies", "proxy_definitions", "instance"), opt("frp.client.client_id", "native_identity"), opt("frp.client.user", "native_identity"), opt("frp.client.options", "client_options"))
	}
	return p
}

func (b FRP) observeCapabilities(ctx context.Context) AdapterCapability {
	report := AdapterCapability{Profiles: []ModeProfile{}, Checks: []CapabilityCheck{}, Qualification: "needs_validation"}
	for _, entry := range []struct {
		role    string
		runtime *FRPRoleRuntime
	}{{"server", b.Server}, {"client", b.Client}} {
		if entry.runtime == nil {
			continue
		}
		for _, transport := range protocol.NativeFRPTransports() {
			// frps only accepts WebSocket behind a separate WSS terminator.
			if entry.role == "server" && transport == "wss" {
				continue
			}
			report.Profiles = append(report.Profiles, frpProfile(entry.role, transport))
		}
		r := entry.runtime
		artifact, checks := observeBinary(ctx, r.Binary, r.Digest, "frp_version_flag", []string{"--version"}, backhaulVersion)
		report.RoleArtifacts = append(report.RoleArtifacts, RoleArtifactEvidence{Role: entry.role, Artifact: *artifact})
		for _, c := range checks {
			c.Name = entry.role + "_" + c.Name
			report.Checks = append(report.Checks, c)
		}
		if ctx.Err() == nil {
			report.Checks = append(report.Checks, observedCheck(ctx, entry.role+"_unit_template", r.unit().verifyTemplate()))
		} else {
			report.Checks = append(report.Checks, notObserved(entry.role+"_unit_template", "context_ended"))
		}
		report.Checks = append(report.Checks, observeConfiguredNativeSelections(ctx, entry.role+"_", r.Instances, r.MigrationTargets, r.unit(), "frp_version_flag", []string{"--version"})...)
	}
	return report
}
