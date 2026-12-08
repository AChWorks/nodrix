package engine

import (
	"time"

	"github.com/AChWorks/nodrix/internal/protocol"
)

// These are optional, public native observations. A missing field is
// unknown, not false or zero. Do not retain arbitrary helper reports,
// process command lines, source-candidate inventories or raw error text.
// The native provider owns the readiness and peer-evidence interpretation.
type stlCarrierWGStatus struct {
	Schema                    int     `json:"schema_version"`
	ID                        string  `json:"link_id"`
	GuardActive               *bool   `json:"wg_ingress_guard_active,omitempty"`
	KernelPresent             *bool   `json:"kernel_wireguard_present,omitempty"`
	HandshakeObserved         *bool   `json:"wireguard_handshake_observed,omitempty"`
	LastHandshakeUnix         *int64  `json:"last_handshake_unix,omitempty"`
	RXBytes                   *uint64 `json:"rx_bytes,omitempty"`
	TXBytes                   *uint64 `json:"tx_bytes,omitempty"`
	AuthenticationObservation string  `json:"authentication_observation,omitempty"`
	TrafficObservation        string  `json:"traffic_observation,omitempty"`
}
type stlWSSStatus struct {
	stlCarrierWGStatus
	HelperActive *bool `json:"wss_helper_active,omitempty"`
}
type stlQUICStatus struct {
	stlCarrierWGStatus
	HelperActive *bool  `json:"quic_helper_active,omitempty"`
	HelperLoaded *bool  `json:"quic_helper_loaded,omitempty"`
	Interface    string `json:"interface,omitempty"`
	IfIndex      *int   `json:"ifindex,omitempty"`
}
type stlMASQUEStatus struct {
	UnitExists         *bool  `json:"unit_exists,omitempty"`
	UnitOwned          *bool  `json:"unit_owned,omitempty"`
	UnitActive         *bool  `json:"unit_active,omitempty"`
	InterfaceExists    *bool  `json:"interface_exists,omitempty"`
	InterfaceOwned     *bool  `json:"interface_owned,omitempty"`
	InterfaceIndex     *int   `json:"interface_index,omitempty"`
	PeerRoute          *bool  `json:"peer_route,omitempty"`
	RuntimeReady       *bool  `json:"runtime_ready,omitempty"`
	PeerAuthentication string `json:"peer_authentication,omitempty"`
	ServerTrust        string `json:"server_trust,omitempty"`
}
type stlMASQUEMTUStatus struct {
	SavedMTU       *protocol.STLMTUPolicy `json:"saved,omitempty"`
	StartupBytes   *int                   `json:"startup_bytes,omitempty"`
	EffectiveBytes *int                   `json:"effective_bytes,omitempty"`
}
type stlSpoofRuntime struct {
	Schema                 int     `json:"schema_version"`
	ID                     string  `json:"link_id"`
	State                  string  `json:"state"`
	Authenticated          *bool   `json:"authenticated,omitempty"`
	BilateralConfirmed     *bool   `json:"bilateral_confirmed,omitempty"`
	PrivateL3Status        string  `json:"private_l3_status,omitempty"`
	SentPrivatePackets     *uint64 `json:"sent_private_packets,omitempty"`
	ReceivedPrivatePackets *uint64 `json:"received_private_packets,omitempty"`
	// These are the provider's observations of its selected runtime path,
	// not independent NODRIX application measurements or an MTU policy edit.
	SelectedRTTMs            *float64   `json:"selected_rtt_ms,omitempty"`
	SelectedJitterMs         *float64   `json:"selected_jitter_ms,omitempty"`
	SelectedLossPercent      *float64   `json:"selected_loss_percent,omitempty"`
	TunnelMTU                *int       `json:"tunnel_mtu,omitempty"`
	MTUStatus                string     `json:"mtu_status,omitempty"`
	VerifiedMTU              *int       `json:"verified_mtu,omitempty"`
	RecoveryStage            string     `json:"recovery_stage,omitempty"`
	PrivateICMPLastCheckAt   *time.Time `json:"private_icmp_last_check_at,omitempty"`
	PrivateICMPLastSuccessAt *time.Time `json:"private_icmp_last_success_at,omitempty"`
	UpdatedAt                *time.Time `json:"updated_at,omitempty"`
	LastAuthenticatedAt      *time.Time `json:"last_authenticated_at,omitempty"`
}
type stlSpoofStatus struct {
	HelperExecutableGeneration string           `json:"helper_executable_generation,omitempty"`
	UnitOwned                  *bool            `json:"unit_owned,omitempty"`
	UnitActive                 *bool            `json:"unit_active,omitempty"`
	InterfaceOwned             *bool            `json:"interface_owned,omitempty"`
	PrivateRoute               *bool            `json:"private_route,omitempty"`
	RuntimeReady               *bool            `json:"runtime_ready,omitempty"`
	Runtime                    *stlSpoofRuntime `json:"runtime,omitempty"`
}

// Native mode-specific diagnostics are advisory. Ignore a nested report
// for the wrong Link/schema without invalidating the outer correlated
// observation. Do not promote its counters, handshake or helper state
// into a manager ownership or application-health assertion.
func (o *STLCarrierStatus) attachNativeDiagnostics(s stlResult) {
	o.TXQueue = s.TXQueue
	o.LocalActivationSupported = s.Link.LocalActivationSupported
	switch o.SelectedBackend {
	case "wireguard-wss":
		if s.WSS != nil && s.WSS.Schema == 1 && s.WSS.ID == o.Intent.ID {
			o.WSS = s.WSS
		}
	case "wireguard-quic":
		if s.QUIC != nil && s.QUIC.Schema == 1 && s.QUIC.ID == o.Intent.ID {
			o.QUIC = s.QUIC
		}
	case "masque":
		o.MASQUE, o.MASQUEMTU = s.MASQUE, s.MASQUEMTU
	case "spoof":
		if s.Spoof != nil {
			p := *s.Spoof
			if p.Runtime != nil {
				if p.Runtime.Schema != 1 || p.Runtime.ID != o.Intent.ID {
					p.Runtime = nil
				} else {
					r := *p.Runtime
					// The native provider uses zero time.Time for an unobserved event.
					// It may serialize that sentinel even with omitempty.
					for _, event := range []**time.Time{&r.PrivateICMPLastCheckAt, &r.PrivateICMPLastSuccessAt, &r.UpdatedAt, &r.LastAuthenticatedAt} {
						if *event != nil && (*event).IsZero() {
							*event = nil
						}
					}
					p.Runtime = &r
				}
			}
			o.Spoof = &p
		}
	}
}
