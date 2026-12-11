package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"

	"github.com/AChWorks/nodrix/internal/protocol"
)

// The native doctor distinguishes current admitted runtime from the
// independent read-only provisioning preflight. Exit 4 is its ordinary
// NOT READY report, not a transport failure or permission to repair.
type stlIPsecHostReport struct {
	Schema     int    `json:"schema_version"`
	Backend    string `json:"backend"`
	Runtime    string `json:"runtime_mode"`
	Activation *bool  `json:"activation_allowed"`
	Checks     []struct {
		Name   string `json:"name"`
		Status string `json:"status"`
		Reason string `json:"reason_code"`
	} `json:"checks"`
}

// Only consume typed, recognized evidence. Older or different providers
// can still use their ordinary native operation admission. Never forward
// arbitrary provider messages, paths, command output or next-step prose.
func stlIPsecReadiness(raw []byte, exit int) (bool, error) {
	var r stlIPsecHostReport
	if json.Unmarshal(raw, &r) != nil || r.Schema != 1 || r.Backend != "ipsec" || r.Runtime != "native_exclusive" || r.Activation == nil {
		return false, nil
	}
	seen := map[string]bool{}
	var runtimeObserved, runtimeBlocked bool
	var reason string
	for _, c := range r.Checks {
		if seen[c.Name] {
			return false, nil
		}
		seen[c.Name] = true
		switch c.Name {
		case "operational_runtime":
			runtimeObserved = c.Status == "observed" && c.Reason == "ipsec_native_exclusive_owner_admitted"
			runtimeBlocked = c.Status == "blocked" && (c.Reason == "ipsec_runtime_not_registered" || c.Reason == "ipsec_native_executable_stale")
			if runtimeBlocked && c.Reason == "ipsec_native_executable_stale" {
				reason = "the reported private service process uses a stale strongSwan executable; review ownership and maintenance impact before any service change"
			}
		case "provisioning_readiness":
			if c.Status == "observed" && c.Reason == "ipsec_provisioning_prerequisites_verified" {
				reason = "private service preflight verified, but the STL-exclusive service is not activated"
			} else if c.Status == "blocked" {
				switch c.Reason {
				case "ipsec_provisioning_host_unverified":
					reason = "local systemd host inspection unavailable"
				case "ipsec_provisioning_executable_unverified":
					reason = "distribution strongSwan executable identity unverified"
				case "ipsec_provisioning_private_publication_conflict", "ipsec_provisioning_private_unit_conflict", "ipsec_provisioning_vici_conflict":
					reason = "private service publication or ownership is occupied or uncertain"
				case "ipsec_provisioning_daemon_conflict", "ipsec_provisioning_ports_conflict":
					reason = "existing process or IKE port ownership conflicts or remains unverified"
				case "ipsec_provisioning_vendor_activity_unverified", "ipsec_provisioning_vendor_enablement_unverified":
					reason = "vendor service activity or enablement remains unverified"
				default:
					reason = "private service provisioning readiness blocked"
				}
			}
		}
	}
	if exit == 0 && *r.Activation && runtimeObserved {
		return true, nil
	}
	if exit == 4 && !*r.Activation && runtimeBlocked {
		if reason == "" {
			reason = "native-exclusive runtime not admitted"
		}
		return true, fmt.Errorf("STL IPsec not ready: %s; inspect stl doctor ipsec --json and the native supported PREPARE workflow; no Link effect attempted", reason)
	}
	// Inconsistent or unfamiliar optional evidence is not authority to
	// change a service, nor an additional compatibility gate.
	return false, nil
}

func (s STL) observePreparedMode(ctx context.Context, mode string) error {
	if mode != protocol.STLModeIPsecESP && mode != protocol.STLModeIPsecNATT {
		return nil
	}
	raw, err := s.providerReadResult(ctx, "doctor", "ipsec")
	exit := 0
	if err != nil {
		var status *exec.ExitError
		if !errors.As(err, &status) {
			return err
		}
		if status.ExitCode() != 4 {
			// A provider without this optional observational contract
			// retains native Link admission. Never infer service readiness.
			return ctx.Err()
		}
		exit = status.ExitCode()
	}
	_, readiness := stlIPsecReadiness(raw, exit)
	return readiness
}
