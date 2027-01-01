package protocol

import (
	"errors"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/AChWorks/nodrix/internal/artifact"
)

// AgentRuntimeIdentity is advisory evidence captured from the actually
// running Agent once per process, not a reported package version, an
// installed path, a signature/attestation or a new authorization grant.
type AgentRuntimeIdentity struct {
	Artifact   artifact.Identity `json:"artifact"`
	OS         string            `json:"os"`
	Arch       string            `json:"arch"`
	PID        int               `json:"pid"`
	BootID     string            `json:"boot_id"`
	StartTicks string            `json:"start_ticks"`
}

func (v AgentRuntimeIdentity) Validate() error {
	if v.Artifact.Bytes <= 0 || !ValidDigest(v.Artifact.SHA256) || !ValidID(v.OS) || !ValidID(v.Arch) || v.PID <= 0 || !ValidID(v.BootID) {
		return errors.New("invalid observed Agent runtime identity")
	}
	if _, err := strconv.ParseUint(v.StartTicks, 10, 64); err != nil {
		return errors.New("invalid observed Agent process start")
	}
	return nil
}

type AgentRuntimeReport struct {
	// Sent only to a peer advertising guided updates. Source names are
	// local capabilities, never URLs, credentials or acquisition grants.
	ReleaseVersion    string   `json:"release_version,omitempty"`
	ReleaseGeneration string   `json:"release_generation,omitempty"`
	UpdateSources     []string `json:"update_sources,omitempty"`

	// Local executable lookup at this poll. Absent means unobserved. No
	// path, invocation, route health or permission to start a test.
	IPerf3Available *bool `json:"iperf3_available,omitempty"`
	ManagedRelay    bool  `json:"managed_relay,omitempty"`
	// Per-instance configuration digests qualify the exact owned listeners
	// at this contact, not their future reachability or peer health.
	RelayListeners map[string]string `json:"relay_listeners,omitempty"`

	Identity AgentRuntimeIdentity `json:"identity"`
	// Index into the Agent's locally configured management paths, not a
	// peer address or remote capability/authority. Zero is the primary.
	ManagementPath int `json:"management_path"`
	// The exact loaded dial selection, only when negotiated. This is
	// historical authenticated runtime evidence, not current reachability.
	ManagementPaths   *ManagementPathSelection `json:"management_paths,omitempty"`
	ManagementChanges bool                     `json:"management_changes,omitempty"`
	Telemetry         *TelemetryRuntimeReport  `json:"telemetry,omitempty"`
	TelemetryChanges  bool                     `json:"telemetry_changes,omitempty"`
}

func (v AgentRuntimeReport) Validate() error {
	if v.ReleaseGeneration != "" && !ValidID(v.ReleaseGeneration) || strings.IndexFunc(v.ReleaseVersion, func(r rune) bool {
		return unicode.IsControl(r) || unicode.Is(unicode.Bidi_Control, r)
	}) != -1 {
		return errors.New("invalid reported Agent release")
	}
	for _, name := range v.UpdateSources {
		if !ValidID(name) || v.ReleaseGeneration == "" {
			return errors.New("invalid reported Agent source")
		}
	}
	if v.ManagementPath < 0 {
		return errors.New("invalid management path index")
	}
	if p := v.ManagementPaths; p != nil && (p.Validate() != nil || v.ManagementPath > len(p.Alternates)) {
		return errors.New("invalid reported management path selection")
	}
	return v.Identity.Validate()
}

// ReceivedAt is the Controller's time of actual authenticated poll
// admission. It is historical contact evidence, not a current process
// attestation or a proof of a particular activation operation.
type AgentRuntimeObservation struct {
	AgentRuntimeReport
	ReceivedAt       time.Time `json:"received_at"`
	WriterGeneration string    `json:"writer_generation,omitempty"`
}
