package evidence

import (
	"encoding/json"
	"errors"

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

// Attempt is the common measurement value; scheduled publication adds
// the telemetry scope and serial acquisition order.
func (v ProbeEvidence) Attempt() protocol.ProbeAttempt {
	return protocol.ProbeAttempt{
		StartedAt: v.StartedAt, ObservedAt: v.ObservedAt, SourceAnchor: v.SourceAnchor,
		SpecSHA256: v.SpecSHA256, ConfigurationRevision: v.ConfigurationRevision, ConfigurationOrigin: v.ConfigurationOrigin,
		Outcome: v.Outcome, Stage: v.Stage, Reason: v.Reason, ElapsedNS: v.ElapsedNS, LocalEndpoint: v.LocalEndpoint,
		Connected: v.Connected, HTTPStatus: v.HTTPStatus, DNSRCode: copyValue(v.DNSRCode), DNSAnswers: v.DNSAnswers,
	}
}
func (v ProbeEvidence) ValidateReport() error {
	if v.Resource != v.Spec.Resource() {
		return errors.New("invalid probe evidence scope")
	}
	return v.Attempt().Validate(v.Spec)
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
