package evidence

import (
	"encoding/json"
	"errors"
	"time"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// TelemetryIdentity is the common raw-history indexing projection. The
// bytes, not this projection, are the durable observation and ACK identity.
type TelemetryIdentity struct {
	Node         string                `json:"node"`
	Epoch        string                `json:"epoch"`
	Resource     string                `json:"resource"`
	StartedAt    time.Time             `json:"started_at"`
	ObservedAt   time.Time             `json:"observed_at"`
	SourceAnchor protocol.SourceAnchor `json:"source_anchor,omitempty"`
	RuntimeOrder protocol.RuntimeOrder `json:"runtime_order,omitzero"`
}

// TelemetrySample is the set of locally implemented observation types.
// Existing STL JSON is unchanged; new types share its resource namespace
// and acquisition fields, not a second envelope or stream.
type TelemetrySample interface{ telemetrySample() }

func (ManagedLinkEvidence) telemetrySample()     {}
func (ManagedBackhaulEvidence) telemetrySample() {}
func (ManagedFRPEvidence) telemetrySample()      {}
func (NodeResourceEvidence) telemetrySample()    {}
func (ManagedRouteEvidence) telemetrySample()    {}
func (CapabilityEvidence) telemetrySample()      {}
func (ProbeEvidence) telemetrySample()           {}

// sampleIdentity projects typed source scope without imposing new read-time admission policy.
func sampleIdentity(sample TelemetrySample) (TelemetryIdentity, string) {
	var id TelemetryIdentity
	var kind string
	switch v := sample.(type) {
	case ManagedLinkEvidence:
		id = TelemetryIdentity{Node: v.Node, Epoch: v.Epoch, Resource: v.Resource, StartedAt: v.StartedAt, ObservedAt: v.ObservedAt, SourceAnchor: v.SourceAnchor, RuntimeOrder: v.RuntimeOrder}
		kind = protocol.TelemetrySTL
	case ManagedFRPEvidence:
		id, kind = v.TelemetryIdentity, protocol.TelemetryFRP
	case ManagedBackhaulEvidence:
		id = TelemetryIdentity{Node: v.Node, Epoch: v.Epoch, Resource: v.Resource, StartedAt: v.StartedAt, ObservedAt: v.ObservedAt, SourceAnchor: v.SourceAnchor, RuntimeOrder: v.RuntimeOrder}
		kind = protocol.TelemetryBackhaul
	case ManagedRouteEvidence:
		id = TelemetryIdentity{Node: v.Node, Epoch: v.Epoch, Resource: v.Resource, StartedAt: v.StartedAt, ObservedAt: v.ObservedAt, SourceAnchor: v.SourceAnchor, RuntimeOrder: v.RuntimeOrder}
		kind = protocol.TelemetryRoute
	case ProbeEvidence:
		id = v.TelemetryIdentity
		kind = protocol.TelemetryProbe
	case CapabilityEvidence:
		id = v.TelemetryIdentity
		kind = protocol.TelemetryCapabilities
	case NodeResourceEvidence:
		id = TelemetryIdentity{Node: v.Node, Epoch: v.Epoch, Resource: v.Resource, StartedAt: v.StartedAt, ObservedAt: v.ObservedAt, SourceAnchor: v.SourceAnchor}
		kind = protocol.TelemetryNode
	default:
		return id, ""
	}
	return id, kind
}

// WithRuntimeCapture attaches the anchor and serial managed acquisition
// position chosen before the read, including failed and partial reads.
// Node resource observations retain their existing separate native order.
func WithRuntimeCapture(sample TelemetrySample, anchor protocol.SourceAnchor, order protocol.RuntimeOrder) TelemetrySample {
	switch v := sample.(type) {
	case ManagedLinkEvidence:
		v.SourceAnchor, v.RuntimeOrder = anchor, order
		return v
	case ManagedFRPEvidence:
		v.SourceAnchor, v.RuntimeOrder = anchor, order
		return v
	case ManagedBackhaulEvidence:
		v.SourceAnchor, v.RuntimeOrder = anchor, order
		return v
	case ManagedRouteEvidence:
		v.SourceAnchor, v.RuntimeOrder = anchor, order
		return v
	case ProbeEvidence:
		v.SourceAnchor, v.RuntimeOrder = anchor, order
		return v
	case CapabilityEvidence:
		v.SourceAnchor, v.RuntimeOrder = anchor, order
		return v
	default:
		return sample
	}
}

// TelemetrySampleIdentity selects the actual value type rather than
// accepting arbitrary JSON from a local producer. Validate its identity
// without re-decoding large native inventories on the sampling path.
func TelemetrySampleIdentity(sample TelemetrySample) (TelemetryIdentity, error) {
	id, kind := sampleIdentity(sample)
	if kind == "" {
		return id, diagnostic.Known("telemetry.sample_type", "validation", errors.New("unsupported local telemetry sample type"))
	}
	if protocol.TelemetryKind(id.Resource) != kind {
		return id, diagnostic.Known("telemetry.sample_type", "validation", errors.New("telemetry sample type and resource mismatch"))
	}
	if err := id.validateTime(); err != nil {
		return id, diagnostic.Known("telemetry.sample_time", "validation", err)
	}
	if err := validateSampleShape(sample); err != nil {
		return id, diagnostic.Known("telemetry.sample_shape", "validation", err)
	}
	return id, nil
}

func (id TelemetryIdentity) validateTime() error {
	if id.StartedAt.IsZero() || id.ObservedAt.IsZero() {
		return errors.New("invalid telemetry acquisition time")
	}
	return nil
}

// Validate only the type's actual required shape. This is not a rate or
// health qualification, and does not reject unknown/partial/gap states.
func validateSampleShape(sample TelemetrySample) error {
	switch v := sample.(type) {
	case ManagedFRPEvidence:
		return v.validateReport()
	case ManagedBackhaulEvidence:
		if v.PeerState != "unmeasured" || v.ServiceState != "unmeasured" {
			return errors.New("invalid local Backhaul evidence scope")
		}
	case ManagedRouteEvidence:
		if v.PeerState != "unmeasured" {
			return errors.New("invalid local route evidence scope")
		}
	case ProbeEvidence:
		return v.ValidateReport()
	case CapabilityEvidence:
		return v.ValidateReport()
	case NodeResourceEvidence:
		if v.CPU.State == "" || v.Memory.State == "" || v.Network.State == "" ||
			v.BootID.State == "" || v.NetworkNamespace.State == "" || v.MountNamespace.State == "" ||
			v.TimeNamespace.State == "" || v.Filesystems == nil {
			return errors.New("missing node resource observation states")
		}
	}
	return nil
}

// ValidatePayload selects the typed decoder after the caller checks the
// common authenticated identity. Unknown fields are additive; raw bytes
// and wall-clock regressions are retained. The discriminator is the
// existing resource key, not another stored kind that could disagree.
func (id TelemetryIdentity) ValidatePayload(raw []byte) error {
	if err := id.validateTime(); err != nil {
		return err
	}
	switch protocol.TelemetryKind(id.Resource) {
	case protocol.TelemetrySTL:
		var v ManagedLinkEvidence
		return json.Unmarshal(raw, &v)
	case protocol.TelemetryFRP:
		var v ManagedFRPEvidence
		if err := json.Unmarshal(raw, &v); err != nil {
			return err
		}
		return validateSampleShape(v)
	case protocol.TelemetryBackhaul:
		var v ManagedBackhaulEvidence
		if err := json.Unmarshal(raw, &v); err != nil {
			return err
		}
		return validateSampleShape(v)
	case protocol.TelemetryRoute:
		var v ManagedRouteEvidence
		if err := json.Unmarshal(raw, &v); err != nil {
			return err
		}
		return validateSampleShape(v)
	case protocol.TelemetryProbe:
		_, err := DecodeProbeEvidence(raw)
		return err
	case protocol.TelemetryCapabilities:
		var v CapabilityEvidence
		if err := json.Unmarshal(raw, &v); err != nil {
			return err
		}
		return validateSampleShape(v)
	case protocol.TelemetryNode:
		var v NodeResourceEvidence
		if err := json.Unmarshal(raw, &v); err != nil {
			return err
		}
		return validateSampleShape(v)
	default:
		return errors.New("unsupported telemetry resource kind or identity")
	}
}
