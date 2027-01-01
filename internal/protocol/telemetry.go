package protocol

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
)

// SourceAnchor is optional advisory evidence. Unknown or malformed
// representations have no qualification value and must not interrupt
// management or telemetry. Exact observation bytes remain in raw history.
type SourceAnchor string

func (a *SourceAnchor) UnmarshalJSON(raw []byte) error {
	var value string
	if err := json.Unmarshal(raw, &value); err != nil {
		value = ""
	}
	*a = SourceAnchor(value)
	return nil
}

// RuntimeOrder is an optional acquisition position in one serial managed
// collector incarnation, not a counter lineage, publication sequence, or
// clock. It orders observations of the same resource, including partial
// reads. Unknown representations remain admissible raw evidence.
type RuntimeOrder struct {
	Series   string `json:"series"`
	Sequence uint64 `json:"sequence"`
}

func (o RuntimeOrder) Valid() bool { return ValidID(o.Series) && o.Sequence > 0 }

func (o *RuntimeOrder) UnmarshalJSON(raw []byte) error {
	type wire RuntimeOrder
	var v wire
	if err := json.Unmarshal(raw, &v); err != nil || !RuntimeOrder(v).Valid() {
		*o = RuntimeOrder{}
	} else {
		*o = RuntimeOrder(v)
	}
	return nil
}

// TelemetryPosition identifies an exact publication or a status-only
// snapshot (Sequence=0). LastSequence and Dropped are cumulative local
// allocation/capacity-loss evidence, not proof of remote loss. The
// Controller echoes this position only after durable acceptance.
type TelemetryPosition struct {
	Version       int    `json:"version"`
	Node          string `json:"node"`
	Epoch         string `json:"epoch"`
	Stream        string `json:"stream"`
	Sequence      int64  `json:"sequence"`
	LastSequence  int64  `json:"last_sequence"`
	Dropped       int64  `json:"dropped"`
	PayloadSHA256 string `json:"payload_sha256,omitempty"`
}

type TelemetryPublication struct {
	TelemetryPosition
	Observation          json.RawMessage `json:"observation,omitempty"`
	TypedRouteAttachment bool            `json:"typed_route_attachment,omitempty"`
	ResourceFeature      string          `json:"resource_feature,omitempty"`
}

func (p TelemetryPublication) Validate() error {
	if p.Version != Version || !ValidID(p.Node) || !ValidID(p.Epoch) || !ValidID(p.Stream) ||
		p.Sequence < 0 || p.LastSequence < p.Sequence || p.Dropped < 0 || p.Dropped > p.LastSequence {
		return errors.New("invalid telemetry publication identity or accounting")
	}
	if p.Sequence == 0 {
		if len(p.Observation) != 0 || p.PayloadSHA256 != "" || p.TypedRouteAttachment || p.ResourceFeature != "" {
			return errors.New("status-only telemetry cannot contain an observation")
		}
		return nil
	}
	if !json.Valid(p.Observation) || !ValidDigest(p.PayloadSHA256) || Digest(p.Observation) != p.PayloadSHA256 {
		return errors.New("invalid telemetry observation or digest")
	}
	typedRoute, resourceFeature := ObservationCompatibility(p.Observation)
	if p.TypedRouteAttachment != typedRoute {
		return errors.New("typed route telemetry envelope does not match observation")
	}
	if p.ResourceFeature != resourceFeature {
		return errors.New("resource telemetry feature does not match observation")
	}
	return nil
}

// ObservationCompatibility projects only the discriminating fields in one
// decode. It never changes raw bytes, stream identity or payload digest.
func ObservationCompatibility(raw json.RawMessage) (typedRoute bool, resourceFeature string) {
	var v struct {
		Resource   string   `json:"resource"`
		Backend    string   `json:"backend"`
		Configured []string `json:"configured_adapters"`
		Spec       struct {
			Dependency   *ProbeDependency  `json:"dependency"`
			Dependencies []ProbeDependency `json:"dependencies"`
		} `json:"spec"`
		Route struct {
			Attachment *AttachmentRef `json:"attachment"`
		} `json:"route"`
		Reading struct {
			Transport    string          `json:"transport"`
			Registration json.RawMessage `json:"registration"`
		} `json:"reading"`
	}
	if json.Unmarshal(raw, &v) != nil {
		return false, ""
	}
	switch TelemetryKind(v.Resource) {
	case TelemetryRoute:
		typedRoute = v.Route.Attachment != nil
	case TelemetryFRP:
		resourceFeature = ResourceFeatureFRP
		if len(v.Reading.Registration) > 0 && string(v.Reading.Registration) != "null" {
			resourceFeature = ResourceFeatureFRPRegistration
		}
	case TelemetryProbe:
		if (NativeProbeSpec{Dependency: v.Spec.Dependency, Dependencies: v.Spec.Dependencies}).UsesFRPDependencies() {
			resourceFeature = ResourceFeatureFRP
		}
	case TelemetryCapabilities:
		if slices.Contains(v.Configured, "frp") {
			resourceFeature = ResourceFeatureFRP
		}
	case TelemetrySTL:
		resourceFeature = STLResourceFeature(v.Backend)
	case TelemetryBackhaul:
		resourceFeature = BackhaulTelemetryFeature(v.Reading.Transport)
	}
	return
}

// The resource namespace identifies the observation kind without rewriting
// legacy STL payloads or duplicating the discriminator in stored metadata.
// Node resources have a singleton advisory key scoped by node and epoch.
const (
	TelemetrySTL                = "stl"
	TelemetryBackhaul           = "backhaul"
	TelemetryFRP                = "frp"
	TelemetryRoute              = "route"
	TelemetryNode               = "node"
	TelemetryNodeResource       = "node:resources"
	TelemetryCapabilities       = "capabilities"
	TelemetryCapabilityResource = "node:capabilities"
	TelemetryProbe              = "probe"
	TelemetryProbePrefix        = "probe:"
)

func TelemetryKind(resource string) string {
	switch {
	case strings.HasPrefix(resource, "stl:") && ValidSTLLinkID(strings.TrimPrefix(resource, "stl:")):
		return TelemetrySTL
	case strings.HasPrefix(resource, "backhaul:") && ValidID(strings.TrimPrefix(resource, "backhaul:")):
		return TelemetryBackhaul
	case strings.HasPrefix(resource, "frp:") && ValidID(strings.TrimPrefix(resource, "frp:")):
		return TelemetryFRP
	case strings.HasPrefix(resource, "route:") && ValidID(strings.TrimPrefix(resource, "route:")):
		return TelemetryRoute
	case strings.HasPrefix(resource, TelemetryProbePrefix) && ValidID(strings.TrimPrefix(resource, TelemetryProbePrefix)):
		return TelemetryProbe
	case resource == TelemetryCapabilityResource:
		return TelemetryCapabilities
	case resource == TelemetryNodeResource:
		return TelemetryNode
	default:
		return ""
	}
}

// Implemented intake types, not an engine/host health or version claim.
func TelemetryKinds() []string {
	return []string{TelemetrySTL, TelemetryBackhaul, TelemetryFRP, TelemetryNode, TelemetryRoute, TelemetryCapabilities, TelemetryProbe}
}

// Telemetry features refine kind-level intake capability. They are
// advisory advertisements, not new envelope versions or admission gates.
// probe_dependencies covers the additional dependency array and directed
// route dependencies (including a singular route dependency).
const TelemetryFeatureProbeDependencies = "probe_dependencies"
const TelemetryFeatureTypedRouteAttachment = "typed_route_attachment"

// A validated publication has at most one mandatory marker. Ordinary
// kinds and probe dependency hints remain advisory.
func (p TelemetryPublication) RequiredFeature() string {
	if p.TypedRouteAttachment {
		return TelemetryFeatureTypedRouteAttachment
	}
	return p.ResourceFeature
}

func (p TelemetryPublication) RequiresExtendedStorage() bool {
	return p.RequiredFeature() != ""
}

func TelemetryFeatures() []string {
	return append([]string{TelemetryFeatureProbeDependencies, TelemetryFeatureTypedRouteAttachment}, ResourceFeatures()...)
}
