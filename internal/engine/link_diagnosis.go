package engine

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/AChWorks/nodrix/internal/protocol"
)

// LinkDiagnosticObserver is optional. It does not participate in passive
// readiness, resource admission or generic endpoint/service monitoring.
type LinkDiagnosticObserver interface {
	DiagnoseLink(context.Context, protocol.Resource) (*protocol.NativeLinkDiagnosis, error)
}

// Only the existing verified artifact and native command may supply the
// sample. Do not implement a second STL MTU or quality algorithm.
func (s STL) DiagnoseLink(ctx context.Context, v protocol.Resource) (*protocol.NativeLinkDiagnosis, error) {
	if v.Engine != "stl" || v.Validate() != nil {
		return nil, errors.New("valid STL link required")
	}
	before, err := s.Inspect(ctx, v)
	if err != nil {
		return nil, err
	}
	if !before.Present || !before.Exact || !before.Owned || before.PassiveLink == nil {
		return nil, ErrForeign
	}
	native, err := s.call(ctx, nil, "link", "diagnose", v.Instance)
	if err != nil {
		return nil, err
	}
	after, err := s.Inspect(ctx, v)
	if err != nil {
		return nil, err
	}
	if !after.Present || !after.Exact || !after.Owned || after.PassiveLink == nil {
		return nil, ErrForeign
	}
	return projectLinkDiagnosis(v, native, before.PassiveLink, after.PassiveLink)
}

func projectLinkDiagnosis(v protocol.Resource, native stlResult, before, after *NativeLinkReading) (*protocol.NativeLinkDiagnosis, error) {
	var state struct {
		Interface     string `json:"interface"`
		IfIndex       int    `json:"ifindex"`
		Encapsulation string `json:"encapsulation"`
	}
	if v.Link == nil {
		return nil, errors.New("missing STL link specification")
	}
	backend, encapsulation := v.Link.STLNativeMode()
	if before == nil || after == nil || native.Schema != 1 || native.ID != v.Instance || native.Backend != backend ||
		json.Unmarshal(native.DiagnosticState, &state) != nil || state.Encapsulation != encapsulation ||
		state.Interface != before.Interface || state.Interface != after.Interface ||
		state.IfIndex != before.IfIndex || state.IfIndex != after.IfIndex ||
		before.ArtifactSHA256 != after.ArtifactSHA256 {
		return nil, errors.New("native diagnostic identity differs from sampled owned interface")
	}
	out := &protocol.NativeLinkDiagnosis{Source: "stl_link_diagnose_v1", LinkID: v.Instance, Backend: v.Link.Backend,
		Interface: state.Interface, IfIndex: state.IfIndex, ArtifactSHA256: after.ArtifactSHA256, ReportSHA256: native.ReportSHA256}
	// Invalid or missing optional sections must not erase an independently
	// qualified sibling. Effective native MTU is not a verified path MTU.
	var m protocol.LinkMTUDiagnosis
	if json.Unmarshal(native.MTUDiagnosis, &m) == nil && m.Validate() == nil &&
		(m.Effective == nil || (before.MTUBytes != nil && after.MTUBytes != nil && *before.MTUBytes == *m.Effective && *after.MTUBytes == *m.Effective)) {
		out.MTU = &m
	}
	var q protocol.LinkQualityDiagnosis
	if json.Unmarshal(native.QualityDiagnosis, &q) == nil && q.Validate() == nil {
		out.Quality = &q
	}
	if err := out.Validate(v); err != nil {
		return nil, err
	}
	return out, nil
}
