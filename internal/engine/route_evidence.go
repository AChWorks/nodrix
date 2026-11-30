package engine

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"slices"
	"strconv"

	"github.com/AChWorks/nodrix/internal/protocol"
)

// NativeRouteEvidence separates exact owned slot readback from one scoped
// FIB lookup. The lookup is for local IPv4 with the given source and UID,
// no mark, port, protocol, or incoming-interface selector. It is not proof
// that an arbitrary application flow, peer, or packet uses this route.
type NativeRouteEvidence struct {
	SlotState      string          `json:"slot_state"`
	SlotDetail     string          `json:"slot_detail,omitempty"`
	ExpectedDevice string          `json:"expected_device,omitempty"`
	Selection      *RouteSelection `json:"selection,omitempty"`
}

type RouteSelection struct {
	Source             string  `json:"source"`
	Destination        string  `json:"destination"`
	UID                int     `json:"uid"`
	Context            string  `json:"context"`
	State              string  `json:"state"`
	Reason             string  `json:"reason,omitempty"`
	Table              string  `json:"table,omitempty"`
	Device             string  `json:"device,omitempty"`
	MatchedDestination string  `json:"matched_destination,omitempty"`
	PreferredSource    string  `json:"preferred_source,omitempty"`
	RouteType          string  `json:"route_type,omitempty"`
	Protocol           string  `json:"protocol,omitempty"`
	Scope              string  `json:"scope,omitempty"`
	Metric             *uint32 `json:"metric,omitempty"`
	MetricImplicit     bool    `json:"metric_implicit,omitempty"`
	LinkDown           bool    `json:"link_down,omitempty"`
}

// RouteSelectionObserver is an optional read-only adapter capability; no
// result from this interface is consumed by Ensure, Remove or the Journal's
// effect admission. Future route implementations need not support it.
type RouteSelectionObserver interface {
	ObserveRouteSelection(context.Context, protocol.Resource) (NativeRouteEvidence, error)
}

func (r RouteBinding) ObserveRouteSelection(ctx context.Context, v protocol.Resource) (NativeRouteEvidence, error) {
	out := NativeRouteEvidence{SlotState: "unknown"}
	o, expected, err := r.inspectRoute(ctx, v)
	out.SlotDetail = o.Detail
	if err != nil {
		return out, err
	}
	switch {
	case !o.Present && o.Exact:
		out.SlotState = "absent"
	case o.Present && o.Exact && o.Owned && expected != nil:
		out.SlotState = "verified"
	case o.Present:
		out.SlotState = "present_unverified"
	}
	if out.SlotState != "verified" {
		return out, nil
	}
	out.ExpectedDevice = expected.Dev
	b := v.Route
	s := RouteSelection{Source: b.Source, Destination: b.Destination, UID: os.Geteuid(), Context: "local_ipv4_fibmatch_no_flow_selectors", State: "unknown"}
	out.Selection = &s
	if expected.metricUnverified {
		s.Reason = "slot_metric_unverified"
		return out, nil
	}
	raw, err := r.ip(ctx, "-j", "-d", "-N", "-4", "route", "get", "fibmatch", b.Destination, "from", b.Source, "uid", strconv.Itoa(s.UID))
	if err != nil {
		s.Reason = "lookup_failed"
		return out, err
	}
	if err = projectRouteSelection(raw, *expected, &s); err != nil {
		s.Reason = "invalid_lookup_response"
		return out, err
	}
	return out, nil
}

func projectRouteSelection(raw []byte, expected routeRow, s *RouteSelection) error {
	var rows []json.RawMessage
	if json.Unmarshal(raw, &rows) != nil || rows == nil || len(rows) == 0 {
		return errors.New("missing or malformed FIB match response")
	}
	if len(rows) != 1 {
		s.Reason = "ambiguous_lookup"
		return nil
	}
	var fields map[string]json.RawMessage
	var actual routeRow
	if json.Unmarshal(rows[0], &fields) != nil || fields == nil || json.Unmarshal(rows[0], &actual) != nil || actual.Dst == "" {
		return errors.New("invalid FIB match route")
	}
	var table string
	if json.Unmarshal(fields["table"], &table) != nil || (!numericRouteAttribute(table, 32) || table == "0") {
		s.Reason = "table_unverified"
		return nil
	}
	s.Table = table
	s.Device = actual.Dev
	if validRouteDestination(actual.Dst) {
		s.MatchedDestination = actual.Dst
	}
	if a, err := netip.ParseAddr(actual.Source); err == nil && a.Is4() {
		s.PreferredSource = actual.Source
	}
	if numericRouteAttribute(actual.Type, 8) {
		s.RouteType = actual.Type
	}
	if numericRouteAttribute(actual.Protocol, 8) {
		s.Protocol = actual.Protocol
	}
	if numericRouteAttribute(actual.Scope, 8) {
		s.Scope = actual.Scope
	}
	s.LinkDown = slices.Contains(actual.Flags, "linkdown")
	// iproute2 omits RTA_PRIORITY when zero; explicit null is not a
	// measured zero. Do not accept malformed optional metric evidence.
	if value, ok := fields["metric"]; ok {
		if err := json.Unmarshal(value, &s.Metric); err != nil || s.Metric == nil {
			s.Reason = "metric_unverified"
			return nil
		}
	} else {
		zero := uint32(0)
		s.Metric = &zero
		s.MetricImplicit = true
	}
	// A different table or output device is positive evidence that this
	// scoped lookup did not select the exact intended main-table slot.
	if s.Table != "254" || (actual.Dev != "" && actual.Dev != expected.Dev) {
		s.State, s.Reason = "different", "different_table_or_device"
		return nil
	}
	if s.MatchedDestination == "" {
		s.Reason = "destination_unverified"
		return nil
	}
	dst, ok := hostDestination(actual.Dst)
	if !ok || dst.String() != s.Destination || *s.Metric != expected.Metric {
		s.State, s.Reason = "different", "different_destination_or_metric"
		return nil
	}
	if actual.Dev == "" || s.RouteType == "" || s.Protocol == "" || s.Scope == "" || s.PreferredSource == "" {
		s.Reason = "identity_unverified"
		return nil
	}
	if actual.Type != expected.Type || actual.Protocol != expected.Protocol || actual.Scope != expected.Scope || actual.Source != expected.Source {
		s.State, s.Reason = "different", "different_route_attributes"
		return nil
	}
	if !directRouteShape(fields, actual.Flags, true) {
		s.Reason = "unqualified_route_shape"
		return nil
	}
	s.State = "selected"
	return nil
}

func numericRouteAttribute(s string, bits int) bool {
	n, err := strconv.ParseUint(s, 10, bits)
	return err == nil && strconv.FormatUint(n, 10) == s
}

func validRouteDestination(s string) bool {
	if s == "default" {
		return true
	}
	if a, err := netip.ParseAddr(s); err == nil {
		return a.Is4()
	}
	p, err := netip.ParsePrefix(s)
	return err == nil && p.Addr().Is4()
}
