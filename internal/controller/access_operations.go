package controller

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/localapi"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/google/jsonschema-go/jsonschema"
	"github.com/jackc/pgx/v5"
)

type accessOperation struct {
	Name        string             `json:"name"`
	Description string             `json:"description"`
	Scope       string             `json:"scope"`
	InputSchema *jsonschema.Schema `json:"input_schema"`
	Mutating    bool               `json:"mutating"`
	invoke      func(context.Context, accessPrincipal, json.RawMessage) (any, error)
}
type accessRegistry map[string]accessOperation

// The same strict typed decoder and authorization function is used by
// both HTTP and MCP. Schema inference describes the native input; it is
// not an independent authority or execution implementation.
func addAccess[In any, Out any](reg accessRegistry, name, description, scope string, mutating bool, call func(context.Context, accessPrincipal, In) (Out, error)) error {
	schema, err := jsonschema.For[In](nil)
	if err != nil {
		return fmt.Errorf("access operation schema %s: %w", name, err)
	}
	if schema.Type != "object" {
		return fmt.Errorf("access operation %s needs object input", name)
	}
	if _, exists := reg[name]; exists {
		return fmt.Errorf("duplicate access operation %s", name)
	}
	reg[name] = accessOperation{name, description, scope, schema, mutating, func(ctx context.Context, p accessPrincipal, raw json.RawMessage) (any, error) {
		var in In
		raw = bytes.TrimSpace(raw)
		if len(raw) == 0 || raw[0] != '{' {
			return nil, accessInvalid()
		}
		if err := localapi.DecodeDocument(bytes.NewReader(raw), &in, true); err != nil {
			return nil, diagnostic.WithDetail("access.decode", "validation", "invalid typed input", err)
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		return call(ctx, p, in)
	}}
	return nil
}

type accessEmpty struct{}
type accessNode struct {
	Node string `json:"node"`
}
type accessID struct {
	ID string `json:"id"`
}
type accessResourceSelection struct {
	Node     string `json:"node"`
	Resource string `json:"resource"`
}
type accessBrowse struct {
	Node        string `json:"node,omitempty"`
	Engine      string `json:"engine,omitempty"`
	State       string `json:"state,omitempty"`
	Search      string `json:"q,omitempty"`
	Group       string `json:"group,omitempty"`
	Dependency  string `json:"dependency,omitempty"`
	Contact     string `json:"contact,omitempty"`
	Role        string `json:"role,omitempty"`
	Source      string `json:"source,omitempty"`
	Destination string `json:"destination,omitempty"`
	Direction   string `json:"direction,omitempty"`
	Workload    string `json:"workload,omitempty"`
	Since       string `json:"since,omitempty"`
	Until       string `json:"until,omitempty"`
	Cursor      string `json:"cursor,omitempty"`
	Limit       int64  `json:"limit,omitempty"`
}

func (q accessBrowse) browse() BrowseQuery {
	return BrowseQuery{Node: q.Node, Engine: q.Engine, State: q.State, Search: q.Search, Group: q.Group, Cursor: q.Cursor, Limit: q.Limit, Dependency: q.Dependency, Contact: q.Contact, Role: q.Role, Source: q.Source, Destination: q.Destination, Direction: q.Direction, Workload: q.Workload, Since: q.Since, Until: q.Until}
}

type accessQuery struct {
	Query string `json:"query,omitempty"`
}
type accessNodeQuery struct {
	Node  string `json:"node"`
	Query string `json:"query,omitempty" jsonschema:"Existing native URL query string, e.g. limit=100; no leading question mark." `
}
type accessProbeSelection struct {
	Node  string `json:"node"`
	ID    string `json:"id"`
	Query string `json:"query,omitempty"`
}
type accessRoutePlanRead struct {
	ID    string `json:"id"`
	RunID string `json:"run_id,omitempty"`
}
type accessAccepted struct {
	ID    string `json:"id"`
	State string `json:"state"`
}

func accessAdmission(id string) accessAccepted { return accessAccepted{id, "admitted"} }

// Do not return an existence oracle for a foreign exact record identity.
// Globally authorized reads retain the native missing/error distinction.
func (p accessPrincipal) recordError(op string, err error) error {
	if err != nil && errors.Is(err, pgx.ErrNoRows) && !p.allows(op, "*", "*", "") {
		return accessDenied()
	}
	return err
}
func (p accessPrincipal) probeSpec(op, node string, v protocol.NativeProbeSpec) error {
	if err := p.require(op, node, v.Resource(), ""); err != nil {
		return err
	}
	return p.dependencies(op, "", v.NativeDependencies())
}
func (p accessPrincipal) probeReport(op string, v ProbeReport) error {
	if err := p.require(op, v.Node, v.Resource, ""); err != nil {
		return err
	}
	if v.Observation != nil {
		return p.probeSpec(op, v.Node, v.Observation.Spec)
	}
	return nil
}
func (p accessPrincipal) probeConfiguration(op, node string, v *protocol.ProbeConfiguration) error {
	if v == nil {
		return nil
	}
	for _, d := range []*protocol.ProbeDefinition{v.Managed, v.Local, v.Effective} {
		if d != nil {
			if err := p.probeSpec(op, node, d.Spec); err != nil {
				return err
			}
		}
	}
	return nil
}
func (p accessPrincipal) probeComposition(op string, v *ProbeCompositionReport) error {
	if v != nil {
		for _, c := range v.Components {
			if err := p.dependencies(op, "", []protocol.ProbeDependency{c.Dependency}); err != nil {
				return err
			}
		}
	}
	return nil
}
func (p accessPrincipal) probeDefinition(op string, v ProbeDefinitionRow) error {
	if err := p.require(op, v.Node, protocol.TelemetryProbePrefix+v.ID, ""); err != nil {
		return err
	}
	if err := p.probeConfiguration(op, v.Node, v.Actual); err != nil {
		return err
	}
	for _, d := range []*ProbeIntent{v.Desired, v.Returned} {
		if d != nil {
			if err := p.probeSpec(op, v.Node, d.Definition.Spec); err != nil {
				return err
			}
		}
	}
	for _, j := range []*Job{v.LatestConfig, v.LatestMeasurement} {
		if j != nil {
			if err := p.command(op, j.Command, false); err != nil {
				return err
			}
		}
	}
	return p.probeComposition(op, v.Composition)
}
func (p accessPrincipal) probeHealth(op string, v ConfiguredProbeHealth) error {
	if err := p.require(op, v.Node, protocol.TelemetryProbePrefix+v.ID, ""); err != nil {
		return err
	}
	if err := p.probeConfiguration(op, v.Node, v.Configuration); err != nil {
		return err
	}
	if err := p.probeComposition(op, v.Composition); err != nil {
		return err
	}
	if v.RetainedProbe != nil {
		return p.probeReport(op, *v.RetainedProbe)
	}
	return nil
}
func (p accessPrincipal) probeSet(op string, v ProbeHealthSetReport) error {
	if err := p.dependencies(op, "", v.Dependencies); err != nil {
		return err
	}
	for _, m := range v.Members {
		if err := p.probeHealth(op, m.Health); err != nil {
			return err
		}
	}
	return nil
}
func (p accessPrincipal) history(op string, v TelemetryHistoryPage) error {
	for _, row := range v.Observations {
		if err := p.require(op, v.Node, row.Resource, ""); err != nil {
			return err
		}
		switch protocol.TelemetryKind(row.Resource) {
		case protocol.TelemetryProbe:
			spec, err := evidence.DecodeProbeEvidence(row.Payload)
			if err != nil {
				return diagnostic.Wrap("access.history.probe", err)
			}
			if err = p.probeSpec(op, v.Node, spec.Spec); err != nil {
				return err
			}
		case protocol.TelemetryRoute:
			var r evidence.ManagedRouteEvidence
			if err := json.Unmarshal(row.Payload, &r); err != nil {
				return diagnostic.Wrap("access.history.route", err)
			}
			if r.Route != nil {
				if err := p.require(op, v.Node, r.Route.Attachment().Key(), ""); err != nil {
					return err
				}
			}
		}
	}
	return nil
}
func (p accessPrincipal) pathView(op string, v PathRunView) error { return p.path(op, "", v.Intent) }
func (p accessPrincipal) routeView(op string, v RoutePlanView) error {
	if err := p.routePlan(op, v.Plan); err != nil {
		return err
	}
	for _, group := range [][]RoutePlanChild{v.Preparation, v.Effects} {
		for _, j := range group {
			if err := p.command(op, j.Command, false); err != nil {
				return err
			}
		}
	}
	if v.Verification != nil {
		return p.pathView(op, *v.Verification)
	}
	return nil
}

// Explicit catalog, not an arbitrary method/path forwarder. Protected
// local-only OS, trust, recovery and credential operations are not
// synthesized as remote owner calls. Each operation owns its scope.
func (s *Store) accessOperations(source AccessCatalogSource) (accessRegistry, error) {
	reg := accessRegistry{}
	var errs []error
	add := func(e error) {
		if e != nil {
			errs = append(errs, e)
		}
	}
	add(addAccess(reg, "overview", "Controller aggregate inventory and job overview.", "controller", false, func(ctx context.Context, p accessPrincipal, _ accessEmpty) (OperationalOverview, error) {
		if e := p.require("overview", "*", "*", ""); e != nil {
			return OperationalOverview{}, e
		}
		return s.ReadOperationalOverview(ctx)
	}))
	add(addAccess(reg, "nodes", "Browse authorized node inventory; filters and cursors apply to permitted rows only.", "node", false, func(ctx context.Context, p accessPrincipal, v accessBrowse) (BrowsePage[protocol.NodeInventory], error) {
		q, e := p.browse("nodes", v.browse(), true)
		if e != nil {
			return BrowsePage[protocol.NodeInventory]{}, e
		}
		return s.ListNodes(ctx, q)
	}))
	add(addAccess(reg, "node", "Read exact node inventory.", "node", false, func(ctx context.Context, p accessPrincipal, v accessNode) (protocol.NodeInventory, error) {
		if e := p.require("node", v.Node, "*", ""); e != nil {
			return protocol.NodeInventory{}, e
		}
		return s.Inventory(ctx, v.Node)
	}))
	add(addAccess(reg, "node_metadata_save", "Edit the selected node's organizational labels and group memberships; no native effect.", "node", true, func(ctx context.Context, p accessPrincipal, v NodeMetadataChange) (protocol.NodeMetadata, error) {
		if e := p.require("node_metadata_save", v.Node, "*", ""); e != nil {
			return protocol.NodeMetadata{}, e
		}
		return s.SaveNodeMetadata(ctx, v, p.actor())
	}))
	add(addAccess(reg, "services", "Browse logical services authorized across all selected participants.", "service and dependencies", false, func(ctx context.Context, p accessPrincipal, v accessBrowse) (BrowsePage[ServiceSummary], error) {
		// Filtering by a dependency Node must not discard grants for
		// the logical service or its other participants. The SQL predicate
		// still checks the full scope before pagination.
		q, e := p.serviceBrowse(v.browse())
		if e != nil {
			return BrowsePage[ServiceSummary]{}, e
		}
		return s.listServices(ctx, q, func(pairs []accessPair) error { return p.requirePairs("service", "", pairs) })
	}))
	add(addAccess(reg, "service", "Read exact logical service and binding revision; no live health claim.", "service and dependencies", false, func(ctx context.Context, p accessPrincipal, v ServiceSelection) (ServiceView, error) {
		var monitor func(InspectSelection) bool
		if v.Monitoring {
			monitor = func(sel InspectSelection) bool { return p.require("diagnosis", sel.Node, sel.Resource, "") == nil }
		}
		r, e := s.readServiceView(ctx, v.ID, v.Revision, func(pairs []accessPair) error { return p.requirePairs("service", "", pairs) }, monitor)
		return r, p.recordError("service", e)
	}))
	add(addAccess(reg, "service_save", "Create or revise logical service and explicit endpoint/resource associations; no native effect.", "service and old/new dependencies", true, func(ctx context.Context, p accessPrincipal, v ServiceChange) (ServiceRecord, error) {
		r, e := s.saveService(ctx, v, p.actor(), func(pairs []accessPair) error { return p.requirePairs("service_save", "", pairs) })
		return r, p.recordError("service_save", e)
	}))
	add(addAccess(reg, "resources", "Browse authorized managed resource summaries.", "resource", false, func(ctx context.Context, p accessPrincipal, v accessBrowse) (BrowsePage[ResourceInventory], error) {
		q, e := p.browse("resources", v.browse(), false)
		if e != nil {
			return BrowsePage[ResourceInventory]{}, e
		}
		return s.ListResources(ctx, q)
	}))
	add(addAccess(reg, "jobs", "Browse authorized operations. Use state=attention for rejected/uncertain, since (inclusive) and until (exclusive) for RFC3339 creation times. Exact receipt requires separate grants.", "resource", false, func(ctx context.Context, p accessPrincipal, v accessBrowse) (BrowsePage[OperationSummary], error) {
		q, e := p.browse("jobs", v.browse(), false)
		if e != nil {
			return BrowsePage[OperationSummary]{}, e
		}
		return s.ListJobs(ctx, q)
	}))
	add(addAccess(reg, "job", "Read exact operation and receipt including its participating resources.", "command dependencies", false, func(ctx context.Context, p accessPrincipal, v accessID) (Job, error) {
		j, e := s.Job(ctx, v.ID)
		if e != nil {
			return Job{}, p.recordError("job", e)
		}
		return j, p.command("job", j.Command, false)
	}))
	add(addAccess(reg, "authority", "Read selected resource's authority and retained state.", "resource and dependencies", false, func(ctx context.Context, p accessPrincipal, v accessResourceSelection) (map[string]any, error) {
		if e := p.require("authority", v.Node, v.Resource, ""); e != nil {
			return nil, e
		}
		a, e := s.Authority(ctx, v.Node, v.Resource)
		if e != nil {
			return nil, e
		}
		return a, p.authorityResult("authority", v.Node, a)
	}))
	add(addAccess(reg, "capabilities", "Read retained node engine capability and management evidence.", "node", false, func(ctx context.Context, p accessPrincipal, v accessNodeQuery) (NodeDiscovery, error) {
		if e := p.require("capabilities", v.Node, "*", ""); e != nil {
			return NodeDiscovery{}, e
		}
		policy, e := ParseDiscoveryPolicy(v.Query)
		if e != nil {
			return NodeDiscovery{}, e
		}
		return s.ReadNodeDiscovery(ctx, v.Node, policy)
	}))
	add(addAccess(reg, "capacity", "Read retained node capacity observations.", "node:resources", false, func(ctx context.Context, p accessPrincipal, v accessNodeQuery) (CapacityPage, error) {
		if e := p.require("capacity", v.Node, protocol.TelemetryNodeResource, ""); e != nil {
			return CapacityPage{}, e
		}
		return s.ListCapacityObservations(ctx, v.Node, v.Query)
	}))
	add(addAccess(reg, "streams", "Read retained node telemetry stream frontiers.", "node", false, func(ctx context.Context, p accessPrincipal, v accessNodeQuery) (TelemetryStreamPage, error) {
		if e := p.require("streams", v.Node, "*", ""); e != nil {
			return TelemetryStreamPage{}, e
		}
		return s.streamPage(ctx, v.Node, v.Query)
	}))
	add(addAccess(reg, "history", "Read exact retained telemetry bytes, selected resource and native pagination.", "resource and dependencies", false, func(ctx context.Context, p accessPrincipal, v accessNodeQuery) (TelemetryHistoryPage, error) {
		q, e := url.ParseQuery(v.Query)
		if e != nil {
			return TelemetryHistoryPage{}, errHistoryQuery
		}
		key := q.Get("resource")
		if key == "" {
			key = "*"
		}
		if e = p.require("history", v.Node, key, ""); e != nil {
			return TelemetryHistoryPage{}, e
		}
		out, e := s.historyPage(ctx, v.Node, v.Query)
		if e != nil {
			return TelemetryHistoryPage{}, e
		}
		return out, p.history("history", out)
	}))
	add(addAccess(reg, "operation_preview", "Prepare a native operation against current writer and authority; does not execute.", "command action and dependencies", false, func(ctx context.Context, p accessPrincipal, v protocol.Command) (protocol.Command, error) {
		if e := p.command("operation_preview", v, true); e != nil {
			return protocol.Command{}, e
		}
		return s.PreviewOperation(ctx, v, p.actor())
	}))
	add(addAccess(reg, "operation_submit", "Admit an exact prepared command; check job status before retrying an uncertain result.", "command action and dependencies", true, func(ctx context.Context, p accessPrincipal, v protocol.Command) (accessAccepted, error) {
		if e := p.command("operation_submit", v, true); e != nil {
			return accessAccepted{}, e
		}
		if e := s.SubmitPrepared(ctx, v, p.actor()); e != nil {
			return accessAccepted{}, e
		}
		return accessAdmission(v.ID), nil
	}))
	add(addAccess(reg, "inspect", "Queue inspection of an exact retained resource selection.", "resource and dependencies", true, func(ctx context.Context, p accessPrincipal, v InspectSelection) (accessAccepted, error) {
		if e := p.require("inspect", v.Node, v.Resource, ""); e != nil {
			return accessAccepted{}, e
		}
		r, e := s.readInspectionRecord(ctx, v)
		if e != nil {
			return accessAccepted{}, e
		}
		if e = p.resource("inspect", v.Node, "", r.Spec); e != nil {
			return accessAccepted{}, e
		}
		if e = s.QueueResourceInspection(ctx, v, p.actor()); e != nil {
			return accessAccepted{}, e
		}
		return accessAdmission(v.ID), nil
	}))
	add(addAccess(reg, "cancel_measurement", "Request cancellation of an exact central measurement.", "command dependencies", true, func(ctx context.Context, p accessPrincipal, v accessID) (Job, error) {
		j, e := s.Job(ctx, v.ID)
		if e != nil {
			return Job{}, p.recordError("cancel_measurement", e)
		}
		if e = p.command("cancel_measurement", j.Command, false); e != nil {
			return Job{}, e
		}
		return s.CancelMeasurement(ctx, v.ID)
	}))
	add(addAccess(reg, "probe", "Read retained observation of an exact configured probe.", "probe and dependencies", false, func(ctx context.Context, p accessPrincipal, v accessProbeSelection) (ProbeReport, error) {
		if e := p.require("probe", v.Node, protocol.TelemetryProbePrefix+v.ID, ""); e != nil {
			return ProbeReport{}, e
		}
		policy, e := ParseDiscoveryPolicy(v.Query)
		if e != nil {
			return ProbeReport{}, e
		}
		r, e := s.ReadProbe(ctx, v.Node, v.ID, policy)
		if e != nil {
			return ProbeReport{}, e
		}
		return r, p.probeReport("probe", r)
	}))
	add(addAccess(reg, "probe_definition", "Read an exact configured probe, intent, composition and latest operation evidence.", "probe and dependencies", false, func(ctx context.Context, p accessPrincipal, v accessProbeSelection) (ProbeDefinitionRow, error) {
		if e := p.require("probe_definition", v.Node, protocol.TelemetryProbePrefix+v.ID, ""); e != nil {
			return ProbeDefinitionRow{}, e
		}
		if v.Query != "" {
			return ProbeDefinitionRow{}, accessInvalid()
		}
		r, e := s.ReadProbeDefinition(ctx, v.Node, v.ID)
		if e != nil {
			return ProbeDefinitionRow{}, e
		}
		return r, p.probeDefinition("probe_definition", r)
	}))
	add(addAccess(reg, "probe_definitions", "Browse configured probe definitions across the Controller.", "controller aggregate", false, func(ctx context.Context, p accessPrincipal, v accessBrowse) (BrowsePage[ProbeDefinitionRow], error) {
		if e := p.require("probe_definitions", "*", "*", ""); e != nil {
			return BrowsePage[ProbeDefinitionRow]{}, e
		}
		return s.ListProbeDefinitions(ctx, v.browse())
	}))
	add(addAccess(reg, "probes", "Browse retained probe observations across the Controller.", "controller aggregate", false, func(ctx context.Context, p accessPrincipal, v accessQuery) (ProbePage, error) {
		if e := p.require("probes", "*", "*", ""); e != nil {
			return ProbePage{}, e
		}
		q, e := ParseProbeQuery(v.Query)
		if e != nil {
			return ProbePage{}, e
		}
		return s.ListProbes(ctx, q)
	}))
	add(addAccess(reg, "probe_health", "Read exact configured probe health and dependency composition.", "probe and dependencies", false, func(ctx context.Context, p accessPrincipal, v accessProbeSelection) (ConfiguredProbeHealth, error) {
		if e := p.require("probe_health", v.Node, protocol.TelemetryProbePrefix+v.ID, ""); e != nil {
			return ConfiguredProbeHealth{}, e
		}
		policy, e := ParseDiscoveryPolicy(v.Query)
		if e != nil {
			return ConfiguredProbeHealth{}, e
		}
		r, e := s.ReadConfiguredProbeHealth(ctx, v.Node, v.ID, policy)
		if e != nil {
			return ConfiguredProbeHealth{}, e
		}
		return r, p.probeHealth("probe_health", r)
	}))
	add(addAccess(reg, "probe_health_set", "Read explicitly selected current probe health set and composition.", "all selected probes and dependencies", false, func(ctx context.Context, p accessPrincipal, v ProbeHealthSetQuery) (ProbeHealthSetReport, error) {
		for _, x := range v.Selections {
			if e := p.require("probe_health_set", x.Node, protocol.TelemetryProbePrefix+x.ID, ""); e != nil {
				return ProbeHealthSetReport{}, e
			}
		}
		if e := p.dependencies("probe_health_set", "", v.Dependencies); e != nil {
			return ProbeHealthSetReport{}, e
		}
		r, e := s.ReadProbeHealthSet(ctx, v)
		if e != nil {
			return ProbeHealthSetReport{}, e
		}
		return r, p.probeSet("probe_health_set", r)
	}))
	add(addAccess(reg, "diagnosis", "Read contextual Doctor evidence; every returned associated probe must be authorized.", "selected resource and discovered dependencies", false, func(ctx context.Context, p accessPrincipal, v DoctorQuery) (DoctorReport, error) {
		if e := p.require("diagnosis", v.Selection.Node, v.Selection.Resource, ""); e != nil {
			return DoctorReport{}, e
		}
		for _, x := range v.ProbeHealthSelections {
			if e := p.require("diagnosis", x.Node, protocol.TelemetryProbePrefix+x.ID, ""); e != nil {
				return DoctorReport{}, e
			}
		}
		r, e := s.readDoctor(ctx, v, func(c protocol.Command) bool {
			return p.command("diagnosis", c, false) == nil
		})
		if e != nil {
			return DoctorReport{}, e
		}
		for _, x := range r.Probes.Items {
			if e = p.probeReport("diagnosis", x); e != nil {
				return DoctorReport{}, e
			}
		}
		if r.CurrentProbeHealth != nil {
			if e = p.probeSet("diagnosis", *r.CurrentProbeHealth); e != nil {
				return DoctorReport{}, e
			}
		}
		return r, nil
	}))
	add(addAccess(reg, "frp_registration", "Read exact FRP server/client registration evidence.", "both FRP endpoints and observation", false, func(ctx context.Context, p accessPrincipal, v FRPRegistrationQuery) (FRPRegistrationReport, error) {
		for _, x := range []InspectSelection{v.Server, v.Client} {
			if e := p.require("frp_registration", x.Node, x.Resource, ""); e != nil {
				return FRPRegistrationReport{}, e
			}
		}
		if v.Observation != nil {
			if e := p.require("frp_registration", v.Observation.Node, v.Observation.Resource, ""); e != nil {
				return FRPRegistrationReport{}, e
			}
		}
		return s.ReadFRPRegistration(ctx, v)
	}))
	add(addAccess(reg, "path_runs", "Browse retained path run summaries across the Controller.", "controller aggregate", false, func(ctx context.Context, p accessPrincipal, v accessBrowse) (BrowsePage[PathRunSummary], error) {
		if e := p.require("path_runs", "*", "*", ""); e != nil {
			return BrowsePage[PathRunSummary]{}, e
		}
		return s.ListPathRuns(ctx, v.browse())
	}))
	add(addAccess(reg, "path_preview", "Prepare the selected native path run, not measured traffic.", "all participating endpoint hosts", false, func(ctx context.Context, p accessPrincipal, v protocol.PathRun) (PreparedPathRun, error) {
		if e := p.path("path_preview", "", v); e != nil {
			return PreparedPathRun{}, e
		}
		return s.PreviewPathRun(ctx, v, p.actor())
	}))
	add(addAccess(reg, "path_submit_prepared", "Admit exact prepared native path run.", "all participating endpoint hosts", true, func(ctx context.Context, p accessPrincipal, v PreparedPathRun) (accessAccepted, error) {
		if e := p.path("path_submit_prepared", "", v.Intent); e != nil {
			return accessAccepted{}, e
		}
		if e := s.SubmitPreparedPathRun(ctx, v, p.actor()); e != nil {
			return accessAccepted{}, e
		}
		return accessAdmission(v.Intent.ID), nil
	}))
	add(addAccess(reg, "path_submit", "Admit an explicitly selected directed workload; admission is not measured traffic.", "all participating endpoint hosts", true, func(ctx context.Context, p accessPrincipal, v protocol.PathRun) (accessAccepted, error) {
		if e := p.path("path_submit", "", v); e != nil {
			return accessAccepted{}, e
		}
		if e := s.EnqueuePathRun(ctx, v, p.actor()); e != nil {
			return accessAccepted{}, e
		}
		return accessAdmission(v.ID), nil
	}))
	add(addAccess(reg, "path_run", "Read exact retained path workload and observations.", "all participating endpoint hosts", false, func(ctx context.Context, p accessPrincipal, v accessID) (PathRunView, error) {
		r, e := s.PathRun(ctx, v.ID)
		if e != nil {
			return PathRunView{}, p.recordError("path_run", e)
		}
		return r, p.pathView("path_run", r)
	}))
	add(addAccess(reg, "path_cancel", "Request cancellation of an exact retained path workload.", "all participating endpoint hosts", true, func(ctx context.Context, p accessPrincipal, v accessID) (PathRunView, error) {
		r, e := s.PathRun(ctx, v.ID)
		if e != nil {
			return PathRunView{}, p.recordError("path_cancel", e)
		}
		if e = p.pathView("path_cancel", r); e != nil {
			return PathRunView{}, e
		}
		return s.CancelPathRun(ctx, v.ID)
	}))
	add(addAccess(reg, "tunnel_quality", "Read selected connection stability and compare retained directed tests.", "all selected participants and independent evidence grants", false, func(ctx context.Context, p accessPrincipal, q QualityQuery) (QualityReport, error) {
		if q.Validate() != nil {
			return QualityReport{}, accessInvalid()
		}
		return s.tunnelQuality(ctx, q, &p)
	}))
	add(addAccess(reg, "path_rank", "Compare exact selected retained path runs.", "all compared endpoint hosts", false, func(ctx context.Context, p accessPrincipal, v PathRankingQuery) (any, error) {
		ids := []string{v.ReferenceRunID}
		for _, c := range v.Candidates {
			ids = append(ids, c.RunIDs...)
		}
		// Review IDs are candidate IDs, not independent run IDs; the native
		// ranking service validates them against the same selected candidates.
		for _, id := range ids {
			r, e := s.PathRun(ctx, id)
			if e != nil {
				return nil, p.recordError("path_rank", e)
			}
			if e = p.pathView("path_rank", r); e != nil {
				return nil, e
			}
		}
		return s.RankPaths(ctx, v)
	}))
	add(addAccess(reg, "route_plan_prepare", "Prepare exact native route transition plan.", "all routes, attachments and peer hosts", true, func(ctx context.Context, p accessPrincipal, v RoutePlan) (accessAccepted, error) {
		if e := p.routePlan("route_plan_prepare", v); e != nil {
			return accessAccepted{}, e
		}
		if e := s.PrepareRoutePlan(ctx, v, p.actor()); e != nil {
			return accessAccepted{}, e
		}
		return accessAdmission(v.ID), nil
	}))
	add(addAccess(reg, "route_plan", "Read exact retained route transition plan and optional verification run.", "all routes, attachments and peer hosts", false, func(ctx context.Context, p accessPrincipal, v accessRoutePlanRead) (RoutePlanView, error) {
		r, e := s.ReadRoutePlan(ctx, v.ID, v.RunID)
		if e != nil {
			return RoutePlanView{}, p.recordError("route_plan", e)
		}
		return r, p.routeView("route_plan", r)
	}))
	add(addAccess(reg, "route_plan_submit", "Admit exact retained route transition preparation.", "all routes, attachments and peer hosts", true, func(ctx context.Context, p accessPrincipal, v RoutePlanSubmission) (accessAccepted, error) {
		r, e := s.ReadRoutePlan(ctx, v.ID, "")
		if e != nil {
			return accessAccepted{}, p.recordError("route_plan_submit", e)
		}
		if e = p.routeView("route_plan_submit", r); e != nil {
			return accessAccepted{}, e
		}
		if e = s.SubmitRoutePlan(ctx, v, p.actor()); e != nil {
			return accessAccepted{}, e
		}
		return accessAdmission(v.ID), nil
	}))
	add(addAccess(reg, "route_plan_cancel", "Request exact retained route plan cancellation.", "all routes, attachments and peer hosts", true, func(ctx context.Context, p accessPrincipal, v accessID) (RoutePlanView, error) {
		r, e := s.ReadRoutePlan(ctx, v.ID, "")
		if e != nil {
			return RoutePlanView{}, p.recordError("route_plan_cancel", e)
		}
		if e = p.routeView("route_plan_cancel", r); e != nil {
			return RoutePlanView{}, e
		}
		return s.CancelRoutePlan(ctx, v.ID, p.actor())
	}))
	add(addAccess(reg, "agent_update", "Admit selected Agent update using the existing typed update workflow.", "node", true, func(ctx context.Context, p accessPrincipal, v protocol.AgentUpdateSelection) (AgentUpdateStatus, error) {
		if e := p.require("agent_update", v.Node, "*", ""); e != nil {
			return AgentUpdateStatus{}, e
		}
		return s.EnqueueAgentUpdate(ctx, v, p.actor())
	}))
	add(addAccess(reg, "agent_update_status", "Read exact Agent update and reconnect evidence.", "node", false, func(ctx context.Context, p accessPrincipal, v accessID) (AgentUpdateStatus, error) {
		r, e := s.AgentUpdate(ctx, v.ID)
		if e != nil {
			return AgentUpdateStatus{}, p.recordError("agent_update_status", e)
		}
		if r.Request.ManagementChange != nil || r.Request.TelemetryChange != nil {
			return AgentUpdateStatus{}, diagnostic.Known("agent_update_status", "denied", ErrDenied)
		}
		return r, p.require("agent_update_status", r.Request.Node, "*", "")
	}))
	add(addAccess(reg, "storage", "Read native owned database storage observations.", "controller", false, func(ctx context.Context, p accessPrincipal, _ accessEmpty) (ControllerStorageUsage, error) {
		if e := p.require("storage", "*", "*", ""); e != nil {
			return ControllerStorageUsage{}, e
		}
		return s.InspectStorage(ctx)
	}))
	// Existing node registration/revocation are management effects, not OS
	// grants. Their native methods currently have no actor parameter; audit
	// at the attributed admission boundary.
	add(addAccess(reg, "register", "Register exact selected certificate and join digests for a node.", "node", true, func(ctx context.Context, p accessPrincipal, v protocol.NodeRegistration) (accessAccepted, error) {
		if e := p.require("register", v.Node, "*", ""); e != nil {
			return accessAccepted{}, e
		}
		if e := s.Register(ctx, v); e != nil {
			return accessAccepted{}, e
		}
		return accessAccepted{v.Node, "registered"}, nil
	}))
	add(addAccess(reg, "revoke_node", "Revoke exact node enrollment, not native resources.", "node", true, func(ctx context.Context, p accessPrincipal, v accessNode) (accessAccepted, error) {
		if e := p.require("revoke_node", v.Node, "*", ""); e != nil {
			return accessAccepted{}, e
		}
		if e := s.Revoke(ctx, v.Node); e != nil {
			return accessAccepted{}, e
		}
		return accessAccepted{v.Node, "revoked"}, nil
	}))
	// Global read-only aggregate operations require the complete scope
	// they actually traverse. More precise selected operations above do
	// not require a whole-controller grant.
	add(addAccess(reg, "incidents", "Read retained incident domains across the Controller.", "controller aggregate", false, func(ctx context.Context, p accessPrincipal, q accessQuery) (any, error) {
		if e := p.require("incidents", "*", "*", ""); e != nil {
			return nil, e
		}
		v, e := ParseIncidentBrowseQuery(q.Query)
		if e != nil {
			return nil, e
		}
		return s.ListIncidentDomains(ctx, v)
	}))
	add(addAccess(reg, "incident_transitions", "Read the exact incident timeline and sampled evidence.", "controller aggregate", false, func(ctx context.Context, p accessPrincipal, q accessQuery) (any, error) {
		if e := p.require("incident_transitions", "*", "*", ""); e != nil {
			return nil, e
		}
		v, e := ParseIncidentTimelineQuery(q.Query)
		if e != nil {
			return nil, e
		}
		return s.ReadIncidentTimeline(ctx, v)
	}))
	add(addAccess(reg, "alert_deliveries", "Read retained notification delivery metadata.", "controller aggregate", false, func(ctx context.Context, p accessPrincipal, q accessQuery) (any, error) {
		if e := p.require("alert_deliveries", "*", "*", ""); e != nil {
			return nil, e
		}
		v, e := ParseAlertBrowseQuery(q.Query)
		if e != nil {
			return nil, e
		}
		return s.ListAlertDeliveries(ctx, v)
	}))
	if op, ok := reg["operation_preview"]; ok {
		// Preview replaces the transport envelope with current native
		// identity; only the caller-selected operation is required.
		op.InputSchema.Required = slices.DeleteFunc(op.InputSchema.Required, func(k string) bool {
			return slices.Contains([]string{"version", "epoch", "fence", "actor"}, k)
		})
	}
	add(s.registerAccessCreation(reg))
	add(s.registerAccessRecovery(reg, source))
	return reg, errors.Join(errs...)
}

// Batch calls compose existing grants. They cannot widen a grant or
// require a separate privilege to perform the same reviewed operations.
func accessGrantOperation(name string) string {
	switch name {
	case "creation_batch_preview":
		return "creation_pair_preview"
	case "creation_batch_confirm":
		return "creation_confirm"
	}
	return name
}

// AccessOperationNames returns grant names from the shared HTTP/MCP catalog.
// Owner interfaces use it for suggestions, not a second allowlist.
func (s *Store) AccessOperationNames() ([]string, error) {
	reg, err := s.accessOperations(nil)
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(reg))
	for name := range reg {
		if accessGrantOperation(name) == name {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	return names, nil
}
