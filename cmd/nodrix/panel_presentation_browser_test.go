package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/artifact"
	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
)

var panelPresentationCases = []string{"login", "overview", "overview_empty", "nodes", "node", "node_detail_error", "node_management", "node_management_review", "node_management_pending", "node_management_unavailable", "node_management_address_review", "capabilities", "register", "connectivity", "monitoring", "monitoring_fleet", "human_monitoring_fleet", "monitoring_runtime", "human_monitoring_runtime", "monitoring_retention", "monitoring_collection", "monitoring_collection_review", "monitoring_collection_pending", "monitoring_collection_unavailable", "monitoring_rates", "human_monitoring_rates", "monitoring_link_rates", "monitoring_engines", "monitoring_quality", "monitoring_incidents", "monitoring_incident_timeline", "monitoring_connections", "monitoring_services", "monitoring_paths", "monitoring_connection_detail", "monitoring_service_detail", "monitoring_path_detail", "reachability", "probe_detail", "diagnosis", "operations", "operations_empty", "job", "operation_new", "operation_stl", "operation_backhaul", "operation_frp", "operation_route", "operation_tuning", "path_runs", "path_new", "path_detail", "services", "service_edit", "connections", "connection_new", "connection_review", "connection_detail", "human_connection_detail", "connection_detail_error", "connection_retirement_review", "connection_retirement_clean", "connection_retirement_done", "connection_delete_review", "connection_delete_retry_review", "connection_delete_pending", "connection_delete_done", "connection_wireguard", "connection_frp", "backups", "backup", "schedules", "restore", "import", "plan", "storage", "storage_empty", "storage_zero", "storage_comparison", "settings", "settings_updates", "settings_alerts", "settings_management", "settings_access", "human_connection_new", "human_nodes", "human_node", "human_node_limited", "human_resources", "human_jobs", "human_job", "human_settings", "owner_users", "probe_definitions", "probe_definition", "probe_definition_form", "frp_registration", "node_add", "onboarding_new", "onboarding_previewed", "onboarding_prepared", "onboarding_submitted", "onboarding_native_verified", "onboarding_observation_unconfirmed", "onboarding_create", "onboarding_external", "onboarding_identity_preparing", "onboarding_identity_requested", "onboarding_identity_finalizing", "onboarding_identity_finalized"}

// Synthetic component states for bilingual responsive rendering only.
func monitoringRuntimePresentationFixture(sel controller.InspectSelection, at time.Time) *controller.RuntimeSelection {
	return &controller.RuntimeSelection{
		Expectation:       evidence.RuntimeExpectation{Node: sel.Node, Epoch: sel.Epoch, Resource: sel.Resource, Fence: sel.Fence, SpecSHA256: protocol.Digest([]byte("fixture-revision"))},
		RetainedSelection: controller.RetainedSelection{SnapshotAt: at, State: "unique_retained", Reason: "serial_acquisition_order"},
		Candidate: &controller.RuntimeObservationHealth{
			SourceObservationAssessment: controller.SourceObservationAssessment{Reference: controller.CounterObservationRef{ReceivedAt: at}, Source: evidence.SourceFreshness{State: "recent"}, Receipt: evidence.ReceiptFreshness{State: "recent", ReceivedAt: at}},
			Local: evidence.LocalRuntimeAssessment{State: "unknown", Reason: "local_readiness_unverified", Components: []evidence.RuntimeComponent{
				{Name: "interface_presence", Observed: "verified", State: "satisfied", Reason: "local_requirement_observed"},
				{Name: "interface_admin", Observed: "up", State: "satisfied", Reason: "local_requirement_observed"},
				{Name: "interface_oper", Observed: "UNKNOWN", State: "unknown", Reason: "local_component_unverified"},
			}},
		},
	}
}

func panelPresentationFixture(lang, page string) panelPage {
	v := operationalTemplateFixture(lang, page)
	v.Owner = "fixture-owner"
	v.Ops.Form["id"], v.Ops.Form["instance"] = "fixture-probe", "fixture-probe"
	switch page {
	case "inventory_paths", "inventory_discovery", "inventory_endpoints":
		source := map[string]string{"inventory_paths": "nodes", "inventory_discovery": "connectivity", "inventory_endpoints": "services"}[page]
		v = panelPresentationFixture(lang, source)
		v.Inventory = &panelInventory{Step: 10, Page: 1, View: strings.TrimPrefix(page, "inventory_")}
		if page == "inventory_endpoints" {
			v.Ops.Services = []controller.ServiceSummary{{ID: "example", Name: "Web", CanDetail: true, Detail: &controller.ServiceSummaryDetail{Endpoints: []controller.ServiceEndpoint{{ID: "ingress", Role: "ingress", Address: "[2001:db8::1]", Port: 443, Protocol: "tcp"}, {ID: "dest", Role: "destination", Address: "192.0.2.2", Port: 443, Protocol: "tcp"}}}}}
		}
	case "inventory_history":
		v = panelPresentationFixture(lang, "node_add")
		v.Page = "onboarding_catalog"
		v.Onboarding = &panelOnboardingView{History: []enrollmentHistoryItem{{independentSelectionLink: independentSelectionLink{ID: "sample", Mode: "ssh", Expiry: "never", Node: "fixture-node", Version: "v0.1.4"}, State: "nx_enrollment_unclaimed", NodeLabel: protocol.NodeInventory{Node: "fixture-node"}}}}
	case "account_inventory":
		v = panelPresentationFixture(lang, "owner_users")
		v.HumanView.Accounts = []controller.HumanAccount{*v.HumanView.Selected, {ID: "fixture-disabled"}}
		v.HumanView.Selected = nil
	case "native_actions":
		v.Page = "operation_new"
		v.Ops.Prepared = nil
		v.Ops.Engine = ""
		v.Ops.MonitoringInstances = panelPresentationFixture(lang, "monitoring_engines").Ops.MonitoringInstances
		v.Ops.AsOf = v.Ops.MonitoringInstances.AsOf
	case "operations_follow":
		v = panelPresentationFixture(lang, "operations")
		v.Ops.Query.State = "follow_up"
		v.Ops.Jobs = []controller.OperationSummary{{ID: "fixture-uncertain", Node: "fixture-peer", Resource: "address:three", State: "uncertain", CreatedAt: v.Ops.AsOf}, {ID: "fixture-waiting", Node: "fixture-node", Resource: "address:two", State: "queued", CreatedAt: v.Ops.AsOf}}
	case "backup_destinations":
		v = panelPresentationFixture(lang, "schedules")
		v.Schedules = []panelScheduleView{{ID: "nightly", Catalog: "/catalog-a"}}
		v.Destinations = []panelDestinationView{{ID: "channel-a", Schedule: "nightly", Chat: "fixture"}}
		v.PolicyAttempt = &panelPolicyAttempt{Section: "backup_deliveries", ID: "channel-a"}
	case "report_collection", "report_traffic", "report_observers", "report_targets", "report_schedules", "report_stability", "report_comparison", "report_measurements":
		return monitorViewFixture(lang, strings.TrimPrefix(page, "report_"))
	case "onboarding_command_form":
		v = onboardingIdentityTemplateFixture(lang, "create")
		v.Page = "onboarding_command"
		v.Onboarding.Independent = &panelIndependentView{Mode: "command", ID: "fixture-install", Node: "fixture-node", Profile: v.Onboarding.Profiles[0].Selection}
	case "connections_populated":
		v.Page = "connections"
		v.Ops.Connections = []controller.ConnectionSummary{{ID: "fixture-connection", Kind: "group", Name: "Fixture connection", Nodes: []string{"fixture-node", "fixture-peer"}, Engines: []string{"stl", "backhaul"}, Members: 2}}
		v.Inventory = &panelInventory{Step: 10, Page: 1}
		v.Ops.ReadComplete = true
		v.Ops.Connections = v.tunnelInventoryWindow(v.Ops.Connections, "")
	case "path_runs_populated":
		v.Page = "path_runs"
		v.Ops.PathRuns = []controller.PathRunSummary{{ID: "fixture-path", PlanID: "fixture-plan", Revision: 1, CreatedAt: v.Ops.Overview.AsOf, Sender: "fixture-node", Receiver: "fixture-peer", Children: 2}}
	case "path_detail_retained":
		v.Page = "path_detail"
		v.Ops.PathRun = &controller.PathRunView{Intent: protocol.PathRun{ID: "fixture-path", PlanID: "fixture-plan", Revision: 1}, State: "unknown",
			Directions: []controller.PathDirectionResult{{Direction: "a_to_b", State: "unknown", Reason: "unmeasured"}}}
	case "diagnosis_selected":
		v.Page = "diagnosis"
		v.Ops.Form["node"], v.Ops.Form["resource"] = "fixture-node", "backhaul:one"
		setDoctorReport(v.Ops, controller.DoctorReport{
			Selection:  controller.InspectSelection{Node: "fixture-node", Resource: "backhaul:one", OperationID: "fixture-op", Source: "central"},
			Present:    true,
			Management: evidence.ManagementHealth{State: "unknown"},
			LocalState: "local_not_ready",
			Findings: []controller.DoctorStep{
				{Code: "doctor_contact_unqualified", NextCheck: "check_management_separately"},
				{Code: "doctor_local_fault", NextCheck: "inspect_failed_native_component"},
				{Code: "doctor_verification_required", NextCheck: "verify_service_after_change"},
			},
		})
	case "settings_updates":
		v.Ops.ReadComplete, v.Ops.Updates, v.Ops.Node = true, &panelUpdates{Guided: guidedPresentationFixture(2, "")}, nil
		v.Ops.AsOf, v.Ops.Nodes = inventoryPresentationFixture()
	case "settings_alerts":
		v.Ops = nil
		v.ConfigWritable = true
		v.DailyAlerts = &dailyAlertView{Policies: []probeHealthScheduleConfig{{Policy: controller.ProbeHealthPolicy{ID: "check", Revision: "current"}}}, Checks: []dailyAlertCheck{{Label: "web", Selection: "fixture", Scheduled: true}}}
	case "settings_management":
		v.Ops.AsOf, v.Ops.Nodes = inventoryPresentationFixture()
	case "overview":
		v.Ops.MonitoringRates = monitoringRatesPresentationFixture(true)
		v.Ops.OverviewLink = "fixture-node/" + v.Ops.MonitoringRates.Resource
		v.Ops.Query.Node = "fixture-node"
		at, nodes := inventoryPresentationFixture()
		v.Ops.MonitoringOverview = &controller.MonitoringOverview{
			OperationalOverview: *v.Ops.Overview,
			NodeRates: map[string]*controller.NodeIntervalRates{"fixture-node": {History: map[int64]controller.OverviewMinute{
				v.Ops.Overview.AsOf.Unix() / 60: {At: v.Ops.Overview.AsOf, Down: 1024, Up: 512},
			}}},
			Connections:         []controller.OperationalCount{{State: "group", Count: 1}, {State: "workflow", Count: 1}},
			ConnectionLifecycle: []controller.OperationalCount{{State: "running", Count: 1}, {State: "unknown", Count: 1}},
			ConnectionPreview:   []controller.OverviewConnectionTile{{Kind: "group", ID: "fixture", Name: "Group", State: "running", Delivery: "issue", Samples: []controller.DeliverySamples{{Check: controller.ConnectionCheck{ID: "web"}, Outcomes: []string{"response_observed", "response_issue_observed"}, Successful: 1}}}, {Kind: "workflow", ID: "draft", Name: "Workflow", State: "unknown", Delivery: "unmeasured"}},
			Services:            []controller.OperationalCount{{State: "active", Count: 2}, {State: "retired", Count: 1}},
			ServicePreview:      []controller.ServiceSummary{{ID: "svc-1", Name: "Fixture HTTPS", Revision: 2, Endpoints: 2, Bindings: 1}, {ID: "svc-2", Name: "Fixture DNS", Revision: 3, Endpoints: 1, Bindings: 1}, {ID: "svc-3", Name: "Retired", Revision: 4, Retired: true}},
			Contacts:            []controller.OperationalCount{{State: "recent", Count: 3}, {State: "unknown", Count: 1}, {State: "stale", Count: 2}},
			IncidentDomains:     2,
			Instances:           []controller.MonitoringInstanceCount{{Engine: "stl", Present: 2, Unqualified: 1}},
			Fleet:               controller.MonitoringFleetPage{Nodes: controller.BrowsePage[protocol.NodeInventory]{Items: nodes, Epoch: "fixture-epoch", AsOf: at}, Resources: map[string]*controller.NodeFleetResources{"fixture-node": nodeFleetPresentationFixture(false, true).Nodes["fixture-node"].Resources}},
		}
		v.Ops.MonitoringOverview.Fleet.Resources["fixture-node"].Source = &evidence.SourceFreshness{State: "recent"}
		v.Ops.MonitoringOverview.Fleet.Resources["fixture-node"].Capacity.Filesystems[0] = "/"
		v.Ops.MonitoringOverview.Fleet.Summary = controller.MonitoringFleetSummary{MonitoringFleetCoverage: controller.MonitoringFleetCoverage{Total: 6, Recent: 1, Unqualified: 5}, Preview: nodes}
		v.Ops.Automatic = automaticFixture(at)
	case "overview_empty":
		v.Ops.Automatic = automaticSummary(controller.AutomaticOverview{Policy: controller.AutomaticPolicy{IntervalSeconds: 300}})
		v.Page = "overview"
		v.Ops.Overview.Nodes, v.Ops.Overview.Resources, v.Ops.Overview.Jobs = nil, nil, nil
		v.Ops.Jobs = nil
		v.Ops.MonitoringOverview = &controller.MonitoringOverview{OperationalOverview: *v.Ops.Overview}
	case "operations":
		v.Ops.AsOf = v.Ops.Overview.AsOf
		v.Ops.Jobs = append(v.Ops.Jobs, controller.OperationSummary{ID: "fixture-verified", Node: "fixture-node", Resource: "address:two", State: "verified", CreatedAt: v.Ops.AsOf}, controller.OperationSummary{ID: "fixture-uncertain", Node: "fixture-peer", Resource: "address:three", State: "uncertain", CreatedAt: v.Ops.AsOf})
	case "operations_empty":
		v.Page = "operations"
		v.Ops.Jobs = nil
	case "monitoring_engines":
		v.Page = "monitoring"
		v.Ops.MonitoringCatalog = &panelMonitoringCatalog{View: "engines", CanList: true}
		at := v.Ops.Overview.AsOf
		sel := controller.InspectSelection{Node: "fixture-node", Resource: "stl:lnk_11111111111111111111111111111111", OperationID: "fixture-ensure", Source: "central", Epoch: "fixture-epoch", WriterGeneration: "fixture-writer", Fence: 1}
		v.Ops.MonitoringInstances = &controller.MonitoringInstancePage{BrowsePage: controller.BrowsePage[controller.MonitoringInstance]{AsOf: at, Items: []controller.MonitoringInstance{
			{Node: sel.Node, Resource: sel.Resource, Fence: 1, RecordState: "retained_match", LocalState: "unknown", LocalReason: "local_readiness_unverified", Selection: &sel, Runtime: monitoringRuntimePresentationFixture(sel, at), CanDiagnose: true, CanHistory: true, CanPaths: true},
			{Node: "fixture-peer", Resource: "backhaul:fixture", RecordState: "unobserved", LocalState: "unknown", LocalReason: "unobserved"},
			{Node: "fixture-peer", Resource: "frp:fixture", RecordState: "retained_match", LocalState: "not_read"},
		}}}
	case "monitoring_quality":
		v.Page = "monitoring"
		v.Ops.MonitoringCatalog = &panelMonitoringCatalog{View: "quality"}
		v.Ops.Quality = qualityFixture()
	case "monitoring_incidents", "monitoring_incident_timeline":
		v.Page = "monitoring"
		v.Ops.MonitoringCatalog = &panelMonitoringCatalog{View: "incidents", CanList: true}
		at := v.Ops.Overview.AsOf
		d := controller.IncidentDomainReport{PolicyID: "fixture-policy", Revision: "r1", DomainKey: protocol.Digest([]byte("domain")), Fingerprint: protocol.Digest([]byte("policy")), EvidenceMode: "historical", Checkpoint: controller.IncidentCheckpoint{ActiveID: "fixture-incident", ActiveState: "open", EventSequence: 1}}
		d.Definition.Node, d.Definition.Resource, d.Definition.Epoch = "fixture-node", "stl:lnk_11111111111111111111111111111111", "fixture-epoch"
		x := &panelIncidentRead{}
		v.Ops.MonitoringIncidents = x
		if page == "monitoring_incidents" {
			x.Domains = &controller.BrowsePage[controller.IncidentDomainReport]{AsOf: at, Items: []controller.IncidentDomainReport{d}}
		} else {
			x.Timeline = &controller.IncidentTimeline{AsOf: at, Domain: d, Events: []controller.IncidentTimelineEvent{{Sequence: 1, Event: controller.IncidentTransition{IncidentID: "fixture-incident", State: "open", Reason: "condition_confirmed", EvidenceMode: "historical", SnapshotAt: at}}}}
		}
	case "monitoring_connections", "monitoring_services", "monitoring_paths", "monitoring_connection_detail", "monitoring_service_detail", "monitoring_path_detail":
		v.Page = "monitoring"
		c := &panelMonitoringCatalog{CanList: true}
		v.Ops.MonitoringCatalog = c
		v.Ops.Service = nil // Only service detail owns a selected service.
		switch page {
		case "monitoring_connections":
			c.View = "connections"
			v.Ops.Connections = []controller.ConnectionSummary{{ID: "fixture-connection", Kind: "group", Name: "Fixture connection", Nodes: []string{"fixture-node", "fixture-peer"}, Engines: []string{"stl"}, Members: 2}}
		case "monitoring_services":
			c.View = "services"
		case "monitoring_paths":
			c.View = "paths"
			c.Dependency = &protocol.ProbeDependency{Node: "fixture-node", Epoch: "fixture-epoch", Resource: "stl:lnk_11111111111111111111111111111111", Fence: 1, SpecSHA256: protocol.Digest([]byte("fixture-revision"))}
			raw, _ := json.Marshal(c.Dependency)
			v.Ops.Query.Dependency = string(raw)
			v.Ops.PathRuns = []controller.PathRunSummary{{ID: "fixture-path", PlanID: "fixture-plan", Revision: 1, CreatedAt: v.Ops.Overview.AsOf, Sender: "fixture-node", Receiver: "fixture-peer", Children: 2}}
		case "monitoring_connection_detail":
			c.View, c.Kind, c.ID = "connections", "group", "fixture-connection"
			d := panelPresentationFixture(lang, "connection_detail")
			v.Ops.Connection = d.Ops.Connection
			member := &v.Ops.Connection.Evidence.Members[0]
			member.RuntimeState, member.RuntimeReason = "unknown", "local_readiness_unverified"
			member.Runtime = monitoringRuntimePresentationFixture(member.Current.Selection, v.Ops.Connection.Evidence.AsOf)
			member.Runtime.Candidate.Local.Components = []evidence.RuntimeComponent{{Name: "configuration", Observed: "verified", State: "satisfied", Reason: "local_requirement_observed"}, {Name: "unit_active", Observed: "active", State: "satisfied", Reason: "local_requirement_observed"}, {Name: "process", State: "unknown", Reason: "local_component_unverified"}}
		case "monitoring_service_detail":
			c.View, c.ID = "services", "svc"
			at := v.Ops.Overview.AsOf
			sel := controller.InspectSelection{Node: "fixture-node", Resource: "stl:lnk_11111111111111111111111111111111", OperationID: "fixture-ensure", Source: "central", Epoch: "fixture-epoch", WriterGeneration: "fixture-writer", Fence: 1}
			runtime := monitoringRuntimePresentationFixture(sel, at)
			binding := controller.ServiceBinding{ServiceBindingSelection: controller.ServiceBindingSelection{Selection: sel, Endpoints: []string{"fixture-entry"}}, RecordedFence: sel.Fence, SpecSHA256: runtime.Expectation.SpecSHA256, Present: true}
			v.Ops.Service = &controller.ServiceView{AsOf: at, Record: controller.ServiceRecord{ID: "svc", Revision: 1, ServiceDocument: controller.ServiceDocument{Name: "Fixture service", Endpoints: []controller.ServiceEndpoint{{ID: "fixture-entry", Address: "192.0.2.1", Protocol: "tcp", Port: 443}}, Bindings: []controller.ServiceBinding{binding}, Paths: []controller.ServicePathEvidence{{RunID: "fixture-path", PlanID: "fixture-plan", Revision: 1}}}}, CurrentRevision: 1, Bindings: []controller.ServiceBindingState{{Node: sel.Node, Resource: sel.Resource, State: "retained_match", Runtime: runtime, RuntimeState: "unknown", RuntimeReason: "local_readiness_unverified"}}}
		case "monitoring_path_detail":
			c.View, c.ID = "paths", "fixture-path"
			d := panelPresentationFixture(lang, "path_detail_retained")
			v.Ops.PathRun = d.Ops.PathRun
			v.Ops.Query.Source = "fixture-node"
			c.Dependency = &protocol.ProbeDependency{Node: "fixture-node", Epoch: "fixture-epoch", Resource: "stl:lnk_11111111111111111111111111111111", Fence: 1, SpecSHA256: protocol.Digest([]byte("fixture-revision"))}
			raw, _ := json.Marshal(c.Dependency)
			v.Ops.Query.Dependency = string(raw)
			c.PathMatches = []string{"a_to_b"}
		}
	case "monitoring_collection", "monitoring_collection_review", "monitoring_collection_pending", "monitoring_collection_unavailable":
		v.Page = "monitoring_collection"
		at, nodes := inventoryPresentationFixture()
		n := nodes[0]
		r := monitoringTelemetryFixture()
		prior := protocol.TelemetryConfiguration{Node: n.Node, Epoch: "fixture-epoch", BaseSHA256: protocol.Digest([]byte("base"))}
		desired := prior.Clone()
		enable := true
		desired.Override = &protocol.TelemetryOverride{Enabled: true, SampleDelay: "5s", SampleTimeout: "3s", BufferBytes: 1048576, NodeResources: &enable}
		r.Selection = &prior
		n.LastRuntime.Telemetry = &r
		n.LastRuntime.TelemetryChanges = true
		if page == "monitoring_collection_unavailable" {
			n.LastRuntime.Telemetry.Selection = nil
		}
		identity := n.LastRuntime.Identity
		sel := protocol.AgentUpdateSelection{ID: "fixture-collection-change", Node: n.Node, OS: identity.OS, Arch: identity.Arch, Artifact: identity.Artifact, TelemetryChange: &protocol.TelemetryConfigurationChange{Previous: prior, Desired: desired}}
		var op *controller.AgentUpdateStatus
		if page == "monitoring_collection_pending" {
			op = &controller.AgentUpdateStatus{Request: protocol.AgentUpdateRequest{AgentUpdateSelection: sel, Epoch: prior.Epoch, Version: protocol.Version, WriterGeneration: n.WriterGeneration, Actor: "fixture"}, State: "queued", CreatedAt: at}
		}
		d := telemetryConfigurationView(controller.MonitoringNodeSnapshot{Node: n, Epoch: prior.Epoch, AsOf: at}, op)
		if page == "monitoring_collection_review" {
			d.Review = &sel
			raw, _ := json.Marshal(sel)
			d.Raw = string(raw)
			d.Signature = "fixture-signed-review"
		}
		v.Ops.TelemetryConfiguration = d
	case "monitoring_retention":
		v.Ops = nil
		v.TelemetryRetention = &panelTelemetryRetentionView{State: "configured", MaxAge: "720h0m0s", SweepInterval: "1h0m0s", BatchRows: "1000", BatchTimeout: "5s"}
		v.Revision = "fixture-config-revision"
		v.ConfigWritable = true
	case "monitoring_runtime", "human_monitoring_runtime":
		v.Page, v.Human = "monitoring", page == "human_monitoring_runtime"
		at, nodes := inventoryPresentationFixture()
		r := monitoringTelemetryFixture()
		nodes[0].LastRuntime.Telemetry = &r
		v.Ops.MonitoringNode = &controller.MonitoringNodeSnapshot{Node: nodes[0], Epoch: "fixture-epoch", AsOf: at}
		v.Ops.Capacity, v.Ops.History = nil, nil
		for i := 0; i < 5; i++ {
			received := at.Add(time.Duration(i-5) * time.Minute)
			used := evidence.CapacityUsage{State: "observed", UsedFraction: opsPtr(0.25 + float64(i)/100)}
			v.Ops.Capacity = append(v.Ops.Capacity, controller.CapacityObservation{
				ObservedAt: received.Add(-time.Second), ReceivedAt: received, Filesystems: []string{"/"},
				Capacity: evidence.NodeCapacitySnapshot{MemoryUnavailable: used, SwapUsed: evidence.CapacityUsage{State: "not_applicable", Reason: "zero_capacity"}, Filesystems: []evidence.NodeFilesystemUsage{{Used: used}}}})
			v.Ops.History = append(v.Ops.History, controller.TelemetryHistoryRow{ObservedAt: received.Add(-time.Second), ReceivedAt: received, Resource: "node:resources", Payload: []byte(`{"fixture":true}`)})
		}
		v.Ops.Query.Node = nodes[0].Node
		if v.Human {
			v.HumanView = &panelHumanView{CanMonitoring: true, Selected: &controller.HumanAccount{ID: "fixture", Enabled: true}}
			v.Ops.Monitoring = &humanMonitoringReads{}
		} else {
			v.Ops.Node = &nodes[0]
			v.Ops.ReadComplete = true
		}
	case "monitoring_rates", "human_monitoring_rates", "monitoring_link_rates":
		v.Page, v.Human = "monitoring", page == "human_monitoring_rates"
		if v.Human {
			v.HumanView = &panelHumanView{CanMonitoring: true, Selected: &controller.HumanAccount{ID: "fixture", Enabled: true}}
			v.Ops.Monitoring = &humanMonitoringReads{}
		}
		v.Ops.Query.Node = "fixture-node"
		v.Ops.MonitoringRatesEnabled = true
		v.Ops.MonitoringRates = monitoringRatesPresentationFixture(page == "monitoring_link_rates")
		v.Ops.Resource = v.Ops.MonitoringRates.Resource
		v.Ops.History = v.Ops.MonitoringRates.Page.Observations
	case "monitoring_fleet", "human_monitoring_fleet":
		v.Page, v.Human = "monitoring", page == "human_monitoring_fleet"
		at, nodes := inventoryPresentationFixture()
		r := monitoringTelemetryFixture()
		nodes[0].LastRuntime.Telemetry = &r
		disabled := loadedTelemetryRuntime(nil, nil)
		nodes[1].LastRuntime = &protocol.AgentRuntimeObservation{AgentRuntimeReport: protocol.AgentRuntimeReport{Telemetry: &disabled}, ReceivedAt: *nodes[1].LastSeen, WriterGeneration: nodes[1].WriterGeneration}
		v.Ops.Node, v.Ops.ReadComplete = nil, false
		v.Ops.AsOf = at
		v.Ops.MonitoringFleet = &controller.MonitoringFleetPage{Nodes: controller.BrowsePage[protocol.NodeInventory]{Items: nodes, Epoch: "fixture-epoch", AsOf: at}, Resources: map[string]*controller.NodeFleetResources{"fixture-node": nodeFleetPresentationFixture(v.Human, true).Nodes["fixture-node"].Resources, "fixture-stale": {NodeFleetObservation: controller.NodeFleetObservation{Selection: controller.RetainedSelection{State: "partial_retained"}}, CapacityAllowed: true}}, Links: map[string]*controller.MonitoringFleetLink{"fixture-node": {}, "fixture-stale": {Resource: protocol.TelemetryNodeResource}}}
		v.Ops.Next = "?cursor=fixture-next"
		if v.Human {
			v.HumanView = &panelHumanView{CanMonitoring: true, CanNodes: true, Selected: &controller.HumanAccount{ID: "fixture", Enabled: true}}
		} else {
			v.Ops.MonitoringFleet.Resources["fixture-unknown"] = &controller.NodeFleetResources{NodeFleetObservation: controller.NodeFleetObservation{Selection: controller.RetainedSelection{State: "no_retained"}}, CapacityAllowed: true}
			v.Ops.MonitoringFleet.Links["fixture-unknown"] = &controller.MonitoringFleetLink{}
		}
		v.Ops.MonitoringFleet.Summary.MonitoringFleetCoverage = controller.MonitoringFleetCoverage{Total: 5, Recent: 1, Unqualified: 4}
		if v.Human {
			v.Ops.MonitoringFleet.Summary.Unqualified = 2
			v.Ops.MonitoringFleet.Summary.OutsideScope = 2
		}
	case "nodes", "node", "node_detail_error":
		v.Ops.AsOf, v.Ops.Nodes = inventoryPresentationFixture()
		v.Ops.Epoch = "fixture-epoch"
		v.Ops.Node = &v.Ops.Nodes[0]
		v.Ops.NodeMetadata = metadataDraft(*v.Ops.Node)
		v.NodeFleet = nodeFleetPresentationFixture(false, page != "nodes")
		if page == "nodes" {
			v.Ops.Automatic = automaticFixture(v.Ops.AsOf)
			v.NodeSummary = &controller.NodeSummary{AsOf: v.Ops.AsOf, Nodes: 4, Recent: 1, Stale: 1, Unknown: 2}
			v.Inventory = &panelInventory{Step: 10, Page: 1}
			v.Ops.ReadComplete = true
			v.summarizeNodes(v.Ops.Nodes)
			v.Ops.Nodes = v.nodeInventoryWindow(v.Ops.Nodes)
		}
		if page == "node_detail_error" {
			v.Page = "node"
			v.Error = "fixture metadata failure"
		}
	case "node_management", "node_management_review", "node_management_pending", "node_management_unavailable", "node_management_address_review":
		v.Page = "node_management"
		n := v.Ops.Node
		n.WriterGeneration, n.ControllerWriterGeneration = "fixture-writer", "fixture-writer"
		paths := protocol.ManagementPathSelection{Node: n.Node, Epoch: "fixture-epoch", ControllerURL: "https://controller.example.invalid:7443", Primary: "192.0.2.18:7443", Alternates: []string{"[2001:db8::20]:17443"}}
		identity := protocol.AgentRuntimeIdentity{Artifact: artifact.Identity{Bytes: 123456, SHA256: protocol.Digest([]byte("fixture-candidate"))}, OS: "linux", Arch: "amd64", PID: 123, BootID: "fixture-boot", StartTicks: "123456"}
		if page != "node_management_unavailable" {
			observed := time.Now().UTC()
			n.LastSeen = &observed
			n.LastRuntime = &protocol.AgentRuntimeObservation{AgentRuntimeReport: protocol.AgentRuntimeReport{Identity: identity, ManagementPaths: &paths, ManagementPath: 1, ManagementChanges: true}, ReceivedAt: observed, WriterGeneration: n.WriterGeneration}
		}
		desired := paths
		desired.Primary = "relay.example.invalid:7443"
		sel := protocol.AgentUpdateSelection{ID: "fixture-route-change", Node: n.Node, OS: identity.OS, Arch: identity.Arch, Artifact: identity.Artifact, ManagementChange: &protocol.ManagementPathChange{Previous: paths, Desired: desired}}
		var op *controller.AgentUpdateStatus
		if page == "node_management_pending" {
			op = &controller.AgentUpdateStatus{Request: protocol.AgentUpdateRequest{AgentUpdateSelection: sel, Epoch: paths.Epoch, Version: protocol.Version, WriterGeneration: n.WriterGeneration, Actor: "fixture"}, State: "queued", CreatedAt: time.Now().UTC()}
		}
		view := managementPathsView(*n, op)
		if page == "node_management_review" {
			view.Review = &sel
			raw, _ := json.Marshal(sel)
			view.Raw = string(raw)
			view.Signature = "fixture-signed-review"
		}
		if page == "node_management_address_review" {
			view.Address, view.Replacement = "192.0.2.18", "192.0.2.19"
			view.AddressReview = &controller.AddressReviewPage{Node: n.Node, Address: view.Address, Replacement: view.Replacement, AsOf: time.Now().UTC(), Scope: "retained_literal_references", Items: []controller.AddressReferenceRecord{
				{Kind: "native", Node: n.Node, Object: "frp:fixture-native-instance", Record: "fixture-exact-operation", State: "central", References: []controller.AddressReference{{Field: "frp.server.control", Role: "bind", Match: "current"}}},
				{Kind: "operation", Node: "fixture-peer", Object: "frp:fixture-peer-instance", Record: "fixture-uncertain-operation", State: "uncertain", References: []controller.AddressReference{{Field: "resource.frp.client.server", Role: "dial", Match: "current"}, {Field: "target.frp.client.server", Role: "dial", Match: "replacement"}}},
			}}
			view.AddressNext = managementPathsURL(n.Node, "") + "?address=192.0.2.18&replacement=192.0.2.19&address_cursor=fixture#address-review"
		}
		v.Ops.ManagementPaths = view
	case "login":
		v.CSRF = ""
		v.Ops = nil
	case "backups", "backup", "schedules", "restore", "import", "plan", "storage", "storage_empty", "storage_zero", "storage_comparison", "settings":
		v = panelReviewFixture(lang, page)
		v.Ops = nil
		v.ConfigWritable = true
		v.CatalogObserved = true
		v.Catalog = "fixture"
		v.Overview.Catalog.Entries = []controller.BackupEntry{{ID: strings.Repeat("b", 32), State: controller.BackupFailed, ArtifactState: controller.BackupArtifactMissing}}
		switch page {
		case "settings":
			v.Daily = &dailySettings{Alerts: "daily_alerts_off", Machine: panelMachineStatus{State: "daily_listener_unknown"}}
		case "storage_empty":
			v.Page = "storage"
			v.DatabaseStorage = &controller.ControllerStorageUsage{Categories: []controller.ControllerStorageCategory{{Category: "operational_data", UnobservedRelations: 1}}}
			v.BackupStorage = &controller.BackupStorageUsage{Partial: true, Categories: []controller.BackupStorageCategory{{Kind: "archives"}}}
		case "storage_zero":
			v.Page = "storage"
			v.DatabaseStorage = &controller.ControllerStorageUsage{DatabaseBytes: new(int64), Categories: []controller.ControllerStorageCategory{
				{Category: "operational_data", ObservedRelations: 1},
				{Category: "telemetry_history", UnobservedRelations: 1},
			}}
			v.BackupStorage = &controller.BackupStorageUsage{Categories: []controller.BackupStorageCategory{
				{Kind: "archives", ObservedFiles: 1},
				{Kind: "records"},
			}}
		case "storage", "storage_comparison":
			v.Page = "storage"
			n := int64(9172659)
			v.DatabaseStorage = &controller.ControllerStorageUsage{DatabaseBytes: &n,
				FinishedAt: time.Now().UTC(), Categories: []controller.ControllerStorageCategory{
					{Category: "operational_data", ObservedBytes: 9172659, ObservedRelations: 3},
					{Category: "telemetry_history", UnobservedRelations: 2},
				}}
			v.BackupStorage = &controller.BackupStorageUsage{FinishedAt: time.Now().UTC(), Partial: true, Categories: []controller.BackupStorageCategory{
				{Kind: "archives", ObservedFiles: 2, ApparentBytes: 3000000, AllocatedBytes: 4000000},
				{Kind: "ambiguous", ObservedFiles: 1},
				{Kind: "staging"},
			}}
			if page == "storage_comparison" {
				n = 14000000
				v.DatabaseStorage.Categories[0].ObservedBytes = 10000000
				v.DatabaseStorage.Categories[1].ObservedBytes = 2500000
				v.DatabaseStorage.Categories[1].ObservedRelations = 1 // partial observed subtotal
				v.BackupStorage.Categories = append(v.BackupStorage.Categories, controller.BackupStorageCategory{
					Kind: "records", ObservedFiles: 1, ApparentBytes: 5000000, AllocatedBytes: 1000000,
				})
			}
		}

	case "operation_stl", "operation_backhaul", "operation_frp", "operation_address", "operation_route":
		v.Page, v.Ops.Engine = "operation_new", strings.TrimPrefix(page, "operation_")
		v.Ops.Prepared = nil
		v.Ops.Form = map[string]string{"node": "fixture-node", "action": "ensure", "backend": "gre", "role": "server", "transport": "tcp", "attachment_kind": "stl-link"}
	case "native_edit":
		q := connectionFixtureForm()
		q.Set("connectivity", "direct")
		q.Set("server_host", "192.0.2.11")
		q.Set("transfer", "backhaul:tcp")
		draft, err := connectionFormDraft(q)
		if err != nil {
			panic(err)
		}
		v.Page = "job"
		for _, member := range draft.Transfer {
			r := member.Resource
			if r.Backhaul == nil || r.Backhaul.Role != "server" {
				continue
			}
			v.Ops.Job.Command = protocol.Command{ID: "inspect", Node: "fixture-node", Resource: r, Action: "inspect", InstanceLifecycle: &protocol.InstanceLifecycleSelection{}}
			v.Ops.Job.State = "verified"
			v.Ops.Job.Receipt = &protocol.Receipt{State: "verified", DesiredLifecycle: protocol.InstanceStopped, LifecycleRevision: "owned", NativeInstanceIdentity: "instance", NativeInstanceRevision: "native"}
			fillConfigurationForm(v.Ops, *v.Ops.Job)
			break
		}
	case "operation_tuning":
		v.Page = "job"
		v.Ops.Job.Command.Action = "inspect"
		v.Ops.Job.Command.InstanceLifecycle = &protocol.InstanceLifecycleSelection{}
		v.Ops.Job.Command.Resource = protocol.Resource{Engine: "stl", Instance: "lnk_11111111111111111111111111111111", Link: &protocol.Link{Backend: "gre", UnderlayLocal: "192.0.2.11", UnderlayPeer: "192.0.2.12", Local: "198.18.0.1/30", Peer: "198.18.0.2/30"}}
		v.Ops.Job.State = "verified"
		v.Ops.Job.Receipt = &protocol.Receipt{State: "verified", DesiredLifecycle: "active", NativeLifecycle: "active", Observed: "present", LifecycleRevision: protocol.Digest([]byte("lifecycle")), NativeInstanceIdentity: protocol.Digest([]byte("identity")), NativeInstanceRevision: protocol.Digest([]byte("revision"))}
	case "connection_new", "connection_wireguard", "connection_frp", "human_connection_new":
		q := connectionFixtureForm()
		if page == "connection_wireguard" {
			q.Set("mode", "wireguard")
		}
		if page == "connection_frp" {
			q.Set("transfer", "frp")
		}
		v.Page = "connection_new"
		v.Ops.ConnectionDraft = newPanelConnectionDraft(q)
		if page == "human_connection_new" {
			v.Human = true
			v.HumanView = &panelHumanView{CanConnectionNew: true}
		}
	case "connection_review", "connection_initial_review":
		form := connectionFixtureForm()
		// The first client dial does not match the selected server listener;
		// the correction changes only that dial endpoint.
		form.Set("control_dial", "10.211.0.1:29941")
		draft, err := connectionFormDraft(form)
		if err != nil {
			panic(err)
		}
		review := controller.CreationOwnerReview{Plan: controller.CreationPlanRecord{
			WorkflowID: draft.WorkflowID, Name: draft.Name, Revision: 1, Pair: &draft.Pair,
			Epoch: "fixture-epoch", WriterGeneration: protocol.Digest([]byte("fixture-writer")),
			Actor: "panel-owner:fixture-owner", Origin: "panel-owner",
		}}
		for i, endpoints := range [][]controller.PairEndpoint{draft.Connectivity, draft.Transfer} {
			stage := controller.CreationPlannedStage{ID: []string{"connectivity", "transfer"}[i], Dependencies: []controller.InspectSelection{}}
			if i == 1 {
				for _, command := range review.Plan.Stages[0].Commands {
					stage.Dependencies = append(stage.Dependencies, controller.InspectSelection{
						Node: command.Node, Resource: command.Resource.Key(), Source: "central", OperationID: command.ID,
						Epoch: command.Epoch, WriterGeneration: command.WriterGeneration, Fence: command.Fence,
					})
				}
			}
			for j, endpoint := range endpoints {
				id := "pair-" + protocol.Digest([]byte(draft.WorkflowID+"\x00"+stage.ID+"\x00"+endpoint.Node+"\x00"+endpoint.Resource.Key()))
				command := protocol.Command{ID: id, Node: endpoint.Node, Resource: endpoint.Resource, Action: "ensure",
					Epoch: review.Plan.Epoch, WriterGeneration: review.Plan.WriterGeneration, Actor: review.Plan.Actor, Fence: int64(j + 1)}
				command.Version = command.WireVersion()
				stage.Commands = append(stage.Commands, command)
			}
			review.Plan.Stages = append(review.Plan.Stages, stage)
		}
		if page == "connection_review" {
			// A correction review covers the remaining stage, retaining one
			// verified member and correcting the other member's tunnel.
			review.Plan.Stages = review.Plan.Stages[1:]
			commands := review.Plan.Stages[0].Commands
			commands[1].ID = "correction-" + protocol.Digest([]byte(draft.WorkflowID+"\x002\x00"+commands[1].ID))
			commands[1].Resource.Backhaul.Tunnel = commands[0].Resource.Backhaul.Tunnel
			review.RetainedJobs = map[string]string{commands[0].ID: "verified"}
			review.Plan.Name, review.Plan.Revision = "", 2
			review.Plan.BaseStageRevision = 2
		}
		planRaw, err := json.Marshal(review.Plan)
		if err != nil {
			panic(err)
		}
		review.Digest = protocol.Digest(planRaw)
		raw, err := json.Marshal(review)
		if err != nil {
			panic(err)
		}
		v.Page = "connection_new"
		v.Ops.ConnectionDraft = &panelConnectionDraft{Review: &review, Raw: string(raw), Signature: "fixture-exact-review"}
		if page == "connection_initial_review" {
			v.Ops.ConnectionDraft.Values = form
		}
	case "connection_delete_review", "connection_delete_retry_review", "connection_delete_pending", "connection_delete_done":
		v.Page = "connection_detail"
		selection := controller.ConnectionRetirementSelection{WorkflowID: "fixture", PlanRevision: 1, StageRevision: 1, WriterGeneration: "fixture-writer"}
		review := controller.ConnectionDeleteReview{Selection: selection, Actor: "panel-owner:fixture-owner", Targets: []controller.ConnectionDeleteTarget{
			{Origin: controller.CreationOperationRef{ID: "fixture-create-a"}, Node: "fixture-node", Resource: "frp:fixture-a", Disposition: "waiting"},
			{Origin: controller.CreationOperationRef{ID: "fixture-create-b"}, Node: "fixture-peer", Resource: "frp:fixture-b", Disposition: "preserved", Reason: "shared_or_reused"},
		}}
		v.Ops.Connection = &controller.ConnectionDetail{ConnectionSummary: controller.ConnectionSummary{Kind: "workflow", ID: "fixture", Name: "Fixture connection", Revision: 1}, CurrentRevision: 1, CurrentWriterGeneration: selection.WriterGeneration}
		if page == "connection_delete_review" || page == "connection_delete_retry_review" {
			if page == "connection_delete_retry_review" {
				review.RetryOf = strings.Repeat("a", 64)
				review.Targets = review.Targets[:1]
			}
			raw, _ := json.Marshal(review)
			v.Ops.ConnectionDelete = &panelConnectionDelete{Review: review, Raw: string(raw), Signature: "fixture-signed-review"}
		} else {
			status := &controller.CreationOwnerStatus{}
			status.Plan.WorkflowID = "fixture"
			status.Plan.Pair = &controller.CreationPair{NodeA: "fixture-node", NodeB: "fixture-peer"}
			status.Progress.State = "delete_blocked"
			status.History.Deletion = &controller.ConnectionDeleteRecord{Review: review, Steps: []controller.ConnectionDeleteStep{{State: "blocked", Reason: "removal_unresolved"}, {State: "preserved", Reason: "shared_or_reused"}}}
			if page == "connection_delete_pending" {
				retry := review
				retry.RetryOf = strings.Repeat("b", 64)
				retry.Targets = append([]controller.ConnectionDeleteTarget(nil), review.Targets[:1]...)
				status.History.Deletion.Retries = []controller.ConnectionDeleteRetry{{Review: retry,
					Previous: []controller.ConnectionDeleteStep{{State: "blocked", Reason: "inspection_unresolved", Inspection: &controller.CreationOperationRef{ID: "fixture-old-inspection"}}}}}
				status.History.Deletion.Steps[0].Retry = 1
			}
			if page == "connection_delete_done" {
				status.Progress.State = "retired"
				v.Ops.Connection.Retired = true
				status.History.Deletion.Steps[0] = controller.ConnectionDeleteStep{State: "verified_absent", Evidence: "fixture-remove"}
				status.History.Retirement = &controller.ConnectionRetirementRecord{Mode: controller.ConnectionRetirementDelete}
			}
			v.Ops.ConnectionStatus = status
		}
	case "connection_retirement_review", "connection_retirement_clean", "connection_retirement_done":
		v.Page = "connection_detail"
		selection := controller.ConnectionRetirementSelection{WorkflowID: "fixture", PlanRevision: 1, StageRevision: 1, WriterGeneration: "fixture-writer"}
		review := controller.ConnectionRetirementReview{Selection: selection, Actor: "panel-owner:fixture-owner", Findings: []controller.ConnectionRetirementFinding{{OperationID: "fixture-create", Node: "fixture-node", Resource: "frp:fixture", State: "unverified"}}}
		v.Ops.Connection = &controller.ConnectionDetail{ConnectionSummary: controller.ConnectionSummary{Kind: "workflow", ID: "fixture", Name: "Fixture connection", Revision: 1}, CurrentRevision: 1, CurrentWriterGeneration: selection.WriterGeneration}
		if page == "connection_retirement_clean" || page == "connection_retirement_done" {
			review.Findings[0].State = "verified_absent"
			review.Findings[0].RemovalOperationID = "fixture-remove"
			review.CleanupVerified = true
		}
		if page == "connection_retirement_done" {
			v.Ops.Connection.Retired = true
			v.Ops.ConnectionStatus = &controller.CreationOwnerStatus{}
			v.Ops.ConnectionStatus.Plan.WorkflowID = "fixture"
			v.Ops.ConnectionStatus.Plan.Pair = &controller.CreationPair{NodeA: "fixture-node", NodeB: "fixture-peer"}
			v.Ops.ConnectionStatus.Progress.State = "retired"
			v.Ops.ConnectionStatus.History.Retirement = &controller.ConnectionRetirementRecord{Review: review, Mode: controller.ConnectionRetirementCleanup}
		} else {
			raw, _ := json.Marshal(review)
			v.Ops.ConnectionRetirement = &panelConnectionRetirement{Review: review, Raw: string(raw), Signature: "fixture-signed-review"}
		}
	case "connection_detail", "human_connection_detail", "connection_detail_error":
		v.Page = "connection_detail"
		old := controller.InspectSelection{Node: "fixture-node", Resource: "backhaul:fixture-a", OperationID: "fixture-original", Source: "central", Epoch: "fixture-epoch", WriterGeneration: "fixture-writer", Fence: 1}
		current := old
		current.OperationID, current.Fence = "fixture-current", 2
		second := controller.InspectSelection{Node: "fixture-peer", Resource: "frp:fixture-b", OperationID: "fixture-peer-create", Source: "central", Epoch: old.Epoch, WriterGeneration: old.WriterGeneration, Fence: 1}
		missing := controller.InspectSelection{Node: old.Node, Resource: "stl:fixture-c", OperationID: "fixture-unavailable", Source: "central", Epoch: old.Epoch, WriterGeneration: old.WriterGeneration, Fence: 1}
		at := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
		v.Ops.Connection = &controller.ConnectionDetail{ConnectionSummary: controller.ConnectionSummary{Kind: "group", ID: "fixture", Name: "Fixture connection", Revision: 1}, CurrentRevision: 1, CurrentWriterGeneration: old.WriterGeneration, Group: &controller.ConnectionRecord{ID: "fixture", Revision: 1, ConnectionDocument: controller.ConnectionDocument{Name: "Fixture connection", Members: []controller.InspectSelection{old, second, missing}}}, Evidence: controller.CreationEvidenceReport{AsOf: at, Members: []controller.CreationEvidenceMember{
			{CreationPairMember: controller.CreationPairMember{Selection: old, Admission: "selected_record", RecordState: "selection_changed", Current: &controller.CreationPairCurrentRecord{Selection: current, Present: true, DesiredLifecycle: "active", NativeLifecycle: "active"}}, RuntimeState: "healthy", PeerState: "unmeasured", PayloadState: "unmeasured", Inspection: &controller.ConnectionMemberInspection{ID: "fixture-inspection", State: "verified", FinishedAt: &at}},
			{CreationPairMember: controller.CreationPairMember{Selection: second, Admission: "selected_record", RecordState: "retained_match", Current: &controller.CreationPairCurrentRecord{Selection: second, Present: true}}, RuntimeState: "unknown", PeerState: "unmeasured", PayloadState: "unmeasured", Inspection: &controller.ConnectionMemberInspection{ID: "fixture-pending", State: "queued"}},
			{CreationPairMember: controller.CreationPairMember{Selection: missing, Admission: "selected_record", RecordState: "unknown"}, RuntimeState: "unknown", PeerState: "unmeasured", PayloadState: "unmeasured"},
		}}}
		v.Ops.Connection.Evidence.Pair = &controller.CreationPair{NodeA: old.Node, NodeB: second.Node}
		if page == "connection_detail" {
			v.Ops.Automatic = automaticFixture(at)
			v.Ops.Connection.CanExternalCheck = true
		}
		if page == "connection_detail_error" {
			v.Error = "fixture connection failure"
		}
		if page == "human_connection_detail" {
			v.Human = true
			v.Ops.Connection.Evidence.Members[1].Inspection = nil
			v.HumanView = &panelHumanView{CanConnections: true, CanJobs: true, Selected: &controller.HumanAccount{ID: "fixture", Enabled: true, Grants: []controller.AccessGrant{{Operation: "inspect", Node: old.Node, Resource: old.Resource}, {Operation: "job", Node: old.Node, Resource: old.Resource}}}}
		}
	case "settings_access":
		v.Ops = nil
		v.Access = &panelAccessView{Machine: panelMachineStatus{State: "daily_listener_unknown"}, ListObserved: true, Draft: &panelAccessDraft{Action: "issue", Grants: []controller.AccessGrant{{}}}, Operations: []string{"nodes", "recovery_backup"}, Clients: []controller.AccessClient{{ID: "fixture-automation", State: "active", Grants: []controller.AccessGrant{{Operation: "nodes", Node: "fixture-node", Resource: "*"}}}}}
	case "human_nodes", "human_node", "human_node_limited", "human_resources", "human_jobs", "human_job", "human_settings", "owner_users":
		v.Human = page != "owner_users"
		if page == "owner_users" {
			v.Page = "human_settings"
		}
		o := v.Ops
		v.HumanView = &panelHumanView{CanNodes: true, CanResources: true, CanJobs: true, CanConnectionNew: true, Observed: true, Selected: &controller.HumanAccount{ID: "fixture", Enabled: true}, Nodes: o.Nodes, Node: o.Node, Resources: o.Resources, Jobs: o.Jobs, Job: o.Job}
		if page == "human_nodes" || page == "human_node" || page == "human_node_limited" {
			at, nodes := inventoryPresentationFixture()
			v.HumanView.Nodes, v.HumanView.Node, v.HumanView.AsOf, v.HumanView.Epoch = nodes, &nodes[0], at, "fixture-epoch"
			v.HumanView.Selected.Grants = []controller.AccessGrant{{Operation: "node", Node: nodes[0].Node, Resource: "*"}, {Operation: "node_metadata_save", Node: nodes[0].Node, Resource: "*"}}
			v.NodeFleet = nodeFleetPresentationFixture(true, page == "human_node")
			if page == "human_node" {
				v.HumanView.Metadata = metadataDraft(nodes[0])
				v.HumanView.MetadataNode = nodes[0].Node
			}
			if page == "human_node_limited" {
				v.Page = "human_node"
				v.HumanView.CanResources, v.HumanView.CanJobs, v.HumanView.CanConnectionNew = false, false, false
				v.HumanView.Selected.Grants = []controller.AccessGrant{{Operation: "node", Node: nodes[0].Node, Resource: "*"}}
				v.NodeFleet = nil
			}
		}
		v.Ops = nil
	case "probe_definitions", "probe_definition", "probe_definition_form":
		v.Ops.ProbeDefinitions = []controller.ProbeDefinitionRow{{Node: "fixture-node", ID: "fixture-probe", Active: true}}
		v.Ops.ProbeDefinition = &v.Ops.ProbeDefinitions[0]
	case "frp_registration":
		v.Ops.FRPRegistration = &panelFRPRegistration{}
	case "node_add":
		v.Ops = nil
		v.Onboarding = &panelOnboardingView{CatalogConfigured: true, KeyConfigured: true}
	default:
		if strings.HasPrefix(page, "onboarding_") {
			if page == "onboarding_create" || page == "onboarding_external" || strings.HasPrefix(page, "onboarding_identity_") {
				state := page
				if page == "onboarding_create" {
					state = "create"
				}
				if page == "onboarding_external" {
					state = "external"
				}
				v = onboardingIdentityTemplateFixture(lang, state)
			} else {
				v = onboardingTemplateFixture(lang, page, true)
			}
		}
	}
	v.LanguageEN = "?lang=en&case=" + page
	v.LanguageFA = "?lang=fa&case=" + page
	return v
}

// Keep empty, populated, initial-review and correction-review comparisons
// distinct. These synthetic pages exercise presentation, not live effects.
func TestViewCoverageFixtureStates(t *testing.T) {
	tpl, err := newPanelTemplate()
	if err != nil {
		t.Fatal(err)
	}
	for _, lang := range []string{"en", "fa"} {
		for _, tc := range []struct {
			name, present, absent string
		}{
			{"connections_populated", "Fixture connection", panelText(lang, "ui_connections_empty")},
			{"connections", panelText(lang, "ui_connections_empty"), "Fixture connection"},
			{"path_runs_populated", "fixture-path", ""},
			{"path_runs", panelText(lang, "net_no_test"), "fixture-path"},
			{"path_detail_retained", "fixture-path", ""},
			{"diagnosis_selected", "fixture-op", ""},
			{"settings", "data-daily-status", ""},
			{"settings_updates", `action="/settings/updates"`, ""},
			{"settings_alerts", `action="/settings/alerts"`, ""},
			{"settings_management", `action="/settings/management"`, ""},
			{"onboarding_command_form", `name="node"`, ""},
			{"connection_initial_review", `<li aria-current="step"><span>2</span>`, ""},
			{"connection_review", `class="card preview-card"`, `class="connection-steps"`},
		} {
			t.Run(lang+"/"+tc.name, func(t *testing.T) {
				var out bytes.Buffer
				if err := tpl.ExecuteTemplate(&out, "panel.html", panelPresentationFixture(lang, tc.name)); err != nil {
					t.Fatal(err)
				}
				body := out.String()
				if !strings.Contains(body, tc.present) || (tc.absent != "" && strings.Contains(body, tc.absent)) {
					t.Fatalf("fixture %s: missing %q or unexpectedly contains %q", tc.name, tc.present, tc.absent)
				}
			})
		}
		for _, name := range []string{"overview", "overview_empty"} {
			t.Run(lang+"/"+name+"/plot", func(t *testing.T) {
				var out bytes.Buffer
				if err := tpl.ExecuteTemplate(&out, "panel.html", panelPresentationFixture(lang, name)); err != nil {
					t.Fatal(err)
				}
				for _, marker := range []string{"data-overview-traffic", "data-link-rate-chart", "data-overview-node-capacity"} {
					want := marker == "data-overview-traffic" || name == "overview"
					if strings.Contains(out.String(), marker) != want {
						t.Fatalf("%s: unexpected %s presence", name, marker)
					}
				}
			})
		}
		for _, name := range []string{"connection_initial_review", "connection_review"} {
			t.Run(lang+"/"+name+"/effects", func(t *testing.T) {
				page := panelPresentationFixture(lang, name)
				review := page.Ops.ConnectionDraft.Review
				prepared, err := json.Marshal(review)
				if err != nil || string(prepared) != page.Ops.ConnectionDraft.Raw {
					t.Fatalf("prepared review differs from displayed review: %v", err)
				}
				var out bytes.Buffer
				if err := tpl.ExecuteTemplate(&out, "panel.html", page); err != nil {
					t.Fatal(err)
				}
				body := out.String()
				if strings.Contains(body, "fixture-frp") || strings.Contains(body, "fixture-protected") {
					t.Fatal("unrelated effects in review")
				}
				initial := panelPresentationFixture(lang, "connection_initial_review").Ops.ConnectionDraft.Review
				if len(initial.Plan.Stages) != 2 || len(initial.Plan.Stages[0].Commands) != 2 {
					t.Fatal("initial link stage missing")
				}
				form := connectionFixtureForm()
				form.Set("control_dial", "10.211.0.1:29941")
				draft, err := connectionFormDraft(form)
				if err != nil || len(draft.Connectivity) != 2 {
					t.Fatalf("fixture draft: %v", err)
				}
				writer := protocol.Digest([]byte("fixture-writer"))
				for _, r := range []*controller.CreationOwnerReview{initial, review} {
					planRaw, err := json.Marshal(r.Plan)
					if err != nil || r.Digest != protocol.Digest(planRaw) ||
						r.Plan.Epoch != "fixture-epoch" || r.Plan.WriterGeneration != writer ||
						r.Plan.Actor != "panel-owner:fixture-owner" || r.Plan.Origin != "panel-owner" {
						t.Fatalf("prepared plan identity or digest differs: %v", err)
					}
					for _, stage := range r.Plan.Stages {
						for _, command := range stage.Commands {
							if command.Epoch != r.Plan.Epoch || command.WriterGeneration != r.Plan.WriterGeneration ||
								command.Actor != r.Plan.Actor || command.Version != command.WireVersion() ||
								command.Action != "ensure" || command.Fence <= 0 {
								t.Fatalf("unprepared command identity: %+v", command)
							}
						}
					}
				}
				forward := review.Plan.Stages[len(review.Plan.Stages)-1]
				var deps []controller.InspectSelection
				for i, endpoint := range draft.Connectivity {
					id := "pair-" + protocol.Digest([]byte(draft.WorkflowID+"\x00connectivity\x00"+endpoint.Node+"\x00"+endpoint.Resource.Key()))
					dep := controller.InspectSelection{Node: endpoint.Node, Resource: endpoint.Resource.Key(), Source: "central", OperationID: id,
						Epoch: "fixture-epoch", WriterGeneration: writer, Fence: int64(i + 1)}
					deps = append(deps, dep)
					c := initial.Plan.Stages[0].Commands[i]
					if c.Node != dep.Node || c.Resource.Key() != dep.Resource || c.ID != dep.OperationID ||
						c.Epoch != dep.Epoch || c.WriterGeneration != dep.WriterGeneration || c.Fence != dep.Fence {
						t.Fatalf("prepared link command differs from selection: %+v", c)
					}
					if !strings.Contains(body, "<bdi>"+dep.Node+" · "+dep.Resource+"</bdi>") {
						t.Fatalf("forwarding dependency not displayed: %s / %s", dep.Node, dep.Resource)
					}
				}
				if forward.ID != "transfer" || !reflect.DeepEqual(forward.Dependencies, deps) {
					t.Fatalf("forwarding dependencies differ from prepared link selections: got %+v, want %+v", forward.Dependencies, deps)
				}
				if name == "connection_initial_review" {
					draft, err := connectionFormDraft(page.Ops.ConnectionDraft.Values)
					if err != nil || len(review.Plan.Stages) != 2 || len(review.RetainedJobs) != 0 ||
						review.Plan.Revision != 1 || review.Plan.BaseStageRevision != 0 || review.Plan.Name != draft.Name {
						t.Fatalf("initial review shape: %v", err)
					}
					for i, endpoints := range [][]controller.PairEndpoint{draft.Connectivity, draft.Transfer} {
						if len(review.Plan.Stages[i].Commands) != len(endpoints) {
							t.Fatal("initial commands differ from draft")
						}
						for j, endpoint := range endpoints {
							command := review.Plan.Stages[i].Commands[j]
							id := "pair-" + protocol.Digest([]byte(draft.WorkflowID+"\x00"+review.Plan.Stages[i].ID+"\x00"+endpoint.Node+"\x00"+endpoint.Resource.Key()))
							if command.ID != id || command.Fence != int64(j+1) || command.Node != endpoint.Node || !reflect.DeepEqual(command.Resource, endpoint.Resource) {
								t.Fatal("initial effect differs from draft")
							}
						}
					}
					for _, want := range []string{"STL: GRE", "Backhaul: TCP", "10.211.0.1:19941", "10.211.0.1:29941"} {
						if !strings.Contains(body, want) {
							t.Fatalf("initial review missing %q", want)
						}
					}
					if strings.Contains(body, connectionReviewDisposition(lang, "verified")) {
						t.Fatal("initial review contains correction evidence")
					}
				} else {
					if len(review.Plan.Stages) != 1 || len(initial.Plan.Stages[1].Commands) != 2 ||
						len(forward.Commands) != 2 || len(review.RetainedJobs) != 1 ||
						review.Plan.Revision != 2 || review.Plan.BaseStageRevision != 2 || review.Plan.Name != "" ||
						!reflect.DeepEqual(review.Plan.Pair, initial.Plan.Pair) ||
						!reflect.DeepEqual(forward.Dependencies, initial.Plan.Stages[1].Dependencies) {
						t.Fatal("correction lacks retained and corrected effects")
					}
					commands := forward.Commands
					original := initial.Plan.Stages[1].Commands
					if review.RetainedJobs[commands[0].ID] != "verified" || !reflect.DeepEqual(commands[0], original[0]) ||
						commands[1].ID != "correction-"+protocol.Digest([]byte(initial.Plan.WorkflowID+"\x002\x00"+original[1].ID)) ||
						commands[0].Resource.Backhaul.Role != protocol.BackhaulServer || commands[1].Resource.Backhaul.Role != protocol.BackhaulClient ||
						commands[0].Resource.Backhaul.Tunnel != "10.211.0.1:19941" || commands[1].Resource.Backhaul.Tunnel != commands[0].Resource.Backhaul.Tunnel ||
						original[1].Resource.Backhaul.Tunnel != "10.211.0.1:29941" {
						t.Fatal("incorrect correction fixture")
					}
					expected := original[1]
					expected.ID = commands[1].ID
					client := *expected.Resource.Backhaul
					client.Tunnel = commands[0].Resource.Backhaul.Tunnel
					expected.Resource.Backhaul = &client
					if !reflect.DeepEqual(commands[1], expected) {
						t.Fatal("correction changed an unrelated client field")
					}
					for _, want := range []string{"Backhaul: TCP", commands[0].Node, commands[1].Node, "10.211.0.1:19941", connectionReviewDisposition(lang, "verified")} {
						if !strings.Contains(body, want) {
							t.Fatalf("correction review missing %q", want)
						}
					}
					for _, c := range commands {
						member := `<h4><bdi dir="ltr">Backhaul: TCP</bdi> · <bdi>` + c.Node + `</bdi></h4>`
						if !strings.Contains(body, member) {
							t.Fatalf("correction review missing member %s", c.Node)
						}
					}
					if strings.Count(body, `<dd><bdi dir="ltr">10.211.0.1:19941</bdi></dd>`) != 2 {
						t.Fatal("correction review must display the listener and matching dial")
					}
					if strings.Contains(body, "STL: GRE") || strings.Contains(body, "10.211.0.1:29941") {
						t.Fatal("correction review contains completed link stage or incorrect dial")
					}
				}
			})
		}
	}
}

func TestPanelPresentationBrowserFixture(t *testing.T) {
	if os.Getenv("NODRIX_UI_AUDIT") != "1" {
		t.Skip("presentation only")
	}
	tpl, e := newPanelTemplate()
	if e != nil {
		t.Fatal(e)
	}
	p := panel{template: tpl}
	mux := http.NewServeMux()
	p.registerPanelAssets(mux)
	mux.HandleFunc("GET /assets/login.css", p.asset("login.css", "text/css; charset=utf-8"))
	mux.HandleFunc("GET /assets/login.js", p.asset("login.js", "text/javascript; charset=utf-8"))
	mux.HandleFunc("GET /assets/Vazirmatn.woff2", p.asset("Vazirmatn.woff2", "font/woff2"))
	cases := append(append([]string(nil), panelPresentationCases...), "operation_address",
		"connections_populated", "path_runs_populated", "path_detail_retained", "diagnosis_selected",
		"connection_initial_review", "onboarding_command_form", "native_edit",
		"report_collection", "report_traffic", "report_observers", "report_targets",
		"report_schedules", "report_stability", "report_comparison", "report_measurements",
		"inventory_paths", "inventory_discovery", "inventory_history", "inventory_endpoints", "operations_follow", "native_actions", "backup_destinations", "account_inventory")
	mux.HandleFunc("GET /cases", func(w http.ResponseWriter, r *http.Request) { json.NewEncoder(w).Encode(cases) })
	// Synthetic browse data for DOM interaction only. The real authorized
	// endpoint, scope changes and cursors have independent PostgreSQL tests.
	mux.HandleFunc("GET /connectivity/connections/node-options", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if q.Get("q") == "fixture-error" {
			http.Error(w, "fixture read failure", 503)
			return
		}
		items := []string{}
		for i := 0; i < 61; i++ {
			id := fmt.Sprintf("fixture-picker-%03d", i)
			if strings.Contains(id, q.Get("q")) {
				items = append(items, id)
			}
		}
		start, _ := strconv.Atoi(q.Get("cursor"))
		if start < 0 || start > len(items) {
			http.Error(w, "invalid fixture cursor", 400)
			return
		}
		end := min(start+25, len(items))
		next := ""
		if end < len(items) {
			next = strconv.Itoa(end)
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"items": items[start:end], "next_cursor": next})
	})

	// Expectations come directly from the native protocol, not from the
	// presentation projection being exercised.
	mux.HandleFunc("GET /native-form-profiles", func(w http.ResponseWriter, r *http.Request) {
		plain, backhaul := []map[string]any{}, []map[string]any{}
		for _, mode := range protocol.STLPlainModes() {
			backend, encapsulation := (protocol.Link{Backend: mode}).STLNativeMode()
			plain = append(plain, map[string]any{"mode": mode, "gre": backend == "gre", "udp": encapsulation == "fou" || encapsulation == "gue"})
		}
		for _, mode := range protocol.NativeBackhaulTransports() {
			profile, _ := protocol.BackhaulProfile(mode)
			roles := map[string][]string{}
			for _, role := range []string{protocol.BackhaulServer, protocol.BackhaulClient} {
				for _, option := range (protocol.BackhaulOptions{}).Entries(protocol.Backhaul{Role: role, Transport: mode}) {
					if option.Applicable {
						roles[role] = append(roles[role], "bh_"+role+"_"+option.Name)
					}
				}
			}
			backhaul = append(backhaul, map[string]any{"mode": mode, "tls": profile.TLS, "acceptUDP": profile.AcceptUDP, "roles": roles})
		}
		json.NewEncoder(w).Encode(map[string]any{"plain": plain, "backhaul": backhaul})
	})

	serveFixture := func(w http.ResponseWriter, r *http.Request, page string, readNavigation bool) {
		lang := panelLang(r)
		valid := false
		for _, c := range cases {
			if c == page {
				valid = true
				break
			}
		}
		if !valid {
			http.NotFound(w, r)
			return
		}
		v := panelPresentationFixture(lang, page)
		if page == "settings_updates" {
			size, _ := strconv.Atoi(r.URL.Query().Get("inventory"))
			if size != 0 && size != 30 && size != 100 && size != 120 {
				size = 2
			}
			if r.URL.Query().Get("inventory") == "" {
				size = 2
			}
			scene := r.URL.Query().Get("scene")
			if size < 4 && scene != "" && scene != "failure" {
				size = 30
			}
			v.Ops.Updates.Guided = guidedPresentationFixture(size, scene)
		}
		// Exercise bounded previews separately from the totals. Synthetic only.
		if page == "overview" {
			if r.URL.Query().Get("evidence") == "mixed" {
				tiles := v.Ops.MonitoringOverview.ConnectionPreview
				tiles[0].Engine, tiles[0].Name, tiles[0].Delivery = "frp", "edge-12", "observed"
				tiles[0].NativeEvidence = []controller.ConnectionListMember{{State: "local_ready"}, {State: "local_ready"}}
				tiles[0].Samples[0].Check.Node, tiles[0].Samples[0].Check.Target = "edge-a", "http://192.0.2.1"
				tiles[0].Samples[0].Check.State = "delivery_observed"
				second := tiles[0].Samples[0]
				second.Check.Node, second.Check.Target = "edge-b", "http://192.0.2.2"
				tiles[0].Samples = append(tiles[0].Samples, second)
				tiles[1].Name = "west-03"
				tiles[0].Path, tiles[1].Path = "10.1.2.34", "10.1.23.4"
				o := v.Ops.MonitoringOverview
				s := &o.ServicePreview[0]
				s.CanDetail, s.Bindings = true, 2
				o.BoardServices = map[string]controller.OverviewService{s.ID: {Tunnels: []controller.OverviewServiceTunnel{
					{Kind: tiles[0].Kind, ID: tiles[0].ID, Name: tiles[0].Name},
					{Kind: tiles[1].Kind, ID: tiles[1].ID, Name: tiles[1].Name},
				}}}
			}
			if r.URL.Query().Get("columns") == "minimal" {
				v.Ops.Automatic.Targets = nil
				for i := range v.Ops.MonitoringOverview.Fleet.Nodes.Items {
					n := &v.Ops.MonitoringOverview.Fleet.Nodes.Items[i]
					if n.Metadata != nil {
						delete(n.Metadata.Labels, "ipv4")
					}
				}
			}
			if r.URL.Query().Get("columns") == "full" {
				v.Ops.MonitoringOverview.Fleet.Nodes.Items[0].Metadata = &protocol.NodeMetadata{Labels: map[string]string{"ipv4": "192.0.2.11"}}
			}
			if count, err := strconv.ParseInt(r.URL.Query().Get("findings"), 10, 64); err == nil {
				v.Ops.MonitoringOverview.RecordedFindings = count
				v.Timers.OverviewRefreshMS = 1000
			}
			size, _ := strconv.Atoi(r.URL.Query().Get("inventory"))
			if size == 1 || size == 2 || size == 20 || size == 50 || size == 100 || size == 300 {
				o := v.Ops.MonitoringOverview
				o.Contacts = []controller.OperationalCount{{State: "unknown", Count: int64(size)}}
				o.Connections = []controller.OperationalCount{{State: "group", Count: int64(size)}}
				o.ConnectionLifecycle = []controller.OperationalCount{{State: "unknown", Count: int64(size)}}
				o.Fleet.Nodes.Items = nil
				o.ConnectionPreview = nil
				for i := 1; i <= size; i++ {
					id := fmt.Sprintf("example-%03d", i)
					n := protocol.NodeInventory{Node: id, Enrolled: true}
					if i == 217 {
						n.Metadata = &protocol.NodeMetadata{Labels: map[string]string{"country_code": "DE"}}
					}
					o.Fleet.Nodes.Items = append(o.Fleet.Nodes.Items, n)
					o.ConnectionPreview = append(o.ConnectionPreview, controller.OverviewConnectionTile{Kind: "group", ID: id, Name: "Connection " + id, State: "unknown", BoardNodes: []string{id}})
				}
				if size == 300 {
					// Opposite outcomes for two identically managed nodes.
					// The only Other mixed match is outside the first window.
					if r.URL.Query().Get("regions") == "yes" {
						targets := v.Ops.Automatic.Targets
						targets[0].Node, targets[0].Report.Other = "example-002", "observed"
						targets[2].Node, targets[2].Report.Iran, targets[2].Report.Other = "example-217", "observed", "mixed"
						targets[1].Service = "svc-1"
						// The Overview services tab pages independently of node and tunnel windows.
						for j := 4; j <= 13; j++ {
							id := fmt.Sprintf("svc-%d", j)
							o.ServicePreview = append(o.ServicePreview, controller.ServiceSummary{ID: id, Name: id})
							o.Services[0].Count++
						}
						// A second public address has no report. Private-only
						// rows must not enter either Check-Host legend count.
						targets[3].Node = "example-002"
					}
					// Include valid zero, missing samples, fractions, scientific
					// notation and the largest reading outside the first page.
					rates := []float64{0, 142500, 237500, 112500000, 125000000}
					for j, n := range []int{2, 5, 6, 9, 217} {
						id := fmt.Sprintf("example-%03d", n)
						o.NodeRates[id] = &controller.NodeIntervalRates{Down: &rates[j], Up: &rates[len(rates)-1-j]}
					}
				}
				if size == 2 || size == 50 {
					failed := &o.ConnectionPreview[size-1]
					failed.Delivery = "issue"
					failed.Samples = []controller.DeliverySamples{{Check: controller.ConnectionCheck{ID: "http", Node: "example-001", Target: "[2001:db8:ffff:1:2:3:4:5]:8443", Layer: "application", State: "delivery_issue", ObservedAt: o.AsOf, HTTPStatus: 503}}}
				}
				o.Fleet.Summary = controller.MonitoringFleetSummary{MonitoringFleetCoverage: controller.MonitoringFleetCoverage{Total: size, Unqualified: size}, Preview: o.Fleet.Nodes.Items[:min(size, 64)]}
				v.Ops.MonitoringRates = nil
				v.Ops.OverviewLink = ""
			}
		}
		if (page == "connection_new" || page == "human_connection_new") && r.URL.Query().Get("draft") == "empty" {
			v.Ops.ConnectionDraft = newPanelConnectionDraft(nil)
		}
		// Selected evidence is present only after an explicit scoped selection,
		// just as it is on the actual Node route.
		if page == "node" {
			entry := v.NodeFleet.Nodes["fixture-node"]
			q := r.URL.Query()
			if q.Get("connection_id") == "fixture-link" && q.Get("connection_kind") == "group" {
				entry.SelectedConnection = &controller.ConnectionDetail{ConnectionSummary: entry.ConnectionPreview[0].ConnectionSummary, Evidence: controller.CreationEvidenceReport{AsOf: v.NodeFleet.AsOf}}
			}
			if q.Get("path_run") == "fixture-run" {
				entry.PathUnavailable = true
			}
		}
		v.ReadNavigation = readNavigation && v.CSRF != ""
		var b bytes.Buffer
		if e := tpl.ExecuteTemplate(&b, "panel.html", v); e != nil {
			http.Error(w, e.Error(), 500)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; font-src 'self'; object-src 'none'; form-action 'none'")
		w.Write(b.Bytes())
	}
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		serveFixture(w, r, r.URL.Query().Get("case"), false)
	})
	// Canonical test-only GET destinations exercise the real embedded
	// navigation layer without granting any Controller capabilities.
	for path, view := range map[string]string{
		"/overview": "overview", "/nodes": "nodes", "/settings": "settings",
		"/settings/updates": "settings_updates", "/settings/alerts": "settings_alerts", "/settings/management": "settings_management",
		"/settings/access": "settings_access", "/settings/users": "owner_users", "/monitoring": "monitoring",
		"/nodes/fixture-node": "node", "/human/nodes/fixture-node": "human_node",
		"/connectivity/connections/group/fixture": "connection_detail",
		"/connectivity/connections":               "connections", "/connectivity/connections/new": "connection_new",
		"/connectivity": "connectivity", "/connectivity/services": "services",
		"/connectivity/path-qualification": "path_runs", "/login": "login",
		"/operations": "operations", "/human/nodes": "human_nodes", "/human/resources": "human_resources",
	} {
		mux.HandleFunc("GET "+path, func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Query().Get("fixture-expired") == "1" {
				http.Redirect(w, r, "/login", http.StatusSeeOther)
				return
			}
			selected := view
			if view == "monitoring" {
				switch section := r.URL.Query().Get("view"); section {
				case "quality":
					selected = "monitoring_quality"
				case "observers", "targets":
					selected = "report_" + section
				}
			}
			serveFixture(w, r, selected, true)
		})
	}
	server := httptest.NewServer(mux)
	defer server.Close()
	marker := filepath.Join(t.TempDir(), "browser-done")
	t.Logf("PANEL_PRESENTATION_READY url=%s marker=%s", server.URL, marker)
	for deadline := time.Now().Add(8 * time.Minute); time.Now().Before(deadline); time.Sleep(200 * time.Millisecond) {
		if _, e := os.Stat(marker); e == nil {
			return
		}
	}
	t.Fatal("presentation fixture expired")
}

// Check literal presentation labels and all reusable page fixtures without
// requiring a browser or a running Controller. Dynamic native state values
// intentionally retain the existing fallback.
func TestPanelSharedPresentationContract(t *testing.T) {
	names, err := panelAssets.ReadDir("panel_assets")
	if err != nil {
		t.Fatal(err)
	}
	labels := regexp.MustCompile(`\{\{[- ]*t\s+[^\s}]+\s+"([a-z][a-z0-9_]*)"`)
	for _, n := range names {
		if !strings.HasSuffix(n.Name(), ".html") {
			continue
		}
		raw, err := panelAssets.ReadFile("panel_assets/" + n.Name())
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range labels.FindAllStringSubmatch(string(raw), -1) {
			key := m[1]
			if panelText("en", key) == key && panelText("fa", key) == key {
				t.Errorf("%s: missing shared translation %s", n.Name(), key)
			}
		}
	}
	tpl, err := newPanelTemplate()
	if err != nil {
		t.Fatal(err)
	}
	for _, lang := range []string{"en", "fa"} {
		for _, name := range panelPresentationCases {
			t.Run(lang+"/"+name, func(t *testing.T) {
				v := panelPresentationFixture(lang, name)
				var b bytes.Buffer
				if err := tpl.ExecuteTemplate(&b, "panel.html", v); err != nil {
					t.Fatal(err)
				}
				if panelPageTitle(lang, v.Page) == v.Page {
					t.Errorf("untranslated document title: %s", v.Page)
				}
				if !strings.Contains(b.String(), "<h1") {
					t.Error("page has no task heading")
				}
			})
		}
	}
}

// The two creation paths serve different operator tasks, even though both
// ultimately admit native operations. Their visible scope must remain clear.
func TestPanelCreationTaskLabels(t *testing.T) {
	tpl, err := newPanelTemplate()
	if err != nil {
		t.Fatal(err)
	}
	for _, lang := range []string{"en", "fa"} {
		paired, single, resources, all := "New connection", "Node operation", "Tunnels &amp; Engines", "All"
		pairedHelp, singleHelp := "Select two nodes", "Create or manage a resource on one selected node."
		if lang == "fa" {
			paired, single, resources, all = "اتصال جدید", "عملیات نود", "تونل‌ها و موتورها", "همه"
			pairedHelp, singleHelp = "دو نود را انتخاب کنید", "روی یک نود انتخاب‌شده منبعی ایجاد یا مدیریت کنید."
		}
		for _, c := range []struct {
			page string
			want []string
		}{
			{"overview", []string{single}},
			{"node", []string{single}},
			{"connectivity", []string{single, resources}},
			{"operations", []string{single, "<option value=\"\">" + all + "</option>"}},
			{"operation_new", []string{"<h1>" + single + "</h1>", singleHelp}},
			{"connections", []string{paired, resources}},
			{"connection_new", []string{"<h1>" + paired + "</h1>", pairedHelp, resources}},
			{"human_connection_new", []string{"<h1>" + paired + "</h1>", pairedHelp}},
		} {
			t.Run(lang+"/"+c.page, func(t *testing.T) {
				var b bytes.Buffer
				if err := tpl.ExecuteTemplate(&b, "panel.html", panelPresentationFixture(lang, c.page)); err != nil {
					t.Fatal(err)
				}
				for _, want := range c.want {
					if !strings.Contains(b.String(), want) {
						t.Errorf("missing task-specific text: %q", want)
					}
				}
			})
		}
	}
}

func TestPanelAdaptiveBytePresentation(t *testing.T) {
	for _, tc := range []struct {
		n    uint64
		want string
	}{
		{0, "0 B"}, {512, "512 B"}, {999, "999 B"}, {1000, "1 kB"},
		{15400, "15.4 kB"}, {999999, "1 MB"}, {9172659, "9.17 MB"},
		{2500000000, "2.5 GB"}, {1500000000000, "1.5 TB"}, {^uint64(0), "18.45 EB"},
	} {
		if got := panelBytes(tc.n); got != tc.want {
			t.Errorf("%d: %s != %s", tc.n, got, tc.want)
		}
	}
	tpl, err := newPanelTemplate()
	if err != nil {
		t.Fatal(err)
	}
	for _, lang := range []string{"en", "fa"} {
		v := panelPresentationFixture(lang, "storage")
		for _, n := range []*int64{v.DatabaseStorage.DatabaseBytes, nil, new(int64)} {
			v.DatabaseStorage.DatabaseBytes = n
			var out bytes.Buffer
			if err := tpl.ExecuteTemplate(&out, "panel.html", v); err != nil {
				t.Fatal(err)
			}
			raw := out.String()
			if !strings.Contains(raw, "9172659 B") || !strings.Contains(raw, "9.17 MB") || !strings.Contains(raw, panelText(lang, "unknown")) {
				t.Errorf("storage observations lost exact size or unknown state: %s", lang)
			}
			if n != nil && *n == 0 && !strings.Contains(raw, "<strong><bdi>0 B</bdi></strong>") {
				t.Errorf("present zero lost: %s", lang)
			}
			if n == nil && !strings.Contains(raw, "<strong>"+panelText(lang, "unknown")+"</strong>") {
				t.Errorf("nil database size not unknown: %s", lang)
			}
		}
	}
}
