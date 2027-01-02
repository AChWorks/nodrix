package main

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
)

type panelOperations struct {
	Delivery                                           *controller.BrowsePage[controller.OverviewConnectionTile]
	JobFilters                                         string
	Updates                                            *panelUpdates
	Quality                                            *panelQuality
	Automatic                                          *panelAutomaticChecks
	PickerIntent                                       string
	ManagementPaths                                    *panelManagementPaths
	TelemetryConfiguration                             *panelTelemetryConfiguration
	NativeEdit                                         *nativeEditDraft
	ConfigurationInspectionID                          string
	TargetResourceJSON                                 string
	Connections                                        []controller.ConnectionSummary
	Connection                                         *controller.ConnectionDetail
	ConnectionStatus                                   *controller.CreationOwnerStatus
	ConnectionOwner                                    string
	ConnectionDraft                                    *panelConnectionDraft
	ConnectionReceipt                                  bool
	ConnectionReceiptInitial                           bool
	ConnectionTrafficUnavailable                       bool
	ConnectionTrafficNode                              string
	ConnectionRetirement                               *panelConnectionRetirement
	ConnectionDelete                                   *panelConnectionDelete
	CorrectionChoices                                  []panelConnectionChoice
	CorrectionIncomplete                               bool
	CorrectionValues                                   url.Values
	CorrectionView, CorrectionSignature                string
	ConnectionEvidenceFailure, ConnectionStatusFailure *humanCatalogFailure

	NodeMetadata                                *nodeMetadataDraft
	Services                                    []controller.ServiceSummary
	Service                                     *controller.ServiceView
	ServiceDraft                                *serviceDraft
	ServiceAttach                               string
	ServiceAttachment                           *controller.InspectSelection
	PathRuns                                    []controller.PathRunSummary
	PathLatest                                  []panelPathReading
	PathResults                                 map[string][]controller.PathDirectionResult
	PathTrends                                  []pathTrend
	PathSuggestions                             []controller.PathRunSummary
	PathSchedules                               []panelPathScheduleView
	PathScheduleUnavailable                     bool
	PathNodeNames                               map[string]string
	PathTools                                   []panelPathTool
	PathRun, PathCompare                        *controller.PathRunView
	PathPrepared                                *controller.PreparedPathRun
	ProbeDefinitions                            []controller.ProbeDefinitionRow
	ProbeDefinition                             *controller.ProbeDefinitionRow
	ProbeActions                                []panelProbeAction
	ProbeEditing                                bool
	Monitor                                     *panelMonitorSetup
	ProbeDependencyRows                         []map[string]string
	ProbePage                                   *controller.ProbePage
	Probe                                       *controller.ProbeReport
	Doctor                                      *controller.DoctorReport
	Diagnosis                                   doctorPresentation
	FRPRegistration                             *panelFRPRegistration
	FRPProxyRows, FRPPortRows                   []map[string]string
	BackhaulMappings                            []map[string]string
	Discovery                                   *controller.NodeDiscovery
	Overview                                    *controller.OperationalOverview
	MonitoringOverview                          *controller.MonitoringOverview
	MonitoringInstances                         *controller.MonitoringInstancePage
	InstanceInventoryDenied                     bool
	MonitoringIncidents                         *panelIncidentRead
	OverviewLink                                string
	OverviewLinkUnavailable                     bool
	Nodes                                       []protocol.NodeInventory
	Node                                        *protocol.NodeInventory
	Resources                                   []controller.ResourceInventory
	Jobs                                        []controller.OperationSummary
	Job                                         *controller.Job
	JobWorkflowURL                              string
	Monitoring                                  *humanMonitoringReads
	MonitoringFleet                             *controller.MonitoringFleetPage
	MonitoringChartNode                         string
	MonitoringCatalog                           *panelMonitoringCatalog
	MonitoringNode                              *controller.MonitoringNodeSnapshot
	MonitoringRates                             *controller.MonitoringRates
	MonitoringRatesEnabled                      bool
	MonitoringRateAnchor                        string
	MonitoringHistoryCursor                     string
	MonitoringCapacityCursor                    string
	MonitoringStreamCursor                      string
	MonitoringFrom, MonitoringUntil             string
	Streams                                     []controller.TelemetryStreamState
	Capacity                                    []controller.CapacityObservation
	History                                     []controller.TelemetryHistoryRow
	Query                                       controller.BrowseQuery
	AsOf                                        time.Time
	Next, CapacityNext, HistoryNext, StreamNext string
	InspectSelection                            *controller.InspectSelection
	InspectRetry                                bool
	SubmissionOutcome, DraftID                  string
	Epoch, WriterGeneration                     string
	QueryAttempt                                string
	ReadComplete                                bool
	Engine, Resource                            string
	Form                                        map[string]string
	Prepared                                    *protocol.Command
	PreparedJSON, Signature, ResourceJSON       string
	ReviewRevision                              string
}

func (p *panel) operationalRoutes() {
	for _, route := range []struct {
		pattern string
		handler ownerHandler
	}{
		{"GET /overview", p.operationalOverview},
		{"POST /overview/automatic-checks", p.automaticPolicy},
		{"GET /settings/management", p.managementInventory},
		{"GET /nodes", p.operationalNodes},
		{"GET /node-onboarding", p.onboardingAddPage},
		{"GET /node-onboarding/bundles", p.onboardingCatalogPage},
		{"GET /node-onboarding/command", p.independentCreatePage("command")},
		{"POST /node-onboarding/command", p.independentCreateAction("command")},
		{"GET /node-onboarding/command/{id}", p.independentDetail("command", false)},
		{"POST /node-onboarding/command/{id}", p.independentDetail("command", true)},
		{"GET /node-onboarding/command/{id}/{member}/download", p.independentDownload("command")},
		{"GET /node-onboarding/ssh", p.independentCreatePage("ssh")},
		{"POST /node-onboarding/ssh", p.independentCreateAction("ssh")},
		{"POST /node-onboarding/ssh/peer", p.onboardingPeerAction},
		{"GET /node-onboarding/ssh/{id}", p.independentDetail("ssh", false)},
		{"GET /node-onboarding/ssh/{id}/progress", p.independentSSHProgress},
		{"POST /node-onboarding/ssh/{id}", p.independentDetail("ssh", true)},
		{"GET /node-onboarding/ssh/{id}/{member}/download", p.independentDownload("ssh")},
		{"GET /node-onboarding/offline", p.independentCreatePage("offline")},
		{"POST /node-onboarding/offline", p.independentCreateAction("offline")},
		{"GET /node-onboarding/offline/{id}", p.independentDetail("offline", false)},
		{"GET /node-onboarding/offline/{id}/{member}/download", p.independentDownload("offline")},
		{"POST /node-onboarding/offline/{id}", p.independentDetail("offline", true)},
		{"POST /node-onboarding/bundles", p.onboardingCreateAction},
		{"GET /node-onboarding/bundles/{selection}", p.onboardingDetailPage},
		{"POST /node-onboarding/bundles/{selection}", p.onboardingAction},

		{"GET /nodes/register", p.operationalRegisterPage},
		{"POST /nodes/register", p.operationalRegister},
		{"GET /nodes/{node}", p.operationalNode},
		{"GET /nodes/{node}/management", p.operationalManagementPaths},
		{"POST /nodes/{node}/management", p.operationalManagementPathsAction},
		{"GET /nodes/{node}/capabilities", p.operationalCapabilities},
		{"POST /nodes/{node}/revoke", p.operationalRevoke},
		{"POST /nodes/{node}/metadata", p.operationalNodeMetadata},
		{"GET /connectivity/connections", p.operationalConnections},
		{"GET /connectivity/connections/new", p.operationalConnectionNew},
		{"GET /connectivity/connections/node-options", p.connectionNodeOptions},
		{"GET /connectivity/connections/credential-options", p.connectionCredentialOptions},
		{"POST /connectivity/connections/preview", p.operationalConnectionPreview},
		{"POST /connectivity/connections/suggest", p.operationalConnectionPreview},
		{"POST /connectivity/connections/confirm", p.operationalConnectionConfirm},
		{"POST /connectivity/connections/correction", p.operationalConnectionCorrection},
		{"POST /connectivity/connections/workflow/{id}/retirement", p.operationalConnectionRetirement},
		{"POST /connectivity/connections/workflow/{id}/delete", p.operationalConnectionDelete},
		{"POST /connectivity/connections/{kind}/{id}/external-check", p.externalCheck},
		{"GET /connectivity/connections/{kind}/{id}", p.operationalConnectionDetail},
		{"POST /connectivity/connections/group/save", p.operationalConnectionGroupSave},
		{"GET /connectivity/services", p.operationalServices},
		{"GET /connectivity/services/edit", p.operationalServiceEdit},
		{"GET /connectivity/services/binding-options", p.serviceBindingOptions},
		{"POST /connectivity/services/save", p.operationalServiceSave},
		{"GET /connectivity", p.operationalResources},
		{"POST /connectivity/inspect", p.operationalInspect},
		{"GET /monitoring", p.operationalMonitoring},
		{"GET /monitoring/retention", p.telemetryRetentionPage},
		{"GET /monitoring/nodes/{node}/collection", p.telemetryConfigurationPage},
		{"POST /monitoring/nodes/{node}/collection", p.telemetryConfigurationAction},
		{"POST /monitoring/retention", p.telemetryRetentionAction},
		{"GET /monitoring/reachability", p.operationalProbes},
		{"GET /monitoring/reachability/definitions", p.operationalProbeDefinitions},
		{"GET /monitoring/reachability/definitions/new", p.operationalProbeDefinitionForm},
		{"GET /monitoring/reachability/definitions/{node}/{id}", p.operationalProbeDefinition},
		{"GET /monitoring/reachability/definitions/{node}/{id}/edit", p.operationalProbeDefinitionForm},
		{"POST /monitoring/reachability/definitions/confirm", p.monitorConfirm},
		{"POST /monitoring/reachability/definitions/preview", p.operationalProbeDefinitionPreview},
		{"POST /monitoring/reachability/definitions/{node}/{id}/action", p.operationalProbeDefinitionAction},
		{"POST /operations/{id}/cancel-measurement", p.operationalCancelMeasurement},
		{"GET /monitoring/reachability/{node}/{id}", p.operationalProbe},
		{"GET /connectivity/diagnosis", p.operationalDoctor},
		{"GET /connectivity/diagnosis/frp", p.operationalFRPRegistration},
		{"POST /connectivity/diagnosis/run-native", p.operationalNativeDiagnosis},
		{"GET /connectivity/path-qualification", p.operationalPaths},
		{"GET /connectivity/path-qualification/new", p.operationalPathNew},
		{"POST /connectivity/path-qualification/preview", p.operationalPathPreview},
		{"POST /connectivity/path-qualification/submit", p.operationalPathSubmit},
		{"POST /connectivity/path-qualification/schedules", p.operationalPathScheduleCreate},
		{"POST /connectivity/path-qualification/schedules/{id}/edit", p.operationalPathScheduleEdit},
		{"GET /connectivity/path-qualification/{id}", p.operationalPath},
		{"POST /connectivity/path-qualification/{id}/cancel", p.operationalPathCancel},
		{"GET /operations", p.operationalJobs},
		{"GET /operations/new", p.operationalDraft},
		{"GET /operations/new/inspect", p.operationTargets},
		{"POST /operations/preview", p.operationalPreview},
		{"POST /operations/submit", p.operationalSubmit},
		{"POST /operations/{id}/lifecycle-preview", p.operationalLifecyclePreview},
		{"POST /operations/repair-preview", p.operationalRepairPreview},
		{"POST /operations/{id}/tuning-preview", p.operationalTuningPreview},
		{"POST /operations/{id}/configuration-preview", p.operationalConfigurationPreview},
		{"GET /operations/{id}", p.operationalJob},
	} {
		p.mux.HandleFunc(route.pattern, p.withOwner(route.handler))
	}
}

func (p *panel) livePage(w http.ResponseWriter, r *http.Request, s panelSession, page string) (panelPage, bool) {
	v := p.page(r, s, page)
	if p.backup == nil || p.backup.store == nil {
		p.fail(w, r, v, "operations.offline", panelError("operations.offline", "Active Controller required."))
		return v, false
	}
	v.Ops = &panelOperations{Form: map[string]string{}}
	return v, true
}
func opQuery(r *http.Request, kind string) (controller.BrowseQuery, error) {
	values, err := url.ParseQuery(r.URL.RawQuery)
	return parseOperationQuery(values, err, kind)
}
func parseOperationQuery(values url.Values, err error, kind string) (controller.BrowseQuery, error) {
	if err == nil && (kind == "path_runs" || kind == "jobs") && values.Has("history_window") {
		err = applyCreationWindow(values)
	}
	// Retain decoded attempted filters even on error. Only normalize the
	// singleton empty optional fields emitted by the HTML search forms.
	attempted := controller.BrowseQuery{Node: values.Get("node"), Engine: values.Get("engine"), State: values.Get("state"), Search: values.Get("q"), Group: values.Get("group"), Cursor: values.Get("cursor"), Dependency: values.Get("dependency"), Contact: values.Get("contact"), Role: values.Get("role"), Source: values.Get("source"), Destination: values.Get("destination"), Direction: values.Get("direction"), Workload: values.Get("workload"), Since: values.Get("since"), Until: values.Get("until")}
	if err != nil {
		return attempted, controller.ErrBrowseQuery
	}
	if langs, ok := values["lang"]; ok {
		if len(langs) != 1 || (langs[0] != "en" && langs[0] != "fa") {
			return attempted, controller.ErrBrowseQuery
		}
		values.Del("lang")
	}
	allowedEmpty := map[string]bool{"q": true}
	if kind == "nodes" {
		allowedEmpty["group"], allowedEmpty["contact"], allowedEmpty["role"] = true, true, true
	}
	if kind == "resources" {
		allowedEmpty["node"], allowedEmpty["engine"] = true, true
		if cursors, ok := values["discovery_cursor"]; ok {
			if len(cursors) != 1 || cursors[0] == "" {
				return attempted, controller.ErrBrowseQuery
			}
			values.Del("discovery_cursor")
		}
	}
	if kind == "jobs" {
		allowedEmpty["node"], allowedEmpty["state"], allowedEmpty["engine"] = true, true, true
		allowedEmpty["since"], allowedEmpty["until"] = true, true
	}
	if kind == "probe_definitions" || kind == "path_runs" || kind == "connections" || kind == "services" {
		allowedEmpty["node"] = true
	}
	if kind == "path_runs" {
		for _, key := range []string{"source", "destination", "direction", "workload", "since", "until"} {
			allowedEmpty[key] = true
		}
	}
	for k, v := range values {
		if allowedEmpty[k] && len(v) == 1 && v[0] == "" {
			values.Del(k)
		}
	}
	if !values.Has("limit") {
		values.Set("limit", "25")
	}
	q, err := controller.ParseBrowseQuery(kind, values.Encode())
	if err != nil {
		return attempted, err
	}
	return q, nil
}
func nextBrowse(q controller.BrowseQuery, cursor string) string {
	if cursor == "" {
		return ""
	}
	q.Cursor = cursor
	return "?" + q.Values().Encode()
}
func (p *panel) operationContext(r *http.Request) (context.Context, context.CancelFunc) {
	// Request timeout is the Controller's existing configured budget.
	if p.backup != nil && p.backup.requestTimeout > 0 {
		return context.WithTimeout(r.Context(), p.backup.requestTimeout)
	}
	return context.WithCancel(r.Context())
}
func (p *panel) operationalOverview(w http.ResponseWriter, r *http.Request, s panelSession) {
	v, ok := p.livePage(w, r, s, "overview")
	if !ok {
		return
	}
	p.renderOverview(w, r, v, http.StatusOK)
}
func (p *panel) renderOverview(w http.ResponseWriter, r *http.Request, v panelPage, status int) {
	ctx, cancel := p.operationContext(r)
	defer cancel()
	x, err := p.backup.store.ReadPanelOverview(ctx)
	if err != nil {
		p.fail(w, r, v, "overview", err)
		return
	}
	v.Ops.ReadComplete = true
	v.Ops.Overview = &x.OperationalOverview
	v.Ops.MonitoringOverview = &x
	v.Ops.Jobs = x.RecentJobs
	v.Ops.AsOf = x.AsOf
	// The snapshot above can already include rates for eligible STL members.
	// Only the separate history chart needs an explicit resource selection.
	// It has its own observation time and native rate qualification.
	node, resource, selected, err := overviewLinkQuery(r)
	if err != nil {
		p.fail(w, r, v, "overview.link", err)
		return
	}
	times, from, until, err := overviewTimeQuery(r)
	if err != nil {
		p.fail(w, r, v, "overview.link", err)
		return
	}
	v.Ops.MonitoringFrom, v.Ops.MonitoringUntil = from, until
	if selected {
		v.Ops.OverviewLink = node + "/" + resource
		v.Ops.Query.Node, v.Ops.Resource = node, resource
		rates, e := p.backup.store.ReadMonitoringRates(ctx, node, p.cfg.recentLinkRatesQuery(resource, times), "")
		if e != nil {
			v.Ops.OverviewLinkUnavailable = true
			f := monitoringReadFailure(w, e)
			v.RequestID = f.RequestID
			v.FailureStage, v.FailureClass = f.Stage, f.Class
		} else {
			v.Ops.MonitoringRates = &rates
		}
	}
	p.readAutomaticChecks(ctx, &v)
	p.render(w, r, v, status)
}
func (p *panel) operationalNodes(w http.ResponseWriter, r *http.Request, s panelSession) {
	v, ok := p.livePage(w, r, s, "nodes")
	if !ok {
		return
	}
	p.renderNodeInventory(w, r, s, v)
}
func (p *panel) operationalNode(w http.ResponseWriter, r *http.Request, s panelSession) {
	v, ok := p.livePage(w, r, s, "node")
	if !ok {
		return
	}
	ctx, cancel := p.operationContext(r)
	defer cancel()
	x, err := p.backup.store.Inventory(ctx, r.PathValue("node"))
	if err != nil {
		p.fail(w, r, v, "node", err)
		return
	}
	v.Ops.Node = &x
	v.Ops.NodeMetadata = metadataDraft(x)
	p.loadNodeFleet(ctx, w, r, &v, s, []protocol.NodeInventory{x}, true)
	p.render(w, r, v, 200)
}
func (p *panel) operationalResources(w http.ResponseWriter, r *http.Request, s panelSession) {
	v, ok := p.livePage(w, r, s, "connectivity")
	if !ok {
		return
	}
	q, err := inventoryQuery(r, &v, "resources")
	v.Ops.Query = q
	v.Ops.QueryAttempt = attemptedBrowseFilters(r.URL.RawQuery)
	if err != nil {
		p.fail(w, r, v, "connectivity", err)
		return
	}
	ctx, cancel := p.operationContext(r)
	defer cancel()
	x, err := p.backup.store.ListResources(ctx, q)
	if err != nil {
		p.fail(w, r, v, "connectivity", err)
		return
	}
	v.Ops.setResourcePage(x)
	p.loadEngineDiscovery(ctx, r, &v, s, q)
	p.loadInventoryInstances(ctx, &v, s, x)
	p.render(w, r, v, 200)
}

// A changed state starts a fresh cursor without dropping a node, engine,
// search term, custom page size or the selected creation window.
func (v panelPage) JobListURL(q controller.BrowseQuery, state string) string {
	base := "/operations"
	if v.Human {
		base = "/human/jobs"
	}
	q.State, q.Cursor = state, ""
	if q.Limit == 25 {
		q.Limit = 0
	}
	if query := q.Values().Encode(); query != "" {
		return base + "?" + query
	}
	return base
}

func (p *panel) operationalJobs(w http.ResponseWriter, r *http.Request, s panelSession) {
	v, ok := p.livePage(w, r, s, "operations")
	if !ok {
		return
	}
	q, err := opQuery(r, "jobs")
	v.Ops.Query = q
	v.Ops.QueryAttempt = attemptedBrowseFilters(r.URL.RawQuery)
	if err != nil {
		p.fail(w, r, v, "operations", err)
		return
	}
	ctx, cancel := p.operationContext(r)
	defer cancel()
	x, err := p.backup.store.ListJobs(ctx, q)
	if err != nil {
		p.fail(w, r, v, "operations", err)
		return
	}
	v.Ops.Query = q
	v.Ops.ReadComplete = true
	v.Ops.Jobs = x.Items
	filters := q.Values()
	if q.Limit == 25 {
		filters.Del("limit")
	}
	v.Ops.JobFilters = filters.Encode()
	var ids []string
	for _, job := range x.Items {
		ids = append(ids, job.Node)
	}
	if len(ids) > 0 {
		v.Ops.PathNodeNames, _ = p.backup.store.PathNodeNames(ctx, ids)
	}
	if paths, err := p.backup.store.DeliveryPreview(ctx, q.Node); err == nil {
		v.Ops.Delivery = &paths
	}
	v.Ops.AsOf = x.AsOf
	v.Ops.Next = nextBrowse(q, x.NextCursor)
	p.render(w, r, v, 200)
}

// The only return target is the local job list. Rebuild its filters from
// validated fields instead of accepting a return URL.
func jobHistory(r *http.Request) string {
	if filters := r.URL.Query().Get("history"); filters != "" {
		values, e := url.ParseQuery(filters)
		if q, err := parseOperationQuery(values, e, "jobs"); err == nil {
			v := q.Values()
			if q.Limit == 25 {
				v.Del("limit")
			}
			return v.Encode()
		}
	}
	return ""
}

func (p *panel) operationalJob(w http.ResponseWriter, r *http.Request, s panelSession) {
	v, ok := p.livePage(w, r, s, "job")
	if !ok {
		return
	}
	ctx, cancel := p.operationContext(r)
	defer cancel()
	// Only failed lookups need the requested ID for retry. A successful
	// inspection must mint a distinct operation ID for an edit.
	j, err := p.backup.store.Job(ctx, r.PathValue("id"))
	if err != nil {
		v.Ops.DraftID = r.PathValue("id")
		p.fail(w, r, v, "job", err)
		return
	}
	v.Ops.JobFilters = jobHistory(r)
	if j.Command.Path != nil {
		target := pathPage + "/" + url.PathEscape(j.Command.Path.RunID)
		if v.Ops.JobFilters != "" {
			target += "?history=" + url.QueryEscape(v.Ops.JobFilters)
		}
		p.redirect(w, r, target)
		return
	}
	v.Ops.Job = &j
	v.Ops.PathNodeNames, _ = p.backup.store.PathNodeNames(ctx, []string{j.Command.Node})
	if j.Command.Action == "inspect" {
		v.Ops.PickerIntent = lifecycleSuggestion(r.URL.Query().Get("intent"))
	}
	if !v.Human && s.Human == nil {
		if id := p.backup.store.PanelJobConnection(ctx, j.Command, p.cfg.Owner); id != "" {
			v.Ops.JobWorkflowURL = connectionURL("workflow", id) + "#connection-view-history"
		}
	}
	fillConfigurationForm(v.Ops, j)
	b, _ := json.MarshalIndent(j.Command.Resource, "", "  ")
	v.Ops.ResourceJSON = string(b)
	p.render(w, r, v, 200)
}
func monitoringQuery(r *http.Request, ops *panelOperations) (url.Values, error) {
	values, queryErr := url.ParseQuery(r.URL.RawQuery)
	if queryErr == nil {
		queryErr = applyHistoryWindow(values)
	}
	node, resource := values.Get("node"), values.Get("resource")
	ops.Query.Node = node
	ops.Resource = resource
	for k, v := range values {
		switch k {
		case "view":
			if len(v) != 1 || v[0] != "nodes" {
				queryErr = controller.ErrBrowseQuery
			}
		case "lang":
			if len(v) != 1 || (v[0] != "fa" && v[0] != "en") {
				queryErr = controller.ErrBrowseQuery
			}
		case "node", "resource":
			if len(v) != 1 {
				queryErr = controller.ErrBrowseQuery
			}
		case "chart_node":
			if node != "" || len(v) != 1 || v[0] != "" && !protocol.ValidID(v[0]) {
				queryErr = controller.ErrBrowseQuery
			} else {
				ops.MonitoringChartNode = v[0]
			}
		case "streams_cursor", "capacity_cursor", "history_cursor":
			if len(v) != 1 || v[0] == "" {
				queryErr = controller.ErrBrowseQuery
			}
		case "rates":
			if len(v) != 1 || v[0] != "1" {
				queryErr = controller.ErrBrowseQuery
			}
		case "anchor":
			if len(v) != 1 || v[0] == "" {
				queryErr = controller.ErrBrowseQuery
			}
		case "from", "until":
			if len(v) != 1 || (node == "" && v[0] != "") {
				queryErr = controller.ErrBrowseQuery
			}
		case "q", "group", "contact", "cursor", "limit":
			if node != "" || len(v) != 1 || (k == "cursor" || k == "limit") && v[0] == "" {
				queryErr = controller.ErrBrowseQuery
			}
		default:
			queryErr = controller.ErrBrowseQuery
		}
	}
	ops.MonitoringRatesEnabled = values.Get("rates") == "1"
	ops.MonitoringRateAnchor, ops.MonitoringHistoryCursor = values.Get("anchor"), values.Get("history_cursor")
	ops.MonitoringCapacityCursor, ops.MonitoringStreamCursor = values.Get("capacity_cursor"), values.Get("streams_cursor")
	if ops.MonitoringRatesEnabled && (node == "" || !monitoringRateResource(resource)) || ops.MonitoringRateAnchor != "" && !ops.MonitoringRatesEnabled {
		queryErr = controller.ErrBrowseQuery
	}
	// Native datetime-local form values are explicitly UTC. Exact links
	// also accept RFC3339 offsets and normalize to the same received-time
	// query consumed by the existing history and capacity endpoints.
	ops.MonitoringFrom, ops.MonitoringUntil = values.Get("from"), values.Get("until")
	if queryErr == nil {
		from, e := monitoringTime(ops.MonitoringFrom)
		until, e2 := monitoringTime(ops.MonitoringUntil)
		if e != nil || e2 != nil || (!from.IsZero() && !until.IsZero() && !from.Before(until)) {
			queryErr = controller.ErrBrowseQuery
		} else {
			for key, t := range map[string]time.Time{"from": from, "until": until} {
				if t.IsZero() {
					values.Del(key)
					continue
				}
				values.Set(key, t.UTC().Format(time.RFC3339Nano))
			}
			if !from.IsZero() {
				ops.MonitoringFrom = from.UTC().Format("2006-01-02T15:04:05.999999999")
			}
			if !until.IsZero() {
				ops.MonitoringUntil = until.UTC().Format("2006-01-02T15:04:05.999999999")
			}
		}
	}
	if node == "" && queryErr == nil {
		q := url.Values{"limit": {"25"}}
		for _, key := range []string{"q", "group", "contact", "cursor", "limit"} {
			if value := values.Get(key); value != "" {
				q.Set(key, value)
			}
		}
		ops.Query, queryErr = controller.ParseBrowseQuery("nodes", q.Encode())
	}
	return values, queryErr
}

func monitoringTime(raw string) (time.Time, error) {
	if raw == "" {
		return time.Time{}, nil
	}
	for _, layout := range []string{time.RFC3339Nano, "2006-01-02T15:04:05", "2006-01-02T15:04"} {
		if t, err := time.Parse(layout, raw); err == nil && !t.IsZero() {
			return t.UTC(), nil
		}
	}
	return time.Time{}, controller.ErrBrowseQuery
}

func monitoringTimeValues(q, values url.Values) {
	for _, key := range []string{"from", "until"} {
		if t := values.Get(key); t != "" {
			q.Set(key, t)
		}
	}
}

func monitoringNext(node, resource, key, cursor string, values url.Values) string {
	if cursor == "" {
		return ""
	}
	q := url.Values{"node": {node}, key: {cursor}}
	monitoringTimeValues(q, values)
	// Changing a page leaves the other independently scoped sections in
	// place. A domain anchor is valid only on its original history page.
	for _, name := range []string{"history_cursor", "capacity_cursor", "streams_cursor", "lang", "rates", "anchor"} {
		if name == key || (key == "history_cursor" && name == "anchor") {
			continue
		}
		if value := values.Get(name); value != "" {
			q.Set(name, value)
		}
	}
	if resource != "" {
		q.Set("resource", resource)
	}
	return "?" + q.Encode()
}

func (p *panel) operationalMonitoring(w http.ResponseWriter, r *http.Request, s panelSession) {
	v, ok := p.livePage(w, r, s, "monitoring")
	if !ok {
		return
	}
	if handled, err := monitoringCatalogQuery(r, v.Ops); handled {
		p.renderMonitoringCatalog(w, r, s, v, err)
		return
	}
	values, queryErr := monitoringQuery(r, v.Ops)
	node, resource := v.Ops.Query.Node, v.Ops.Resource
	if queryErr != nil {
		p.fail(w, r, v, "monitoring.query", controller.ErrBrowseQuery)
		return
	}
	ctx, cancel := p.operationContext(r)
	defer cancel()
	if node == "" {
		if err := p.loadMonitoringFleet(ctx, &v, s); err != nil {
			p.fail(w, r, v, "monitoring.fleet", err)
			return
		}
		p.loadFleetQuality(w, ctx, &v, s)
		p.render(w, r, v, 200)
		return
	}
	inv, err := p.backup.store.ReadMonitoringNode(ctx, node)
	if err != nil {
		p.fail(w, r, v, "monitoring.node", err)
		return
	}
	v.Ops.Node = &inv.Node
	v.Ops.MonitoringNode = &inv
	next := func(k, c string) string { return monitoringNext(node, resource, k, c, values) }
	q := url.Values{"limit": {"25"}}
	if cursor := values.Get("streams_cursor"); cursor != "" {
		q.Set("cursor", cursor)
	}
	streams, err := p.backup.store.ListTelemetryStreams(ctx, node, q.Encode())
	if err != nil {
		p.fail(w, r, v, "monitoring.streams", err)
		return
	}
	v.Ops.Streams = streams.Streams
	v.Ops.StreamNext = next("streams_cursor", streams.NextCursor)
	q.Del("cursor")
	q.Set("order", "desc")
	monitoringTimeValues(q, values)
	if cursor := values.Get("capacity_cursor"); cursor != "" {
		q.Set("cursor", cursor)
	}
	capacity, err := p.backup.store.ListCapacityObservations(ctx, node, q.Encode())
	if err != nil {
		p.fail(w, r, v, "monitoring.capacity", err)
		return
	}
	v.Ops.Capacity = capacity.Observations
	v.Ops.CapacityNext = next("capacity_cursor", capacity.NextCursor)
	q.Del("cursor")
	if resource != "" {
		q.Set("resource", resource)
	}
	if cursor := values.Get("history_cursor"); cursor != "" {
		q.Set("cursor", cursor)
	}
	var history controller.TelemetryHistoryPage
	if v.Ops.MonitoringRatesEnabled {
		report, e := p.backup.store.ReadMonitoringRates(ctx, node, q.Encode(), v.Ops.MonitoringRateAnchor)
		if e != nil {
			p.fail(w, r, v, "monitoring.rates", e)
			return
		}
		v.Ops.MonitoringRates = &report
		history = report.Page
	} else {
		history, err = p.backup.store.ListTelemetryHistory(ctx, node, q)
		if err != nil {
			p.fail(w, r, v, "monitoring.history", err)
			return
		}
	}
	v.Ops.ReadComplete = true
	v.Ops.History = history.Observations
	v.Ops.HistoryNext = next("history_cursor", history.NextCursor)
	p.render(w, r, v, 200)
}

func (p *panel) operationalRegisterPage(w http.ResponseWriter, r *http.Request, s panelSession) {
	v, ok := p.livePage(w, r, s, "register")
	if !ok {
		return
	}
	p.render(w, r, v, 200)
}
func (p *panel) operationalRegister(w http.ResponseWriter, r *http.Request, s panelSession) {
	if !panelForm(w, r, s) {
		return
	}
	v, ok := p.livePage(w, r, s, "register")
	if !ok {
		return
	}
	var x protocol.NodeRegistration
	switch r.PostForm.Get("registration_input") {
	case "document":
		// The pasted document is untrusted and could contain accidentally
		// pasted private material. Never retain or echo its raw contents.
		if err := decodeConfig(strings.NewReader(r.PostForm.Get("registration_document")), &x); err != nil ||
			!protocol.ValidID(x.Node) || !protocol.ValidDigest(x.CertificateSHA256) || !protocol.ValidDigest(x.JoinSHA256) {
			p.fail(w, r, v, "register", panelError("registration.document", "Paste the registration JSON with the Node ID and SHA-256 digests only."))
			return
		}
		if _, err := protocol.ParseRegistrationExpiry(x.ExpiresAt); err != nil {
			p.fail(w, r, v, "register", panelError("registration.document", "The optional registration expiry must be an RFC3339 timestamp."))
			return
		}
		// Retain only the validated typed, non-secret selection on error.
		raw, err := json.MarshalIndent(x, "", "  ")
		if err != nil {
			p.fail(w, r, v, "register", err)
			return
		}
		v.Ops.Form["registration_document"] = string(raw)
	case "manual":
		for _, k := range []string{"node", "certificate_sha256", "join_sha256", "expires_at", "registration_expiry_mode"} {
			v.Ops.Form[k] = r.PostForm.Get(k)
		}
		v.Ops.Form["registration_input"] = "manual"
		expiry, err := onboardingRegistrationExpiry(v.Ops.Form["registration_expiry_mode"], v.Ops.Form["expires_at"])
		if err != nil {
			p.fail(w, r, v, "register", err)
			return
		}
		x = protocol.NodeRegistration{Node: v.Ops.Form["node"], CertificateSHA256: v.Ops.Form["certificate_sha256"], JoinSHA256: v.Ops.Form["join_sha256"], ExpiresAt: expiry}
	default:
		p.fail(w, r, v, "register", panelError("registration.input", "Select a registration document or manual digests."))
		return
	}
	ctx, cancel := p.operationContext(r)
	defer cancel()
	if err := p.backup.store.Register(ctx, x); err != nil {
		p.fail(w, r, v, "register", err)
		return
	}
	p.flash(r, "node", "node_registered", x.Node)
	p.redirect(w, r, "/nodes/"+url.PathEscape(x.Node))
}
func (p *panel) operationalRevoke(w http.ResponseWriter, r *http.Request, s panelSession) {
	if !panelForm(w, r, s) {
		return
	}
	v, ok := p.livePage(w, r, s, "node")
	if !ok {
		return
	}
	ctx, cancel := p.operationContext(r)
	defer cancel()
	node := r.PathValue("node")
	n, err := p.backup.store.Inventory(ctx, node)
	if err != nil {
		p.fail(w, r, v, "revoke", err)
		return
	}
	v.Ops.Node = &n
	if r.PostForm.Get("confirm") != "yes" {
		p.fail(w, r, v, "revoke", panelError("confirm", "Confirm the selected node."))
		return
	}
	if err = p.backup.store.Revoke(ctx, node); err != nil {
		p.fail(w, r, v, "revoke", err)
		return
	}
	p.flash(r, "node", "node_revoked", node)
	p.redirect(w, r, "/nodes/"+url.PathEscape(node))
}
func readInspectSelection(form url.Values) (controller.InspectSelection, error) {
	fence, err := strconv.ParseInt(form.Get("fence"), 10, 64)
	sel := controller.InspectSelection{ID: form.Get("id"), Node: form.Get("node"), Resource: form.Get("resource"), Source: form.Get("source"), OperationID: form.Get("operation"), Fence: fence, Epoch: form.Get("epoch"), WriterGeneration: form.Get("writer_generation"), Lifecycle: form.Get("lifecycle") == "yes"}
	if err == nil && (sel.Epoch == "" || !form.Has("writer_generation")) {
		err = diagnostic.Known("operations.inspect.writer", "validation", errors.New("reload the selected resource and writer"))
	}
	if err != nil && diagnostic.Describe(err).Class != "validation" {
		err = diagnostic.WithDetail("operations.inspect.fence", "validation", "invalid authority fence", err)
	}
	return sel, err
}

func (p *panel) operationalInspect(w http.ResponseWriter, r *http.Request, s panelSession) {
	if !panelForm(w, r, s) {
		return
	}
	v, ok := p.livePage(w, r, s, "connectivity")
	if !ok {
		return
	}
	sel, err := readInspectSelection(r.PostForm)
	v.Ops.InspectSelection = &sel
	v.Ops.InspectRetry = err == nil
	v.Ops.Query = controller.BrowseQuery{Node: sel.Node, Search: sel.Resource, Limit: 25}
	ctx, cancel := p.operationContext(r)
	defer cancel()
	if err == nil {
		err = p.backup.store.QueueResourceInspection(ctx, sel, "panel-owner:"+p.cfg.Owner)
	}
	if err != nil {
		if x, readErr := p.backup.store.ListResources(ctx, v.Ops.Query); readErr == nil {
			v.Ops.ReadComplete = true
			v.Ops.Resources, v.Ops.AsOf = x.Items, x.AsOf
			v.Ops.Epoch, v.Ops.WriterGeneration = x.Epoch, x.WriterGeneration
			v.Ops.Next = nextBrowse(v.Ops.Query, x.NextCursor)
		}
		v.Ops.SubmissionOutcome = submissionOutcome(err)
		p.fail(w, r, v, "inspect", err)
		return
	}
	p.flash(r, "job", "operation_queued", sel.ID)
	dest := "/operations/" + url.PathEscape(sel.ID)
	if suggestion := lifecycleSuggestion(r.PostForm.Get("intent")); sel.Lifecycle && suggestion != "" {
		dest += "?intent=" + suggestion
	}
	p.redirect(w, r, dest)
}

// A suggestion can preselect an option already offered by the verified
// inspection. It never authorizes or submits an action.
func lifecycleSuggestion(value string) string {
	switch value {
	case "start", "stop", "restart":
		return value
	}
	return ""
}

// GET prepares a typed draft or lists exact records. An inspection still
// uses the normal fenced POST and a change requires signed review.
func (p *panel) operationTargets(w http.ResponseWriter, r *http.Request, s panelSession) {
	v, ok := p.livePage(w, r, s, "operation_new")
	if !ok {
		return
	}
	values, err := url.ParseQuery(r.URL.RawQuery)
	intent := values.Get("intent")
	if len(values["intent"]) > 1 {
		err = controller.ErrBrowseQuery
	}
	values.Del("intent")
	q, err := parseOperationQuery(values, err, "resources")
	v.Ops.Query, v.Ops.Form["node"] = q, q.Node
	if err != nil || !protocol.ValidID(q.Node) || (q.Engine != "stl" && q.Engine != "frp" && q.Engine != "backhaul") {
		p.fail(w, r, v, "operations.targets", controller.ErrBrowseQuery)
		return
	}
	switch intent {
	case "ensure", "remove":
		initOperationDraft(v.Ops, q.Engine, q.Node)
		v.Ops.Form["action"] = intent
		v.Ops.Form["instance"] = strings.TrimPrefix(q.Search, q.Engine+":")
		p.render(w, r, v, http.StatusOK)
		return
	case "", "inspect":
	default:
		v.Ops.PickerIntent = lifecycleSuggestion(intent)
		if v.Ops.PickerIntent == "" {
			p.fail(w, r, v, "operations.targets", controller.ErrBrowseQuery)
			return
		}
	}
	ctx, cancel := p.operationContext(r)
	defer cancel()
	x, err := p.backup.store.ListResources(ctx, q)
	if err != nil {
		p.fail(w, r, v, "operations.targets", err)
		return
	}
	v.Ops.setResourcePage(x)
	if v.Ops.Next != "" && v.Ops.PickerIntent != "" {
		v.Ops.Next += "&intent=" + v.Ops.PickerIntent
	}
	p.render(w, r, v, http.StatusOK)
}

func (o *panelOperations) setResourcePage(x controller.BrowsePage[controller.ResourceInventory]) {
	o.Resources, o.AsOf, o.ReadComplete = x.Items, x.AsOf, true
	o.Epoch, o.WriterGeneration = x.Epoch, x.WriterGeneration
	o.Next = nextBrowse(o.Query, x.NextCursor)
}

func initOperationDraft(o *panelOperations, engine, node string) {
	o.DraftID = diagnostic.NewRequestID()
	o.Engine = engine
	o.Form["node"] = node
	o.Form["action"] = "ensure"
	o.Form["transport"] = "tcp"
	o.Form["backend"] = "gre"
	o.Form["role"] = "server"
	o.Form["attachment_kind"] = "stl-link"
}

func (p *panel) operationalDraft(w http.ResponseWriter, r *http.Request, s panelSession) {
	v, ok := p.livePage(w, r, s, "operation_new")
	if !ok {
		return
	}
	initOperationDraft(v.Ops, r.URL.Query().Get("engine"), r.URL.Query().Get("node"))
	if job := r.URL.Query().Get("job"); job != "" {
		ctx, cancel := p.operationContext(r)
		defer cancel()
		j, err := p.backup.store.Job(ctx, job)
		if err != nil {
			p.fail(w, r, v, "operation.draft", err)
			return
		}
		if j.Command.Resource.Engine == "probe" {
			p.redirect(w, r, probeDefinitionURL(j.Command.Node, j.Command.Resource.Instance))
			return
		}
		if !nativeRecordForm(j.Command.Resource) {
			p.redirect(w, r, nativeResourceCatalogURL(j.Command.Node, j.Command.Resource.Key()))
			return
		}
		fillOperationForm(v.Ops, j.Command)
		v.Ops.Form["action"] = "inspect"
	} else if s.Human == nil && !r.URL.Query().Has("node") && !r.URL.Query().Has("engine") {
		// A node (including the empty new-operation picker), an engine or a job
		// enters the existing draft directly. The bare tab is a read-only list.
		p.nativeActionList(r, s, &v)
	}
	p.render(w, r, v, 200)
}

// Keep catalog filtering separate from the editor's engine and node parameters.
// A failed supplemental read must leave the manual workflow usable.
func (p *panel) nativeActionList(r *http.Request, s panelSession, v *panelPage) {
	values, err := url.ParseQuery(r.URL.RawQuery)
	for key, field := range map[string]string{"native": "engine", "native_node": "node"} {
		if selected, ok := values[key]; ok {
			values[field] = selected
			values.Del(key)
		}
	}
	q, err := parseOperationQuery(values, err, "resources")
	if err != nil || (q.Engine != "" && q.Engine != "stl" && q.Engine != "backhaul" && q.Engine != "frp") {
		v.InventoryInstancesFailed = true
		return
	}
	ctx, cancel := p.operationContext(r)
	defer cancel()
	page, err := p.backup.store.ReadMonitoringInstances(ctx, q)
	if err != nil {
		v.InventoryInstancesFailed = true
		return
	}
	v.Ops.MonitoringInstances, v.Ops.Query, v.Ops.AsOf = &page, q, page.AsOf
	if page.NextCursor != "" {
		next := q.Values()
		next.Del("engine")
		next.Del("node")
		if q.Engine != "" {
			next.Set("native", q.Engine)
		}
		if q.Node != "" {
			next.Set("native_node", q.Node)
		}
		next.Set("cursor", page.NextCursor)
		v.Ops.Next = "?" + next.Encode()
	}
	ids := make([]string, 0, len(page.Items))
	for _, row := range page.Items {
		ids = append(ids, row.Node)
	}
	p.loadInventoryLabels(ctx, v, s, ids)
}

func fillOperationForm(o *panelOperations, c protocol.Command) {
	r := c.Resource
	f := o.Form
	o.Engine = r.Engine
	f["node"] = c.Node
	f["instance"] = r.Instance
	f["action"] = c.Action
	if l := r.Link; l != nil {
		fillPlainSTLFields(f, *l)
	}
	if b := r.Backhaul; b != nil {
		f["role"], f["transport"], f["tunnel"], f["credential"] = b.Role, b.Transport, b.Tunnel, b.Credential
		if b.UDP {
			f["accept_udp"] = "yes"
		}
		if b.TLS != nil {
			f["certificate"], f["private_key"] = b.TLS.Certificate, b.TLS.Key
		}
		for k, values := range backhaulOptionValues(*b) {
			f[k] = values[0]
		}
		o.BackhaulMappings = backhaulMappingRows(*b)
	}
	if r.FRP != nil {
		fillFRPOperationForm(o, *r.FRP)
	}
	if a := r.Address; a != nil {
		f["ip"] = a.IP
	}
	if b := r.Route; b != nil {
		f["link_id"], f["source"], f["destination"] = b.LinkID, b.Source, b.Destination
		f["attachment_kind"] = "stl-link"
		if b.AttachmentRef != nil {
			f["attachment_kind"], f["attachment_engine"], f["attachment_instance"] = "typed", b.AttachmentRef.Engine, b.AttachmentRef.Instance
		}
		if b.Metric != nil {
			f["metric"] = fmt.Sprint(*b.Metric)
		}
	}
}
func parseOperationForm(o *panelOperations, r *http.Request) (protocol.Command, error) {
	return parseNativeOperationForm(o, r.PostForm)
}

func parseNativeOperationForm(o *panelOperations, values url.Values) (protocol.Command, error) {
	for _, k := range []string{"node", "instance", "action", "underlay_local", "underlay_peer", "local", "peer", "backend", "key", "udp_port", "role", "transport", "tunnel", "credential", "ip", "link_id", "attachment_kind", "attachment_engine", "attachment_instance", "source", "destination", "metric"} {
		o.Form[k] = values.Get(k)
	}
	f := o.Form
	o.Engine = values.Get("engine")
	o.DraftID = values.Get("draft_id")
	if o.DraftID == "" {
		o.DraftID = diagnostic.NewRequestID()
	}
	c := protocol.Command{ID: o.DraftID, Node: f["node"], Action: f["action"], Resource: protocol.Resource{Engine: o.Engine, Instance: f["instance"]}}
	if c.Resource.Instance == "" {
		if o.Engine == "stl" {
			c.Resource.Instance = "lnk_" + o.DraftID
		} else {
			c.Resource.Instance = o.DraftID
		}
		f["instance"] = c.Resource.Instance
	}
	number := func(k string) (*uint32, error) {
		if f[k] == "" {
			return nil, nil
		}
		n, e := strconv.ParseUint(f[k], 10, 32)
		v := uint32(n)
		return &v, e
	}
	switch o.Engine {
	case "stl":
		for _, k := range plainSTLOptionFields {
			f[k] = values.Get(k)
		}
		var err error
		c.Resource.Link, err = parsePlainSTLForm(values, "", "")
		if err != nil {
			return c, err
		}
	case "backhaul":
		for _, k := range []string{"accept_udp", "certificate", "private_key"} {
			f[k] = values.Get(k)
		}
		for _, role := range []string{protocol.BackhaulServer, protocol.BackhaulClient} {
			for _, field := range backhaulRoleFields(role) {
				f[field.Key] = values.Get(field.Key)
			}
		}
		o.BackhaulMappings, _ = nativeFormRows(values, backhaulMappingFields)
		var err error
		c.Resource.Backhaul, err = parseBackhaulForm(values, f["transport"], f["role"], f["tunnel"], f["credential"])
		if err != nil {
			return c, err
		}
	case "frp":
		spec, err := parseFRPOperationForm(o, values)
		if err != nil {
			return c, err
		}
		c.Resource.FRP = &spec
	case "address":
		c.Resource.Address = &protocol.LogicalAddress{IP: f["ip"]}
	case "route":
		m, e := number("metric")
		if e != nil {
			return c, diagnostic.WithDetail("operations.spec.metric", "validation", "invalid route metric", e)
		}
		c.Resource.Route = &protocol.RouteBinding{Source: f["source"], Destination: f["destination"], Metric: m}
		switch f["attachment_kind"] {
		case "", "stl-link":
			c.Resource.Route.LinkID = f["link_id"]
		case "typed":
			c.Resource.Route.AttachmentRef = &protocol.AttachmentRef{Engine: f["attachment_engine"], Instance: f["attachment_instance"]}
		default:
			return c, panelError("attachment", "Select an attachment identity.")
		}
	default:
		return c, panelError("engine", "Select an implemented native engine.")
	}
	return c, nil
}
func operationSignature(key, raw string) string {
	h := hmac.New(sha256.New, []byte(key))
	h.Write([]byte("nodrix/operation-preview/v1\x00" + raw))
	return hex.EncodeToString(h.Sum(nil))
}
func setPrepared(o *panelOperations, c protocol.Command, raw, signature string) {
	fillOperationForm(o, c)
	o.DraftID = c.ID
	spec, _ := json.MarshalIndent(c.Resource, "", "  ")
	o.Prepared = &c
	o.PreparedJSON = raw
	o.Signature = signature
	o.ResourceJSON = string(spec)
	o.TargetResourceJSON = ""
	if target := c.ConfigurationTarget(); target != nil {
		raw, _ := json.MarshalIndent(target, "", "  ")
		o.TargetResourceJSON = string(raw)
	}
}

// A rejection of this request does not establish absence of an earlier
// admitted request. Unclassified storage/transport/commit errors are
// conservatively uncertain; no automatic new operation is constructed.
func submissionOutcome(err error) string {
	if errors.Is(err, controller.ErrConflict) || errors.Is(err, controller.ErrDenied) {
		return "submission_rejected"
	}
	switch diagnostic.Describe(err).Class {
	case "validation", "invalid_json", "conflict", "denied":
		return "submission_rejected"
	default:
		return "submission_uncertain"
	}
}

func (p *panel) operationalPreview(w http.ResponseWriter, r *http.Request, s panelSession) {
	if !panelForm(w, r, s) {
		return
	}
	v, ok := p.livePage(w, r, s, "operation_new")
	if !ok {
		return
	}
	c, err := parseOperationForm(v.Ops, r)
	if err == nil {
		ctx, cancel := p.operationContext(r)
		defer cancel()
		c, err = p.backup.store.PreviewOperation(ctx, c, "panel-owner:"+p.cfg.Owner)
	}
	if err != nil {
		p.fail(w, r, v, "operation.preview", err)
		return
	}
	raw, _ := json.Marshal(c)
	setPrepared(v.Ops, c, string(raw), operationSignature(s.ViewKey, string(raw)))
	p.render(w, r, v, 200)
}

// Prepare from the retained verified inspection, not a user-supplied
// specification or revision. Submission uses the ordinary signed preview.
func (p *panel) operationalLifecyclePreview(w http.ResponseWriter, r *http.Request, s panelSession) {
	if !panelForm(w, r, s) {
		return
	}
	v, ok := p.livePage(w, r, s, "operation_new")
	if !ok {
		return
	}
	ctx, cancel := p.operationContext(r)
	defer cancel()
	c, err := p.backup.store.PreviewInstanceLifecycle(ctx, controller.InstanceLifecyclePreview{
		InspectionID: r.PathValue("id"), OperationID: r.PostForm.Get("id"), Action: r.PostForm.Get("action"),
	}, "panel-owner:"+p.cfg.Owner)
	if err != nil {
		p.fail(w, r, v, "lifecycle.preview", err)
		return
	}
	raw, _ := json.Marshal(c)
	setPrepared(v.Ops, c, string(raw), operationSignature(s.ViewKey, string(raw)))
	p.render(w, r, v, 200)
}

func (p *panel) operationalSubmit(w http.ResponseWriter, r *http.Request, s panelSession) {
	if !panelForm(w, r, s) {
		return
	}
	v, ok := p.livePage(w, r, s, "operation_new")
	if !ok {
		return
	}
	raw := r.PostForm.Get("prepared")
	sig := r.PostForm.Get("signature")
	var c protocol.Command
	if !hmac.Equal([]byte(operationSignature(s.ViewKey, raw)), []byte(sig)) || json.Unmarshal([]byte(raw), &c) != nil {
		p.fail(w, r, v, "operation.submit", diagnostic.Known("preview.signature", "validation", errors.New("review the operation again before submitting")))
		return
	}
	setPrepared(v.Ops, c, raw, sig)
	if r.PostForm.Get("confirm") != "yes" {
		v.Ops.SubmissionOutcome = "submission_rejected"
		p.fail(w, r, v, "operation.submit", diagnostic.Known("preview.confirm", "validation", errors.New("confirm the exact prepared operation")))
		return
	}
	ctx, cancel := p.operationContext(r)
	defer cancel()
	if err := p.backup.store.SubmitPrepared(ctx, c, "panel-owner:"+p.cfg.Owner); err != nil {
		v.Ops.SubmissionOutcome = submissionOutcome(err)
		p.fail(w, r, v, "operation.submit", err)
		return
	}
	p.flash(r, "job", "operation_queued", c.ID)
	p.redirect(w, r, "/operations/"+url.PathEscape(c.ID))
}

// Echo only attempted known filter fields, not arbitrary unknown query
// parameters; even malformed encoding remains visible as escaped text.
func attemptedBrowseFilters(raw string) string {
	var fields []string
	for _, field := range strings.Split(raw, "&") {
		key, _, _ := strings.Cut(field, "=")
		decoded, err := url.QueryUnescape(key)
		if err != nil {
			continue
		}
		switch decoded {
		case "q", "node", "engine", "state", "limit", "cursor", "group", "role":
			fields = append(fields, field)
		}
	}
	return strings.Join(fields, " & ")
}

func panelNodeState(n protocol.NodeInventory) string {
	if n.Revoked {
		return "revoked"
	}
	if !n.Enrolled {
		return "not_enrolled"
	}
	if n.WriterGeneration != n.ControllerWriterGeneration {
		return "historical_writer"
	}
	return "enrolled"
}
func panelPercent(v *float64) string {
	if v == nil {
		return "—"
	}
	return fmt.Sprintf("%.1f%%", *v*100)
}
func capacityValue(v evidence.CapacityUsage) string {
	if v.UsedBytes == nil || v.TotalBytes == nil {
		return "—"
	}
	return panelBytes(*v.UsedBytes) + " / " + panelBytes(*v.TotalBytes)
}
func panelEngine(resource string) string { engine, _, _ := strings.Cut(resource, ":"); return engine }

func (p *panel) flash(r *http.Request, page, key, id string) {
	c, err := r.Cookie("nodrix-session")
	if err != nil {
		return
	}
	h := sha256.Sum256([]byte(c.Value))
	p.mu.Lock()
	defer p.mu.Unlock()
	s, ok := p.sessions[h]
	if !ok || !s.Expires.After(time.Now()) {
		return
	}
	s.NoticePage, s.NoticeKey, s.NoticeID = page, key, id
	p.sessions[h] = s
}
func (p *panel) takeFlash(r *http.Request, v *panelPage) {
	c, err := r.Cookie("nodrix-session")
	if err != nil {
		return
	}
	h := sha256.Sum256([]byte(c.Value))
	p.mu.Lock()
	defer p.mu.Unlock()
	s, ok := p.sessions[h]
	if !ok || s.NoticePage != v.Page || !s.Expires.After(time.Now()) {
		return
	}
	if (v.Page == "job" && (v.Ops == nil || v.Ops.Job == nil || v.Ops.Job.Command.ID != s.NoticeID)) ||
		(v.Page == "node" && (v.Ops == nil || v.Ops.Node == nil || v.Ops.Node.Node != s.NoticeID)) ||
		(v.Page == "human_job" && (v.HumanView == nil || v.HumanView.Job == nil || v.HumanView.Job.Command.ID != s.NoticeID)) ||
		(v.Page == "human_node" && (v.HumanView == nil || v.HumanView.Node == nil || v.HumanView.Node.Node != s.NoticeID)) ||
		(v.Page == "service_edit" && (v.Ops == nil || v.Ops.Service == nil || v.Ops.Service.Record.ID != s.NoticeID)) {
		return
	}
	v.Notice, v.NoticeID = panelText(v.Lang, s.NoticeKey), s.NoticeID
	s.NoticePage, s.NoticeKey, s.NoticeID = "", "", ""
	p.sessions[h] = s
}

func (p *panel) operationalRepairPreview(w http.ResponseWriter, r *http.Request, s panelSession) {
	if !panelForm(w, r, s) {
		return
	}
	v, ok := p.livePage(w, r, s, "operation_new")
	if !ok {
		return
	}
	sel, err := readInspectSelection(r.PostForm)
	ctx, cancel := p.operationContext(r)
	defer cancel()
	var command protocol.Command
	if err == nil {
		command, err = p.backup.store.SelectedRepairCommand(ctx, sel, r.PostForm.Get("repair_revision"))
	}
	if err == nil {
		command, err = p.backup.store.PreviewOperation(ctx, command, "panel-owner:"+p.cfg.Owner)
	}
	if err != nil {
		p.fail(w, r, v, "repair.preview", err)
		return
	}
	raw, _ := json.Marshal(command)
	setPrepared(v.Ops, command, string(raw), operationSignature(s.ViewKey, string(raw)))
	p.render(w, r, v, http.StatusOK)
}

func (p *panel) operationalTuningPreview(w http.ResponseWriter, r *http.Request, s panelSession) {
	if !panelForm(w, r, s) {
		return
	}
	v, ok := p.livePage(w, r, s, "operation_new")
	if !ok {
		return
	}
	request, err := readNativeTuning(r.PostForm)
	ctx, cancel := p.operationContext(r)
	defer cancel()
	var command protocol.Command
	if err == nil {
		command, err = p.backup.store.SelectedSTLTuningCommand(ctx, r.PathValue("id"), r.PostForm.Get("id"), request)
	}
	if err == nil {
		command, err = p.backup.store.PreviewOperation(ctx, command, "panel-owner:"+p.cfg.Owner)
	}
	if err != nil {
		p.fail(w, r, v, "tuning.preview", err)
		return
	}
	raw, _ := json.Marshal(command)
	setPrepared(v.Ops, command, string(raw), operationSignature(s.ViewKey, string(raw)))
	p.render(w, r, v, http.StatusOK)
}

// panelDisplayedJobCounts summarizes only the already-authorized, filtered
// page. It is not a fleet-wide aggregate and performs no additional read.
func panelDisplayedJobCounts(jobs []controller.OperationSummary) []controller.OperationalCount {
	counts := make(map[string]int64)
	for _, job := range jobs {
		counts[job.State]++
	}
	states := make([]string, 0, len(counts))
	for state := range counts {
		states = append(states, state)
	}
	sort.Slice(states, func(i, j int) bool {
		needsReview := func(state string) bool { return state == "rejected" || state == "uncertain" }
		if needsReview(states[i]) != needsReview(states[j]) {
			return needsReview(states[i])
		}
		return states[i] < states[j]
	})
	result := make([]controller.OperationalCount, 0, len(states))
	for _, state := range states {
		result = append(result, controller.OperationalCount{State: state, Count: counts[state]})
	}
	return result
}
