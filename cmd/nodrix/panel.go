package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"errors"
	"fmt"
	"html/template"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/AChWorks/nodrix/internal/recovery"
	"github.com/alexedwards/argon2id"
)

//go:embed panel_assets/*
var panelAssets embed.FS

type panelSession struct {
	Human                           *controller.HumanAccessSession
	HumanID                         string
	HumanPrepared                   map[string]panelHumanPrepared
	OnboardingAuth                  map[string]panelOnboardingAuth
	CSRF, ViewKey                   string
	Expires                         time.Time
	NoticePage, NoticeKey, NoticeID string
}

type panelCatalogChoice = controller.RecoveryCatalogSelection

type panelScheduleView struct {
	Name, Frequency, AtUTC, Weekday       string
	Clock                                 controller.BackupSchedule
	ID, Catalog, Interval, Timeout, Scope string
	Paused                                bool
	NextDue                               time.Time
}
type panelDestinationView struct {
	Name                                                               string
	ID, Schedule, Chat, Server, Check, Retry, Timeout, CaptionLanguage string
	Evidence                                                           controller.TelegramDestinationEvidence
	PartBytes, MaxBytes                                                uint64
	Thread, Topic                                                      *int64
	Paused                                                             bool
}

// These observations are local to the failed request. The catalog is the
// source of durable history even when publication fails after a file removal.
type panelCleanupAttempt struct {
	ID, State          string
	ObservedItem       *controller.BackupRetentionItem
	ObservedCompletion *controller.BackupRetentionCompletion
}

type panelRetentionView struct {
	ID, Catalog, Interval, Timeout, Age string
	Count                               *int
	Paused                              bool
}
type panelPage struct {
	Inventory    *panelInventory
	UpdateReturn string
	DailyAlerts  *dailyAlertView
	Timers       panelTimers
	Daily        *dailySettings

	EntryRow                                               missingBackhaulEntry
	SessionDuration, SessionInput                          string
	TelemetryRetention                                     *panelTelemetryRetentionView
	NodeFleet                                              *controller.NodeFleetSnapshot
	NodeFleetFailed                                        bool
	NodeSummary                                            *controller.NodeSummary
	EngineDiscovery                                        *controller.BrowsePage[controller.MonitoringInstanceDiscovery]
	EngineDiscoveryNext                                    string
	EngineDiscoveryFailed                                  bool
	InventoryInstances                                     map[inventoryKey]*controller.MonitoringInstance
	InventoryInstancesFailed                               bool
	Human                                                  bool
	ReadNavigation                                         bool
	HumanView                                              *panelHumanView
	Access                                                 *panelAccessView
	Onboarding                                             *panelOnboardingView
	Ops                                                    *panelOperations
	PolicyAttempt                                          *panelPolicyAttempt
	NoticeID                                               string
	ViewState, ViewSignature, FailureStage, FailureClass   string
	CatalogPath                                            string
	LanguageEN, LanguageFA                                 string
	RetentionAge                                           string
	RetentionDigest, RetentionCutoff, RetentionCount       string
	CleanupAttempt                                         *panelCleanupAttempt
	RetentionOperations                                    []controller.BackupRetentionOperation
	HistoryUnavailable                                     bool
	StorageIncomplete                                      bool
	IncompleteImports                                      []string
	NewSchedule                                            panelScheduleView
	NewDestination                                         panelDestinationView
	NewRetention                                           panelRetentionView
	Lang, Dir, Page, CSRF, Owner, Notice, Error, RequestID string
	Offline                                                bool
	Catalogs                                               []panelCatalogChoice
	Catalog                                                string
	BackupQuery                                            string
	CatalogObserved                                        bool
	RecoveryList                                           panelRecoveryList
	Overview                                               controller.BackupCatalogOverview
	LastBackup                                             *controller.BackupEntry
	Backup                                                 *controller.BackupEntry
	Deliveries                                             []controller.BackupDeliveryEntry
	DeliveriesObserved                                     bool
	Schedules                                              []panelScheduleView
	Destinations                                           []panelDestinationView
	Retention                                              []panelRetentionView
	Revision                                               string
	Applying                                               bool
	Uncertain                                              bool
	ErrorGuidance                                          string
	SettingsErrors                                         []string
	ConfigWritable                                         bool
	ConfigError                                            string
	DatabaseStorage                                        *controller.ControllerStorageUsage
	BackupStorage                                          *controller.BackupStorageUsage
	RetentionPreview                                       *controller.BackupRetentionPreview
	Imports                                                []panelImport
	Import                                                 *panelImport
	Plans                                                  []panelPlanSummary
	Plan                                                   *operatorRecoveryPlan
	PlanID, TargetConfig                                   string
	Report                                                 *recoveryReconciliation
	RecordPresent, SourceRunning, LocalSuccessor           bool
	Restore                                                *controller.RestoreOperation
	Writer                                                 *controller.RecoveryWriterStatus
	Endpoint, Listen, TLSMode                              string
	SelectedTarget                                         string
}

type panel struct {
	humanAccess *controller.HumanAccess
	accessNames []string
	loginSlots  chan struct{}
	ctx         context.Context
	cfg         panelConfig
	backup      *backupManager
	target      string
	template    *template.Template
	mux         *http.ServeMux
	relayMu     sync.Mutex
	mu          sync.Mutex
	sessions    map[[32]byte]panelSession
	lifetime    time.Duration
	nextPrune   time.Time
	secure      bool
}

func panelPrefixFamily(prefix string) string {
	_, network, err := net.ParseCIDR(prefix)
	if err != nil {
		return "—"
	}
	if len(network.IP) == net.IPv4len {
		return "IPv4"
	}
	return "IPv6"
}

func newPanelTemplateWithContact(window time.Duration) (*template.Template, error) {
	nodeContact := func(n protocol.NodeInventory, epoch string, at time.Time) string {
		return panelNodeContact(n, epoch, at, window)
	}
	funcs := template.FuncMap{
		"updateLabel":                  guidedLabel,
		"dateOptions":                  panelDateOptions,
		"registrationExpiryForm":       registrationExpiryForm,
		"sshEndpointView":              sshEndpointView,
		"pathOfferedBytes":             pathOfferedBytes,
		"pathResult":                   pathDirectionResult,
		"pathJitter":                   pathJitter,
		"pathRTT":                      pathRTT,
		"pathLoss":                     pathLoss,
		"pathComparisons":              pathComparisons,
		"serviceAttachURL":             serviceAttachURL,
		"serviceEditURL":               serviceEditURL,
		"serviceBase":                  serviceBase,
		"serviceRoleKey":               serviceRoleKey,
		"serviceSocket":                serviceSocket,
		"serviceEditLink":              serviceEditLink,
		"serviceAttachLink":            serviceAttachLink,
		"serviceAttachNewLink":         serviceAttachNewLink,
		"selectionJSON":                selectionJSON,
		"connectionBackhaulFields":     connectionBackhaulFields,
		"connectionAddressOptions":     connectionAddressOptions,
		"connectionAddressList":        connectionAddressList,
		"connectionSuggestionField":    connectionSuggestionField,
		"connectionOrigin":             connectionOrigin,
		"connectionFieldLabelKey":      connectionFieldLabelKey,
		"connectionEndpointHelpKey":    connectionEndpointHelpKey,
		"connectionTransferEndpoints":  connectionTransferEndpoints,
		"connectionHasTransfer":        connectionHasTransfer,
		"connectionOptions":            func(v ...string) []string { return v },
		"connectionURL":                connectionURL,
		"qualityValue":                 qualityValue,
		"historyFilterDate":            historyFilterDate,
		"connectionPairGroups":         connectionPairGroups,
		"localChecks":                  localChecks,
		"connectionBase":               connectionBase,
		"connectionLink":               connectionLink,
		"connectionServiceURL":         connectionServiceURL,
		"connectionMemberDiagnosisURL": connectionMemberDiagnosisURL,
		"connectionCanRetry":           connectionCanRetry,
		"humanConnectionCanCorrect":    humanConnectionCanCorrect,
		"humanLifecycleAvailable":      humanLifecycleAvailable,
		"humanConnectionServiceURL":    humanConnectionServiceURL,
		"connectionRejected":           connectionRejected,
		"correctionMembers":            correctionMembers,
		"correctionFieldValue":         correctionFieldValue,
		"correctionRetrySelected":      correctionRetrySelected,
		"correctionDependencySelected": correctionDependencySelected,
		"stlPlainModes":                protocol.STLPlainModes,
		"backhaulTransports":           protocol.NativeBackhaulTransports,
		"connectionResourceJSON":       connectionResourceJSON,
		"isBackhaulTransfer":           isBackhaulTransfer,
		"connectionTLS":                connectionTLS,
		"stlModeGRE":                   stlModeGRE,
		"connectionSTLModes":           connectionSTLModes,
		"connectionQuickMode":          connectionQuickMode,
		"connectionCarrierMode":        connectionCarrierMode,
		"connectionCarrierFields":      connectionCarrierFields,
		"connectionCommandJSON":        connectionCommandJSON,
		"connectionReviewMember":       connectionReviewMember,
		"connectionReviewDisposition":  connectionReviewDisposition,
		"nativeEngineLabel":            nativeEngineLabel,
		"nativeEngineModeLabel":        nativeEngineModeLabel,
		"nativeTransferLabel":          nativeTransferLabel,
		"stlModeUDPPorts":              stlModeUDPPorts,
		"dict": func(values ...any) map[string]any {
			m := map[string]any{}
			for i := 0; i+1 < len(values); i += 2 {
				m[values[i].(string)] = values[i+1]
			}
			return m
		},

		"policyField":                  panelPolicyField,
		"policyOpen":                   panelPolicyOpen,
		"engines":                      nativeOperationEngines,
		"jobStates":                    func() []string { return []string{"queued", "dispatched", "verified", "rejected", "uncertain"} },
		"pickerActions":                func() []string { return []string{"inspect", "ensure", "start", "stop", "restart", "remove"} },
		"opActions":                    nativeOperationActions,
		"telemetryKind":                protocol.TelemetryKind,
		"nativeRecordForm":             nativeRecordForm,
		"nativeResourceCatalogURL":     nativeResourceCatalogURL,
		"operationFormValues":          operationFormValues,
		"stlFieldName":                 stlFieldName,
		"stlGREConditions":             stlGREConditions,
		"stlUDPConditions":             stlUDPConditions,
		"stlGREUDPConditions":          stlGREUDPConditions,
		"stlIPIPUDPConditions":         stlIPIPUDPConditions,
		"backhaulRoleFields":           backhaulRoleFields,
		"backhaulTLSCondition":         backhaulTLSCondition,
		"backhaulUDPCondition":         backhaulUDPCondition,
		"connectionAcceptUDP":          connectionAcceptUDP,
		"frpRouteFields":               func() []string { return frpRouteFields },
		"frpRouteTypes":                frpRouteTypes,
		"frpProxyTypes":                protocol.NativeFRPProxyTypes,
		"frpProxyTypeLabel":            frpProxyTypeLabel,
		"frpOptionFields":              frpOptionFields,
		"frpSelectionURL":              frpSelectionURL,
		"payloadText":                  func(b []byte) string { return string(b) },
		"routeOrder":                   func(index int) int { return index + 1 },
		"grantActions":                 panelGrantActions,
		"accessOperationLabel":         panelAccessOperationLabel,
		"hasAdapterReport":             func(s []string) bool { return s != nil },
		"providerFlag":                 panelProviderFlag,
		"engineName":                   func(lang, kind string) string { return panelText(lang, "engine_"+kind) },
		"prefixFamily":                 panelPrefixFamily,
		"nativeOptionLabel":            panelNativeOptionLabel,
		"nodeState":                    panelNodeState,
		"nodeURL":                      panelNodeURL,
		"sampleAge":                    panelSampleAge,
		"nodeName":                     panelNodeName,
		"pathBitrate":                  panelBitrate,
		"pathNodeName":                 panelPathNodeName,
		"nodeLocation":                 panelNodeLocation,
		"nodeContact":                  nodeContact,
		"nodeContactWindow":            window.String,
		"nodeReportedRoute":            panelNodeReportedRoute,
		"monitoringRateResource":       monitoringRateResource,
		"incidentTimelineURL":          incidentTimelineURL,
		"incidentListURL":              incidentListURL,
		"monitoringBase":               monitoringBase,
		"monitoringCatalogURL":         monitoringCatalogURL,
		"monitoringMemberPathURL":      monitoringMemberPathURL,
		"monitoringServicePathURL":     monitoringServicePathURL,
		"monitoringServiceBindings":    monitoringServiceBindings,
		"monitoringDiagnosable":        monitoringDiagnosable,
		"monitoringComponentName":      monitoringComponentName,
		"monitoringResourceURL":        monitoringResourceURL,
		"connectionTrafficURL":         connectionTrafficURL,
		"monitoringRateURL":            monitoringRateURL,
		"monitoringRateAnchor":         controller.MonitoringRateAnchor,
		"monitoringBitrate":            panelMonitoringBitrate,
		"telemetryRuntime":             panelTelemetryRuntime,
		"telemetrySourceFields":        func() any { return telemetrySourceFields },
		"telemetryConfigurationFields": telemetryConfigurationFields,
		"telemetrySourceRows":          panelTelemetrySourceRows,
		"monitoringRateReason":         panelMonitoringReason,
		"monitoringCPUSeries":          panelMonitoringCPUSeries,
		"monitoringLinkSeries":         panelMonitoringLinkSeries,
		"overviewLinkChoices":          panelOverviewLinkChoices,
		"overviewDelivery":             overviewDelivery,
		"overviewVersion":              runningPanelVersion,
		"countTotal":                   panelCountTotal,
		"countState":                   panelCountState,
		"overviewTraffic":              panelOverviewTrafficSummary,
		"jobScopeLabel":                jobScopeLabel,
		"displayedJobCounts":           panelDisplayedJobCounts,
		"capacityTrends":               panelCapacityTrends,
		"nodeFleetEntry":               panelNodeFleetEntry,
		"nodeConnectionURL":            panelNodeConnectionURL,
		"nodePathURL":                  panelNodePathURL,
		"optionalBytes":                panelOptionalBytes,
		"percent":                      panelPercent,
		"overviewMbps": func(v *float64) string {
			if v == nil {
				return "—"
			}
			return fmt.Sprintf("%.3g", *v*8/1e6)
		},
		"fleetOrdinal":   func(i int) int { return i + 1 },
		"capacity":       capacityValue,
		"engine":         panelEngine,
		"externalMS":     func(v float64) string { return strconv.FormatFloat(v, 'f', 1, 64) },
		"externalTarget": externalTarget,
		"isCheckHost":    func(id string) bool { return id == controller.CheckHostProvider },
		"opID":           diagnostic.NewRequestID,
		"probeDuration": func(ns int64) string {
			d := time.Duration(ns)
			if d >= time.Second {
				return d.Round(time.Millisecond).String()
			}
			if d >= time.Millisecond {
				return d.Round(10 * time.Microsecond).String()
			}
			return d.String()
		},
		"elapsed":            func(ns int64) string { return time.Duration(ns).String() },
		"doctorFields":       func() []string { return doctorIdentityFields },
		"humanCanReadProbe":  humanCanReadProbe,
		"probeDetailURL":     probeDetailURL,
		"doctorIncidentsURL": doctorIncidentsURL,
		"connectionSingleCheck": func(c controller.ConnectionCheck) []controller.ConnectionCheck {
			return []controller.ConnectionCheck{c}
		},
		"monitorIntervals":  func() []string { return []string{"30s", "1m", "5m", "15m"} },
		"connectionEngines": connectionEngines,
		"monitorMethods":    func() []string { return monitorMethods },
		"monitorHint":       monitorHint,
		"probeKinds":        func() []string { return []string{"icmp", "tcp", "udp_echo", "tls", "http", "https", "dns"} },
		"probeLayers":       func() []string { return []string{"reachability", "underlay", "overlay", "endpoint", "application"} },
		"probeProtocolFields": func() []string {
			return []string{"probe_target_id", "probe_bind_address", "probe_interface"}
		},
		"probeSourceFields":     func() []string { return []string{"source_group", "source_country", "source_network", "source_asn"} },
		"probeTargetFields":     func() []string { return []string{"target_group", "target_country", "target_network", "target_asn"} },
		"extraDependencyFields": func() []string { return additionalDependencyFields },
		"probeDependencyFields": func() []string {
			return []string{"service_id", "service_revision", "path_id", "path_revision", "dependency_node", "dependency_epoch", "dependency_resource", "dependency_fence", "dependency_digest"}
		},
		"t":                panelText,
		"pageTitle":        panelPageTitle,
		"status":           panelStatus,
		"destinationLabel": panelDestinationLabel,
		"deliveryLabel":    panelDeliveryLabel,
		"bytes":            panelBytes,
		"storageBytes":     panelStorageBytes,
		"date": func(t time.Time) string {
			if t.IsZero() {
				return "—"
			}
			return t.UTC().Format("2006-01-02 15:04:05 UTC")
		},
		"scope":            panelHistoryScope,
		"archiveName":      panelArchiveName,
		"archiveAvailable": panelArchiveAvailable,
		"scheduleDays":     func() []string { return []string{"bk_sun", "bk_mon", "bk_tue", "bk_wed", "bk_thu", "bk_fri", "bk_sat"} },
		"weekdayNumber":    strconv.Atoi,
		"dayIndex":         func(i int) string { return strconv.Itoa(i) },
		"reportSections":   panelReportSections,
		"backupFailures":   panelBackupFailures,
		"stateGuide":       panelStateGuidance,
		"failureGuide":     panelFailureGuidance,
		"findingAction":    panelFindingAction,

		"accessExpiry": panelAccessExpiry,
		"partCount": func(a controller.BackupDeliveryEntry) uint64 {
			if a.Intent == nil || a.Intent.Multipart == nil {
				return 0
			}
			return a.Intent.Multipart.Set.Count()
		},
	}
	registerMonitorTemplates(funcs)
	return template.New("panel").Funcs(funcs).ParseFS(panelAssets, "panel_assets/panel.html", "panel_assets/login.html", "panel_assets/settings.html", "panel_assets/daily_updates.html", "panel_assets/guided_updates.html", "panel_assets/daily_alerts.html", "panel_assets/panel_icons.html", "panel_assets/operations.html", "panel_assets/overview.html", "panel_assets/overview_board.html", "panel_assets/operation_views.html", "panel_assets/recovery.html", "panel_assets/storage.html", "panel_assets/nodes.html", "panel_assets/monitoring_fleet.html", "panel_assets/monitoring_catalog.html", "panel_assets/quality.html", "panel_assets/monitoring_operations.html", "panel_assets/monitoring_rates.html", "panel_assets/monitoring_runtime.html", "panel_assets/monitoring_configuration.html", "panel_assets/monitoring_retention.html", "panel_assets/capabilities.html", "panel_assets/reachability.html", "panel_assets/probe_definitions.html", "panel_assets/path_qualification.html", "panel_assets/frp.html", "panel_assets/onboarding.html", "panel_assets/access.html", "panel_assets/catalog.html", "panel_assets/connections.html", "panel_assets/native_engine_forms.html", "panel_assets/configuration_edit.html", "panel_assets/human_access.html", "panel_assets/management_paths.html")
}

func newPanel(ctx context.Context, c panelConfig, b *backupManager, target string) (http.Handler, error) {
	life, err := c.lifetime()
	if err != nil {
		return nil, err
	}
	policy := controller.DefaultDiscoveryPolicy()
	if b != nil && b.store != nil {
		policy = b.store.DiscoveryPolicy()
	}
	t, err := newPanelTemplateWithContact(policy.ContactMaxAge)
	if err != nil {
		return nil, diagnostic.Wrap("panel.template", err)
	}
	p := &panel{ctx: ctx, cfg: c, backup: b, target: target, template: t, mux: http.NewServeMux(), sessions: make(map[[32]byte]panelSession), lifetime: life, secure: c.Cert != "" || c.ACMEDomain != ""}
	if b != nil && b.store != nil {
		p.humanAccess, err = b.store.NewHumanAccess(func() []string { return b.catalogPaths(c.Catalog) })
		if err != nil {
			return nil, diagnostic.Wrap("panel.human.catalog", err)
		}
		p.accessNames, err = b.store.AccessOperationNames()
		if err != nil {
			return nil, diagnostic.Wrap("panel.access.catalog", err)
		}
	}
	workers := c.LoginWorkers
	if workers == 0 {
		workers = 2
	}
	p.loginSlots = make(chan struct{}, workers)
	origin, _ := c.origin()
	directTLS := c.Cert != "" || c.ACMEDomain != ""
	var trusted []*net.IPNet
	for _, raw := range c.TrustedIngress {
		_, network, e := net.ParseCIDR(raw)
		if e != nil {
			return nil, panelError("ingress", "Invalid trusted ingress network.")
		}
		trusted = append(trusted, network)
	}

	if origin != nil && origin.Scheme == "https" {
		p.secure = true
	}
	if err = p.initSessions(); err != nil {
		return nil, err
	}
	p.operationalRoutes()
	p.mux.HandleFunc("GET /v1/node-enrollment/{id}", p.independentExchange)
	p.mux.HandleFunc("POST /v1/node-enrollment/{id}", p.independentExchange)
	p.humanRoutes()
	p.mux.HandleFunc("POST /view-language", p.withOwner(p.viewLanguage))
	p.mux.HandleFunc("GET /assets/Vazirmatn.woff2", p.asset("Vazirmatn.woff2", "font/woff2"))
	p.mux.HandleFunc("GET /{$}", p.home)
	p.mux.HandleFunc("GET /login", p.loginPage)
	p.mux.HandleFunc("POST /login", p.login)
	p.mux.HandleFunc("POST /logout", p.withSession(p.withPanelForm(p.logout)))
	p.mux.HandleFunc("GET /assets/login.css", p.asset("login.css", "text/css; charset=utf-8"))
	p.mux.HandleFunc("GET /assets/login.js", p.asset("login.js", "text/javascript; charset=utf-8"))
	p.registerPanelAssets(p.mux)
	p.mux.HandleFunc("GET /assets/connection-no-script.css", p.asset("connection-no-script.css", "text/css; charset=utf-8"))
	p.mux.HandleFunc("GET /backups", p.withOwner(p.backups))
	p.mux.HandleFunc("POST /backups/create", p.withOwner(p.createBackup))
	p.mux.HandleFunc("GET /backups/{id}", p.withOwner(p.backupDetail))
	p.mux.HandleFunc("GET /backups/{id}/download", p.withOwner(p.download))
	p.mux.HandleFunc("POST /backups/{id}/restore", p.withOwner(p.importCatalogBackup))
	p.mux.HandleFunc("POST /backups/{id}/deliver", p.withOwner(p.deliver))
	p.mux.HandleFunc("GET /schedules", p.withOwner(p.schedules))
	p.mux.HandleFunc("POST /schedules", p.withOwner(p.saveSchedule))
	p.mux.HandleFunc("POST /destinations", p.withOwner(p.saveDestination))
	p.mux.HandleFunc("GET /storage", p.withOwner(p.storage))
	p.mux.HandleFunc("POST /storage/preview", p.withOwner(p.retentionPreview))
	p.mux.HandleFunc("POST /storage/apply", p.withOwner(p.retentionApply))
	p.mux.HandleFunc("POST /retention", p.withOwner(p.saveRetention))
	p.mux.HandleFunc("POST /settings/sessions", p.withOwner(p.saveSessionPolicy))
	p.mux.HandleFunc("GET /settings", p.withOwner(p.settings))
	p.mux.HandleFunc("GET /settings/updates", p.withOwner(p.updatesPage))
	p.mux.HandleFunc("POST /settings/updates", p.withOwner(p.updatesPage))
	p.mux.HandleFunc("GET /settings/alerts", p.withOwner(p.dailyAlerts))
	p.mux.HandleFunc("POST /settings/alerts", p.withOwner(p.dailyAlerts))
	p.mux.HandleFunc("POST /settings/alerts/confirm", p.withOwner(p.dailyAlerts))
	p.mux.HandleFunc("GET /settings/access", p.withOwner(p.accessList))
	p.mux.HandleFunc("GET /settings/access/{id}", p.withOwner(p.accessDetail))
	p.mux.HandleFunc("POST /settings/access/preview", p.withOwner(p.accessPreview))
	p.mux.HandleFunc("POST /settings/access/submit", p.withOwner(p.accessSubmit))
	p.mux.HandleFunc("POST /restore/catalog", p.withOwner(p.importCatalogBackup))
	p.mux.HandleFunc("GET /restore", p.withOwner(p.restoreHome))
	p.mux.HandleFunc("POST /restore/import", p.withOwner(p.importBackup))
	p.mux.HandleFunc("GET /restore/{id}", p.withOwner(p.restoreImport))
	p.mux.HandleFunc("POST /restore/{id}/plan", p.withOwner(p.planRestore))
	p.mux.HandleFunc("GET /restore/{id}/plans/{plan}", p.withOwner(p.restorePlan))
	p.mux.HandleFunc("POST /restore/{id}/plans/{plan}/apply", p.withOwner(p.applyRestore))
	p.mux.HandleFunc("POST /restore/{id}/plans/{plan}/admit", p.withOwner(p.admitNode))
	cross := http.NewCrossOriginProtection()
	var authorities []string
	if origin != nil {
		authorities = panelOriginAuthorities(origin)
		for _, host := range authorities {
			if err := cross.AddTrustedOrigin(origin.Scheme + "://" + host); err != nil {
				return nil, diagnostic.Wrap("panel.origin", err)
			}
		}
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'")
		w.Header().Set(diagnostic.RequestIDHeader, diagnostic.NewRequestID())
		hostMatches := origin == nil
		for _, host := range authorities {
			if strings.EqualFold(r.Host, host) {
				hostMatches = true
				break
			}
		}
		if !hostMatches {
			// Ingress must preserve the explicitly selected public Host.
			// Do not trust arbitrary forwarded Host/Proto headers.
			http.Error(w, "Panel endpoint host does not match the selected origin.", http.StatusBadRequest)
			return
		}
		if p.secure && r.TLS == nil {
			host, _, _ := net.SplitHostPort(r.RemoteAddr)
			ip := net.ParseIP(host)
			authorized := ip != nil && ip.IsLoopback()
			for _, network := range trusted {
				if network.Contains(ip) {
					authorized = true
				}
			}
			if directTLS || !authorized || !strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") {
				http.Error(w, "Use the configured HTTPS endpoint or trusted HTTPS ingress.", http.StatusBadRequest)
				return
			}
		}
		if err := cross.Check(r); err != nil {
			http.Error(w, "Cross-origin request rejected.", http.StatusForbidden)
			return
		}
		p.mux.ServeHTTP(w, r)
	}), nil
}

func panelBytes(n uint64) string {
	if n < 1000 {
		return fmt.Sprintf("%d B", n)
	}
	v := float64(n)
	for _, unit := range []string{"kB", "MB", "GB", "TB", "PB", "EB"} {
		v /= 1000
		if v < 999.995 || unit == "EB" {
			return strings.TrimRight(strings.TrimRight(fmt.Sprintf("%.2f", v), "0"), ".") + " " + unit
		}
	}
	return fmt.Sprint(n)
}
func panelStorageBytes(n int64) string {
	if n < 0 {
		return fmt.Sprintf("%d B", n)
	}
	return panelBytes(uint64(n))
}
func panelLang(r *http.Request) string {
	if s := r.URL.Query().Get("lang"); s == "fa" || s == "en" {
		return s
	}
	if c, e := r.Cookie("nodrix-lang"); e == nil && (c.Value == "fa" || c.Value == "en") {
		return c.Value
	}
	if strings.HasPrefix(strings.ToLower(r.Header.Get("Accept-Language")), "fa") {
		return "fa"
	}
	return "en"
}
func (p *panel) page(r *http.Request, s panelSession, name string) panelPage {
	lang := panelLang(r)
	dir := "ltr"
	if lang == "fa" {
		dir = "rtl"
	}
	q := r.URL.Query()
	q.Set("lang", "en")
	en := "?" + q.Encode()
	q.Set("lang", "fa")
	fa := "?" + q.Encode()
	actor := p.cfg.Owner
	if s.Human != nil {
		actor = s.HumanID
	}
	var updateReturn string
	if name == "login" {
		if id := r.URL.Query().Get("update"); protocol.ValidID(id) {
			updateReturn = id
		}
	}
	return panelPage{UpdateReturn: updateReturn, LanguageEN: en, LanguageFA: fa, Lang: lang, Dir: dir, Page: name, CSRF: s.CSRF, Owner: actor, Human: s.Human != nil, Offline: p.backup == nil, SelectedTarget: p.target}
}
func (p *panel) render(w http.ResponseWriter, r *http.Request, v panelPage, status int) {
	if status == http.StatusOK && r.Method == "GET" {
		p.takeFlash(r, &v)
	}
	if q := r.URL.Query().Get("lang"); q == "fa" || q == "en" {
		http.SetCookie(w, &http.Cookie{Name: "nodrix-lang", Value: q, Path: "/", SameSite: http.SameSiteLaxMode, Secure: p.secure})
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if v.RequestID == "" {
		v.RequestID = w.Header().Get(diagnostic.RequestIDHeader)
	}
	v.Timers = p.cfg.panelTimers
	p.prepareLanguageView(r, &v, status)
	v.ReadNavigation = r.Method == http.MethodGet && status == http.StatusOK && v.CSRF != ""
	var rendered bytes.Buffer
	if err := p.template.ExecuteTemplate(&rendered, "panel.html", v); err != nil {
		slog.Error("panel render failed", diagnostic.Describe(err).Attrs()...)
		http.Error(w, "Panel rendering failed; inspect the request reference.", http.StatusInternalServerError)
		return
	}
	w.WriteHeader(status)
	_, _ = rendered.WriteTo(w)
}
func (p *panel) fail(w http.ResponseWriter, r *http.Request, v panelPage, stage string, err error) {
	if v.Page == "storage" && v.BackupStorage == nil && r.Method == http.MethodPost {
		if v.Catalog == "" && r.URL.Path == "/retention" {
			_, _ = p.catalog(&v, "")
		}
		_ = p.observeStorage(r, &v)
	}
	if errors.Is(err, controller.ErrBrowseQuery) {
		err = diagnostic.Known("operations.query", "validation", controller.ErrBrowseQuery)
	}
	d := diagnostic.Describe(diagnostic.Wrap("panel."+stage, err))
	v.Error = d.String()
	if key := serviceValidationKey(d.Stage, d.Class); key != "" {
		v.Error = panelText(v.Lang, key)
	}
	if row := backhaulEntryRow(err); row > 0 {
		v.EntryRow = row
		v.Error = row.message(v.Lang)
	}
	if key := connectionBatchError(d.Stage, d.Class); key != "" {
		v.Error = panelText(v.Lang, key)
	}
	if connectionExistingEndpointMissing(d.Stage, d.Class) {
		v.Error = panelText(v.Lang, "connection_existing_endpoint_missing")
	}
	if strings.HasSuffix(d.Stage, "creation.preview.bind_conflict") && d.Class == "validation" {
		v.Error = panelText(v.Lang, "connection_bind_conflict") + ": " + d.Cause
	}
	if d.Class == "conflict" && controller.IsCreationCleanupConflictDiagnostic(d.Cause) {
		v.Error = panelText(v.Lang, "connection_cleanup_conflict") + ": " + d.Cause
	}
	v.FailureStage, v.FailureClass = d.Stage, d.Class
	v.ErrorGuidance = viewFailureGuidance(v)
	if d.Class == "conflict" && controller.IsCreationRetainedMemberConflictDiagnostic(d.Cause) {
		v.Error = panelText(v.Lang, "selection_changed") + ": " + d.Cause
		v.ErrorGuidance = panelText(v.Lang, "connection_retained_member_guidance")
	}

	actor := "panel-owner:" + p.cfg.Owner
	if session, ok := p.session(r); ok && session.Human != nil {
		actor = "human:" + session.HumanID
	}
	slog.Warn("panel operation failed", append([]any{"request_id", w.Header().Get(diagnostic.RequestIDHeader), "actor", actor}, d.Attrs()...)...)
	p.render(w, r, v, http.StatusUnprocessableEntity)
}
func (p *panel) redirect(w http.ResponseWriter, r *http.Request, path string) {
	http.Redirect(w, r, path, http.StatusSeeOther)
}
func (p *panel) home(w http.ResponseWriter, r *http.Request) {
	s, ok := p.session(r)
	if !ok {
		p.redirect(w, r, "/login")
		return
	}
	if s.Human != nil {
		p.redirect(w, r, "/human/settings")
		return
	}
	if p.backup == nil {
		p.redirect(w, r, "/restore")
		return
	}
	p.redirect(w, r, "/overview")
}

// Production and the loopback browser fixtures load the same fixed bundle.
func (p *panel) registerPanelAssets(mux *http.ServeMux) {
	for _, name := range []string{"panel", "inventory", "monitor", "admin"} {
		mux.HandleFunc("GET /assets/"+name+".css", p.asset(name+".css", "text/css; charset=utf-8"))
		mux.HandleFunc("GET /assets/"+name+".js", p.asset(name+".js", "text/javascript; charset=utf-8"))
	}
	for _, name := range []string{"overview", "overview_board", "overview_charts"} {
		mux.HandleFunc("GET /assets/"+name+".css", p.asset(name+".css", "text/css; charset=utf-8"))
	}
}
func (p *panel) asset(name, typ string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		b, err := panelAssets.ReadFile("panel_assets/" + name)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", typ)
		w.Write(b)
	}
}
func (p *panel) loginPage(w http.ResponseWriter, r *http.Request) {
	if _, ok := p.session(r); ok {
		p.redirect(w, r, "/")
		return
	}
	p.render(w, r, p.page(r, panelSession{}, "login"), http.StatusOK)
}
func (p *panel) session(r *http.Request) (panelSession, bool) {
	c, e := r.Cookie("nodrix-session")
	if e != nil {
		return panelSession{}, false
	}
	k := sha256.Sum256([]byte(c.Value))
	p.mu.Lock()
	s, ok := p.sessions[k]
	if ok && !s.Expires.After(time.Now()) {
		delete(p.sessions, k)
		p.mu.Unlock()
		return panelSession{}, false
	}
	p.mu.Unlock()
	if ok {
		return s, true
	}
	return p.resumeLogin(r, c.Value, k)
}

// Denied logins share one response, including a session that lost
// authority during sign-in. Only the service log gets diagnostic metadata.
func (p *panel) loginFailure(w http.ResponseWriter, r *http.Request, v panelPage, stage string, err error) {
	if errors.Is(err, controller.ErrDenied) {
		v.Error = panelText(v.Lang, "invalid_login")
		p.render(w, r, v, http.StatusUnauthorized)
		return
	}
	d := diagnostic.Describe(diagnostic.Wrap("panel.login."+stage, err))
	slog.Warn("panel login unavailable", "stage", d.Stage, "class", d.Class, "error_type", d.ErrorType, "request_id", w.Header().Get(diagnostic.RequestIDHeader))
	v.Error = panelText(v.Lang, "login_unavailable")
	p.render(w, r, v, http.StatusServiceUnavailable)
}

func (p *panel) login(w http.ResponseWriter, r *http.Request) {
	if !p.readPanelForm(w, r, panelSession{}, "login") {
		return
	}
	v := p.page(r, panelSession{}, "login")
	// Evaluate the password even for an incorrect username. The stored
	// hash comes only from the protected local installation configuration.
	// Queue expensive password checks within an operator-configurable
	// resource budget; no per-user login count or fixed denial threshold.
	select {
	case p.loginSlots <- struct{}{}:
	case <-r.Context().Done():
		return
	}
	defer func() { <-p.loginSlots }()
	match, err := argon2id.ComparePasswordAndHash(r.PostForm.Get("password"), p.cfg.PasswordHash)
	if err != nil {
		p.loginFailure(w, r, v, "owner", err)
		return
	}
	var human *controller.HumanAccessSession
	id := r.PostForm.Get("owner")
	if !match || subtle.ConstantTimeCompare([]byte(id), []byte(p.cfg.Owner)) != 1 {
		if p.backup == nil || p.backup.store == nil {
			p.loginFailure(w, r, v, "human", controller.ErrDenied)
			return
		}
		ctx, cancel := p.operationContext(r)
		auth, err := p.backup.store.AuthenticateHuman(ctx, id, r.PostForm.Get("password"))
		cancel()
		if err != nil {
			p.loginFailure(w, r, v, "human", err)
			return
		}
		human = &auth
	}
	token := panelToken()
	s := panelSession{CSRF: panelToken(), ViewKey: panelToken(), Expires: time.Now().UTC().Add(p.loginLifetime()), Human: human, HumanID: id}
	if err := p.startLogin(r, token, s); err != nil {
		p.loginFailure(w, r, v, "session", err)
		return
	}
	cookie := &http.Cookie{Name: "nodrix-session", Value: token, Path: "/", HttpOnly: true, Secure: p.secure, SameSite: http.SameSiteLaxMode}
	if r.PostForm.Get("remember") == "yes" {
		cookie.Expires = s.Expires
		cookie.MaxAge = int(time.Until(s.Expires)/time.Second) + 1
	}
	http.SetCookie(w, cookie)
	if human == nil && v.UpdateReturn != "" {
		p.redirect(w, r, guidedOperationURL(v.UpdateReturn))
		return
	}
	p.redirect(w, r, "/")
}

type ownerHandler func(http.ResponseWriter, *http.Request, panelSession)

func (p *panel) withOwner(h ownerHandler) http.HandlerFunc {
	h = p.withPanelForm(h)
	return p.withSession(func(w http.ResponseWriter, r *http.Request, s panelSession) {
		if s.Human != nil {
			http.Error(w, panelText(panelLang(r), "human_owner_required"), http.StatusForbidden)
			return
		}
		h(w, r, s)
	})
}

func (p *panel) withSession(h ownerHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		s, ok := p.session(r)
		if !ok {
			if r.Method == "GET" {
				if id := r.URL.Query().Get("update"); r.URL.Path == guidedPath && protocol.ValidID(id) {
					p.redirect(w, r, "/login?update="+id)
					return
				}
				p.redirect(w, r, "/login")
			} else {
				http.Error(w, "Owner session expired; sign in and review the action before retrying.", http.StatusUnauthorized)
			}
			return
		}
		h(w, r, s)
	}
}

// Parse after the route's session and role checks.
func (p *panel) withPanelForm(h ownerHandler) ownerHandler {
	return func(w http.ResponseWriter, r *http.Request, s panelSession) {
		// Only ordinary URL-encoded forms use this budget. Leave multipart
		// restore and offline uploads on their streaming readers.
		if r.Method == http.MethodPost {
			media, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
			if media == "application/x-www-form-urlencoded" && !p.readPanelForm(w, r, s, "failed") {
				return
			}
		}
		h(w, r, s)
	}
}

// ParseForm caches the result for the action-specific CSRF check. Always
// stop on a read error, even if a valid token appears before the limit.
func (p *panel) readPanelForm(w http.ResponseWriter, r *http.Request, s panelSession, page string) bool {
	r.Body = http.MaxBytesReader(w, r.Body, p.cfg.formBytes())
	if err := r.ParseForm(); err != nil {
		v := p.page(r, s, page)
		var limit *http.MaxBytesError
		if errors.As(err, &limit) {
			v.Error = fmt.Sprintf(panelText(v.Lang, "form_too_large"), limit.Limit)
			p.render(w, r, v, http.StatusRequestEntityTooLarge)
		} else if v.Page == "login" {
			p.fail(w, r, v, "login", err)
		} else {
			http.Error(w, "Invalid form.", http.StatusBadRequest)
		}
		return false
	}
	return true
}

func panelCSRF(w http.ResponseWriter, r *http.Request, s panelSession, value string) bool {
	if s.CSRF == "" || subtle.ConstantTimeCompare([]byte(s.CSRF), []byte(value)) != 1 {
		http.Error(w, "Invalid or expired action confirmation. Reload the page.", http.StatusForbidden)
		return false
	}
	return true
}
func panelForm(w http.ResponseWriter, r *http.Request, s panelSession) bool {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "Invalid form.", http.StatusBadRequest)
		return false
	}
	return panelCSRF(w, r, s, r.PostForm.Get("csrf"))
}
func (p *panel) logout(w http.ResponseWriter, r *http.Request, s panelSession) {
	if !panelForm(w, r, s) {
		return
	}
	if c, e := r.Cookie("nodrix-session"); e == nil {
		p.mu.Lock()
		err := p.revokeLogin(sha256.Sum256([]byte(c.Value)))
		p.mu.Unlock()
		if err != nil {
			http.Error(w, "Could not complete sign out. Retry.", 503)
			return
		}
	}
	http.SetCookie(w, &http.Cookie{Name: "nodrix-session", Value: "", Path: "/", HttpOnly: true, Secure: p.secure, MaxAge: -1, SameSite: http.SameSiteLaxMode})
	p.redirect(w, r, "/login")
}

func (p *panel) catalogInGeneration(path string, g backupGeneration) bool {
	if path == p.cfg.Catalog {
		return true
	}
	for _, s := range g.schedules {
		if s.Catalog == path {
			return true
		}
	}
	for _, s := range g.retention {
		if s.Catalog == path {
			return true
		}
	}
	return false
}
func (p *panel) catalogs() []panelCatalogChoice {
	return controller.RecoveryCatalogSelections(p.backup.catalogPaths(p.cfg.Catalog))
}
func (p *panel) catalog(v *panelPage, key string) (string, error) {
	v.Catalogs = p.catalogs()
	if key == "" && len(v.Catalogs) > 0 {
		key = v.Catalogs[0].ID
	}
	for _, c := range v.Catalogs {
		if c.ID == key {
			v.Catalog = key
			v.CatalogPath = c.Path
			return c.Path, nil
		}
	}
	return "", panelError("catalog", "Select an existing configured backup catalog.")
}
func (p *panel) backupPage(r *http.Request, s panelSession, name, key string) (panelPage, string, error) {
	v := p.page(r, s, name)
	path, err := p.catalog(&v, key)
	if p.backup != nil {
		p.fillPolicies(&v)
	}
	return v, path, err
}
func (p *panel) backups(w http.ResponseWriter, r *http.Request, s panelSession) {
	v, path, err := p.backupPage(r, s, "backups", r.URL.Query().Get("catalog"))
	if err != nil {
		p.fail(w, r, v, "catalog", err)
		return
	}
	v.Overview, err = controller.InspectBackupCatalog(r.Context(), path)
	if err != nil {
		p.fail(w, r, v, "catalog", err)
		return
	}
	v.CatalogObserved = true
	imports, incomplete, importErr := p.listImports(r.Context())
	v.RecoveryList = panelCatalogSummary(v.Overview, v.Catalog, imports)
	v.RecoveryList.observeCleanup(r.Context(), path, v.Overview.Catalog.Entries)
	v.RecoveryList.Partial = importErr != nil || len(incomplete) > 0
	for i := range v.Overview.Catalog.Entries {
		if v.Overview.Catalog.Entries[i].ID == v.Overview.Catalog.LastCompletedID {
			v.LastBackup = &v.Overview.Catalog.Entries[i]
			break
		}
	}
	v.BackupQuery = r.URL.Query().Get("q")
	if q := strings.ToLower(strings.TrimSpace(v.BackupQuery)); q != "" {
		var filtered []controller.BackupEntry
		for _, e := range v.Overview.Catalog.Entries {
			hay := e.ID + " " + e.State + " " + panelArchiveName(v.Lang, e)
			if removed, ok := v.RecoveryList.Removed[e.ID]; ok {
				hay += " removed " + panelText(v.Lang, "bk_removed") + " " + removed.Operation + " " + removed.At.Format(time.RFC3339)
			} else {
				hay += " " + e.ArtifactState + " " + panelStatus(v.Lang, e.ArtifactState)
			}
			if e.Start != nil {
				hay += " " + e.Start.CreatedAt.Format(time.RFC3339)
			}
			if e.Completion != nil && e.Completion.Artifact != nil {
				hay += " " + e.Completion.Artifact.DatabaseScope + " " + e.Completion.At.Format(time.RFC3339)
			}
			if strings.Contains(strings.ToLower(hay), q) {
				filtered = append(filtered, e)
			}
		}
		v.Overview.Catalog.Entries = filtered
	}
	p.render(w, r, v, http.StatusOK)
}
func (p *panel) createBackup(w http.ResponseWriter, r *http.Request, s panelSession) {
	if !panelForm(w, r, s) {
		return
	}
	v, path, err := p.backupPage(r, s, "backups", r.PostForm.Get("catalog"))
	if err != nil {
		p.fail(w, r, v, "create", err)
		return
	}
	if p.backup == nil {
		p.fail(w, r, v, "create", panelError("controller", "Start the selected Controller to create a live backup."))
		return
	}
	g, release, err := p.backup.admit(r.Context(), r.PostForm.Get("revision"))
	if err != nil {
		p.fillPolicies(&v)
		p.fail(w, r, v, "create", err)
		return
	}
	defer release()
	if !p.catalogInGeneration(path, g) {
		p.fail(w, r, v, "create", panelError("catalog", "Select an existing configured backup catalog."))
		return
	}
	scope := recovery.BackupHistoryScope(r.PostForm.Get("scope"))
	if !scope.Valid() {
		p.fail(w, r, v, "create", panelError("scope", "Select Full or Compact history."))
		return
	}
	opt := controller.BackupOptions{HistoryScope: scope}
	material := g.material
	// A selected schedule supplies its actual native database profile and
	// external references. No inferred executable or credential is added.
	if selected := r.PostForm.Get("schedule"); selected != "" {
		found := false
		for _, x := range g.schedules {
			if x.ID == selected && x.Catalog == path {
				found = true
				opt.Native = x.Native
				material.References = x.References
				break
			}
		}
		if !found {
			p.fail(w, r, v, "create", panelError("schedule", "Select an existing native profile for this catalog."))
			return
		}
	}
	entry, err := p.backup.store.CreateCatalogBackup(p.ctx, path, material, opt)
	slog.Info("panel backup result", "actor", "panel-owner:"+p.cfg.Owner, "backup_id", entry.ID, "state", entry.State)
	if err != nil {
		v.Backup = &entry
		v.Page = "backup"
		p.fail(w, r, v, "create", err)
		return
	}
	p.redirect(w, r, "/backups/"+entry.ID+"?catalog="+url.QueryEscape(v.Catalog))
}
func (p *panel) backupDetail(w http.ResponseWriter, r *http.Request, s panelSession) {
	v, path, err := p.backupPage(r, s, "backup", r.URL.Query().Get("catalog"))
	if err != nil {
		p.fail(w, r, v, "detail", err)
		return
	}
	id := r.PathValue("id")
	if !diagnostic.ValidRequestID(id) {
		http.NotFound(w, r)
		return
	}
	c, err := controller.ListBackupCatalog(r.Context(), path)
	if err != nil {
		p.fail(w, r, v, "detail", err)
		return
	}
	for _, e := range c.Entries {
		if e.ID == id {
			v.Backup = &e
			break
		}
	}
	if v.Backup == nil {
		http.NotFound(w, r)
		return
	}
	v.RecoveryList.observeCleanup(r.Context(), path, []controller.BackupEntry{*v.Backup})
	d, err := controller.ListBackupDeliveries(r.Context(), path, id)
	if err != nil {
		p.fail(w, r, v, "delivery_history", err)
		return
	}
	v.Deliveries = d.Attempts
	v.DeliveriesObserved = true
	var destinations []panelDestinationView
	for _, d := range v.Destinations {
		for _, s := range v.Schedules {
			if d.Schedule == s.ID && s.Catalog == path {
				destinations = append(destinations, d)
				break
			}
		}
	}
	v.Destinations = destinations
	p.render(w, r, v, http.StatusOK)
}
func (p *panel) download(w http.ResponseWriter, r *http.Request, s panelSession) {
	v, path, err := p.backupPage(r, s, "backup", r.URL.Query().Get("catalog"))
	if err != nil {
		p.fail(w, r, v, "download", err)
		return
	}
	id := r.PathValue("id")
	if !diagnostic.ValidRequestID(id) {
		http.NotFound(w, r)
		return
	}
	f, entry, a, err := controller.OpenCatalogBackup(r.Context(), path, id)
	if err != nil {
		if entry.ID == "" {
			entry = controller.BackupEntry{ID: id, State: controller.BackupOutcomeUnknown, ArtifactState: controller.BackupArtifactUnavailable}
		}
		v.Backup = &entry
		v.Destinations = nil
		p.fail(w, r, v, "download", err)
		return
	}
	defer f.Close()
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", "attachment; filename=\"nodrix-"+id+".zip\"")
	w.Header().Set("ETag", "\""+a.SHA256+"\"")
	http.ServeContent(w, r, "nodrix-"+id+".zip", a.SnapshotAt, f)
}
func (p *panel) deliver(w http.ResponseWriter, r *http.Request, s panelSession) {
	if !panelForm(w, r, s) {
		return
	}
	v, path, err := p.backupPage(r, s, "backup", r.PostForm.Get("catalog"))
	if err != nil {
		p.fail(w, r, v, "delivery", err)
		return
	}
	if p.backup == nil || r.PostForm.Get("confirm") != "yes" {
		p.fail(w, r, v, "delivery", panelError("delivery", "Explicitly confirm the selected private destination and file."))
		return
	}
	id := r.PathValue("id")
	if !diagnostic.ValidRequestID(id) {
		http.NotFound(w, r)
		return
	}
	g, release, err := p.backup.admit(r.Context(), r.PostForm.Get("revision"))
	if err != nil {
		p.fillPolicies(&v)
		p.fail(w, r, v, "delivery", err)
		return
	}
	defer release()
	if !p.catalogInGeneration(path, g) {
		p.fail(w, r, v, "delivery", panelError("catalog", "Select an existing configured backup catalog."))
		return
	}
	for _, d := range g.deliveries {
		if d.ID != r.PostForm.Get("destination") || d.Catalog != path {
			continue
		}
		var a controller.BackupDeliveryEntry
		if prior := r.PostForm.Get("resume"); prior != "" {
			a, err = controller.ResumeSelectedMultipartBackupDelivery(p.ctx, path, id, prior, d, nil)
		} else {
			a, err = controller.DeliverSelectedCatalogBackup(p.ctx, path, id, d, nil)
		}
		slog.Info("panel delivery result", "actor", "panel-owner:"+p.cfg.Owner, "backup_id", id, "delivery_id", a.ID, "state", a.State)
		if err != nil {
			v.Deliveries = []controller.BackupDeliveryEntry{a}
			p.fail(w, r, v, "delivery", err)
			return
		}
		p.redirect(w, r, "/backups/"+id+"?catalog="+url.QueryEscape(v.Catalog))
		return
	}
	p.fail(w, r, v, "delivery", panelError("destination", "Select an existing destination for this catalog."))
}
func (p *panel) fillPolicies(v *panelPage) {
	v.Schedules, v.Destinations, v.Retention = nil, nil, nil
	v.ConfigWritable, v.ConfigError = false, ""
	v.NewSchedule = panelScheduleView{Frequency: "daily", AtUTC: "03:00", Weekday: "1", Catalog: p.cfg.Catalog, Scope: string(recovery.FullDatabase)}
	v.NewDestination = panelDestinationView{Paused: true, CaptionLanguage: v.Lang}
	v.NewRetention = panelRetentionView{Catalog: p.cfg.Catalog, Paused: true}

	if p.backup == nil {
		return
	}
	g, applying, uncertain := p.backup.generationState()
	v.Revision = g.revision
	v.Applying = applying
	v.Uncertain = uncertain
	v.SettingsErrors = g.failures
	if e := panelConfigWritable(p.backup.path); e == nil {
		v.ConfigWritable = !uncertain
	} else {
		v.ConfigError = diagnostic.Describe(e).String()
	}
	for _, s := range g.schedules {
		row := panelScheduleView{Name: s.Name, Frequency: "interval", AtUTC: "03:00", Weekday: "1", ID: s.ID, Catalog: s.Catalog, Interval: s.Interval.String(), Timeout: optionalDuration(s.Timeout), Scope: string(s.HistoryScope), Paused: s.Paused}
		if s.AtUTC != "" {
			row.Clock = controller.BackupSchedule{ID: s.ID, AtUTC: s.AtUTC, Weekday: s.Weekday, Interval: s.Interval}
			row.AtUTC = s.AtUTC
			row.Frequency = "daily"
			if s.Weekday != nil {
				row.Frequency = "weekly"
				row.Weekday = strconv.Itoa(int(*s.Weekday))
			}
		}
		v.Schedules = append(v.Schedules, row)
	}
	for _, d := range g.deliveries {
		sel, e := d.Selection()
		if e != nil {
			continue
		}
		v.Destinations = append(v.Destinations, panelDestinationView{Name: d.Name, ID: d.ID, CaptionLanguage: d.Destination.CaptionLanguage, Evidence: sel.Destination, Schedule: d.ScheduleID, Chat: sel.Destination.ChatID, Server: sel.Destination.Server, Check: d.CheckInterval.String(), Retry: optionalDuration(d.RetryInterval), Timeout: optionalDuration(d.Timeout), PartBytes: d.Destination.PartBytes, MaxBytes: d.Destination.MaxDocumentBytes, Thread: d.Destination.MessageThreadID, Topic: d.Destination.DirectMessagesTopicID, Paused: d.Paused})
	}
	for _, x := range g.retention {
		age := ""
		if x.MaxAge != nil {
			age = retentionAgeLabel(*x.MaxAge)
		}
		v.Retention = append(v.Retention, panelRetentionView{x.ID, x.Catalog, x.SweepInterval.String(), optionalDuration(x.Timeout), age, x.MaxArtifacts, x.Paused})
	}
}
func isolatePanelValue(v string) string { return "\u2068" + v + "\u2069" }
func panelDestinationLabel(lang string, d controller.TelegramDestinationEvidence, id string) string {
	value := func(x *int64, absent string) string {
		if x == nil {
			return panelText(lang, absent)
		}
		return fmt.Sprint(*x)
	}
	return fmt.Sprintf("%s · %s: %s · %s: %s · %s: %s · %s: %s · %s: %s",
		isolatePanelValue(d.Server), panelText(lang, "bot_id"), isolatePanelValue(value(d.BotID, "unknown")), panelText(lang, "chat"), isolatePanelValue(d.ChatID),
		panelText(lang, "thread_id"), isolatePanelValue(value(d.MessageThreadID, "not_selected")), panelText(lang, "topic_id"), isolatePanelValue(value(d.DirectMessagesTopicID, "not_selected")), panelText(lang, "destination_generation"), isolatePanelValue(id))
}
func panelDeliveryLabel(lang string, e controller.BackupDeliveryEntry) string {
	if e.Intent == nil {
		if e.Selection != nil {
			return panelDestinationLabel(lang, e.Selection.Destination, e.Selection.ID)
		}
		return panelText(lang, "unknown")
	}
	id := panelText(lang, "unknown")
	if e.Selection != nil {
		id = e.Selection.ID
	}
	return panelDestinationLabel(lang, e.Intent.Destination, id)
}
func optionalDuration(d time.Duration) string {
	if d == 0 {
		return ""
	}
	return d.String()
}
func (p *panel) schedules(w http.ResponseWriter, r *http.Request, s panelSession) {
	v := p.page(r, s, "schedules")
	v.Catalogs = p.catalogs()
	p.fillPolicies(&v)
	if p.backup != nil && !v.Applying {
		catalogs := map[string]controller.BackupCatalog{}
		failed := map[string]bool{}
		for i := range v.Schedules {
			x := &v.Schedules[i]
			if x.Paused {
				continue
			}
			cat, ok := catalogs[x.Catalog]
			if !ok && !failed[x.Catalog] {
				var err error
				cat, err = controller.ListBackupCatalog(r.Context(), x.Catalog)
				if err != nil {
					failed[x.Catalog] = true
				} else {
					catalogs[x.Catalog] = cat
				}
			}
			if failed[x.Catalog] {
				continue
			}
			var latest time.Time
			var completed *controller.BackupEntry
			uncertain := false
			for _, e := range cat.Entries {
				if e.ScheduleFailure != nil {
					uncertain = true
					break
				}
				if e.Schedule == nil || e.Schedule.ScheduleID != x.ID {
					continue
				}
				at := e.Schedule.At
				if e.Completion != nil && e.Completion.At.After(at) {
					at = e.Completion.At
				}
				if at.After(latest) {
					latest = at
					candidate := e
					completed = &candidate
				}
			}
			if !uncertain {
				if x.Clock.AtUTC != "" {
					x.NextDue = x.Clock.NextScheduledTime(cat.Entries, time.Now())
				} else if completed != nil {
					interval, _ := time.ParseDuration(x.Interval)
					x.NextDue = latest.Add(interval)
				}
			}
		}
	}
	p.render(w, r, v, http.StatusOK)
}
func (p *panel) settings(w http.ResponseWriter, r *http.Request, s panelSession) {
	p.showSettings(w, r, s, false)
}
func (p *panel) showSettings(w http.ResponseWriter, r *http.Request, s panelSession, invalid bool) {
	v := p.page(r, s, "settings")
	v.Daily = p.dailySettings(r.Context())
	v.SessionDuration = p.loginLifetime().String()
	p.takeFlash(r, &v)
	status := 200
	if invalid {
		v.SessionInput = r.PostForm.Get("custom_lifetime")
		v.LanguageEN, v.LanguageFA = "/settings?lang=en#sessions", "/settings?lang=fa#sessions"
		v.Error = panelText(v.Lang, "sessions_invalid")
		status = 422
	}
	v.Listen = p.cfg.Listen
	v.Endpoint = p.cfg.PublicURL
	v.TLSMode = "local_http"
	if p.cfg.Cert != "" {
		v.TLSMode = "existing_certificate"
	} else if p.cfg.ACMEDomain != "" {
		v.TLSMode = "automatic_tls"
	} else if p.secure {
		v.TLSMode = "https_ingress"
	}
	p.render(w, r, v, status)
}
func (p *panel) storagePage(r *http.Request, s panelSession) panelPage {
	v := p.page(r, s, "storage")
	v.Catalogs = p.catalogs()
	p.fillPolicies(&v)
	return v
}
func (p *panel) storage(w http.ResponseWriter, r *http.Request, s panelSession) {
	v := p.storagePage(r, s)
	_, selectedErr := p.catalog(&v, r.URL.Query().Get("catalog"))
	if selectedErr != nil {
		p.fail(w, r, v, "storage", selectedErr)
		return
	}
	v.RetentionAge = r.URL.Query().Get("age")
	v.RetentionCount = r.URL.Query().Get("count")
	if e := p.observeStorage(r, &v); e != nil {
		p.fail(w, r, v, "storage", e)
		return
	}
	p.render(w, r, v, http.StatusOK)
}

// Storage observations are independent of a particular cleanup selection.
// A failed measurement must not overwrite an actionable validation error.
func (p *panel) observeStorage(r *http.Request, v *panelPage) error {
	var paths []string
	for _, c := range v.Catalogs {
		paths = append(paths, c.Path)
	}
	u, e := controller.InspectBackupStorage(r.Context(), paths)
	v.BackupStorage = &u
	if v.CatalogPath != "" {
		ops, err := controller.ListBackupRetentions(r.Context(), v.CatalogPath)
		v.RetentionOperations = ops
		v.HistoryUnavailable = err != nil
		e = errors.Join(e, err)
	}
	if p.backup != nil {
		d, err := p.backup.store.InspectStorage(r.Context())
		v.DatabaseStorage = &d
		e = errors.Join(e, err)
	}
	v.StorageIncomplete = e != nil
	return e
}
func (p *panel) listImports(ctx context.Context) ([]panelImport, []string, error) {
	files, err := os.ReadDir(p.cfg.State)
	if err != nil {
		return nil, nil, err
	}
	var out []panelImport
	var incomplete []string
	for _, f := range files {
		id, ok := strings.CutPrefix(f.Name(), "restore-")
		if !ok || !f.IsDir() || !diagnostic.ValidRequestID(id) {
			continue
		}
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		m, err := p.readImport(id)
		if err == nil {
			out = append(out, m)
		} else {
			incomplete = append(incomplete, id)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].At.After(out[j].At) })
	return out, incomplete, nil
}
func (p *panel) restoreDir(id string) (string, error) {
	if !diagnostic.ValidRequestID(id) {
		return "", panelError("restore.id", "Invalid recovery operation identifier.")
	}
	dir := filepath.Join(p.cfg.State, "restore-"+id)
	if err := panelPrivateDir(dir, false); err != nil {
		return "", err
	}
	return dir, nil
}
