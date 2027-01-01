// nodrix provides the Linux runtime, local CLI and interactive operator console.
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"github.com/AChWorks/nodrix/internal/agent"
	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/localapi"
	"github.com/AChWorks/nodrix/internal/protocol"
)

type tlsFiles struct {
	Cert       string `json:"cert"`
	Key        string `json:"key"`
	CA         string `json:"ca"`
	ServerName string `json:"server_name,omitempty"`
}
type duration time.Duration

func (d *duration) UnmarshalJSON(b []byte) error {
	var s string
	if e := json.Unmarshal(b, &s); e != nil {
		return e
	}
	v, e := time.ParseDuration(s)
	if e == nil {
		*d = duration(v)
	}
	return e
}

type controllerConfig struct {
	Operating           *controller.OperatingOptions   `json:"operating,omitempty"`
	PublicChecks        *controller.PublicCheckOptions `json:"public_checks,omitempty"`
	ClientRenewal       *clientRenewalConfig           `json:"client_renewal,omitempty"`
	DSN                 string                         `json:"dsn"`
	Epoch               string                         `json:"epoch"`
	Socket              string                         `json:"socket"`
	Listen              string                         `json:"listen"`
	TLS                 tlsFiles                       `json:"tls"`
	LocalOwners         []uint32                       `json:"local_owners"`
	RequestBytes        int64                          `json:"request_bytes"`
	RequestTimeout      duration                       `json:"request_timeout"`
	TelemetryRetention  json.RawMessage                `json:"telemetry_retention,omitempty"`
	BackupSchedules     json.RawMessage                `json:"backup_schedules,omitempty"`
	PathSchedules       json.RawMessage                `json:"path_schedules,omitempty"`
	ProbeHealthPolicies json.RawMessage                `json:"probe_health_policies,omitempty"`
	Alerting            json.RawMessage                `json:"alerting,omitempty"`
	BackupDeliveries    json.RawMessage                `json:"backup_deliveries,omitempty"`
	BackupRetention     json.RawMessage                `json:"backup_retention,omitempty"`
	RemoteAccess        *remoteAccessConfig            `json:"remote_access,omitempty"`
}
type nativeServiceConfig struct {
	Binary           string                                    `json:"binary"`
	Digest           string                                    `json:"digest"`
	Root             string                                    `json:"root"`
	Credentials      string                                    `json:"credentials"`
	Systemctl        string                                    `json:"systemctl"`
	Busctl           string                                    `json:"busctl,omitempty"`
	SS               string                                    `json:"ss"`
	Template         string                                    `json:"template"`
	TemplateDigest   string                                    `json:"template_digest"`
	EngineUID        int                                       `json:"engine_uid"`
	EngineGID        int                                       `json:"engine_gid"`
	ObserveInterval  duration                                  `json:"observe_interval"`
	Instances        map[string]engine.NativeArtifactSelection `json:"instances,omitempty"`
	MigrationTargets []engine.NativeArtifactSelection          `json:"migration_targets,omitempty"`
}

// Optional internal monitoring settings; omitted means no sampling.
type telemetryConfig struct {
	agent.TelemetrySources
	SampleDelay       duration               `json:"sample_delay"`
	SampleTimeout     duration               `json:"sample_timeout"`
	BufferBytes       int64                  `json:"buffer_bytes"`
	SourceIssues      []telemetryConfigIssue `json:"-"`
	ReachabilityKnown bool                   `json:"-"`
}
type frpConfig struct {
	Server *nativeServiceConfig `json:"server,omitempty"`
	Client *nativeServiceConfig `json:"client,omitempty"`
}

type agentConfig struct {
	ManagedEngineProvisioning    bool                 `json:"managed_engine_provisioning,omitempty"`
	Node                         string               `json:"node"`
	Epoch                        string               `json:"epoch"`
	Journal                      string               `json:"journal"`
	Socket                       string               `json:"socket"`
	ControllerURL                string               `json:"controller_url"`
	ControllerDialAddress        string               `json:"controller_dial_address,omitempty"`
	ControllerAlternateAddresses []string             `json:"controller_alternate_addresses,omitempty"`
	TLS                          tlsFiles             `json:"tls"`
	JoinFile                     string               `json:"join_file"`
	GrantFile                    string               `json:"grant_file"`
	RequestBytes                 int64                `json:"request_bytes"`
	RequestTimeout               duration             `json:"request_timeout"`
	PollInterval                 duration             `json:"poll_interval"`
	EffectTimeout                duration             `json:"effect_timeout"`
	Parallelism                  int                  `json:"parallelism"`
	STL                          *engine.STL          `json:"stl"`
	RouteBindings                bool                 `json:"route_bindings"`
	LogicalAddressIP             string               `json:"logical_address_ip"`
	Backhaul                     *nativeServiceConfig `json:"backhaul"`
	Certificates                 string               `json:"certificates,omitempty"`
	FRP                          *frpConfig           `json:"frp,omitempty"`
	PathWorkload                 *engine.PathRunner   `json:"path_workload,omitempty"`
	Telemetry                    json.RawMessage      `json:"telemetry,omitempty"`
}

var errUnexpectedConfigOwner = errors.New("unexpected config owner")

func openConfig(path string) (*os.File, error) {
	return openConfigForUID(path, uint32(os.Geteuid()))
}

// Only callers that already established the exact service account through
// their owning installation contract may explicitly select another UID.
// All general config reads retain the current effective-user boundary.
func openConfigForUID(path string, expectedUID uint32) (*os.File, error) {
	if !filepath.IsAbs(path) {
		return nil, errors.New("absolute config path required")
	}
	// Check the opened file rather than a separate path lookup, so a
	// replacement between validation and reading cannot change the source.
	f, e := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if e != nil {
		return nil, e
	}
	st, e := f.Stat()
	if e == nil && (!st.Mode().IsRegular() || st.Mode().Perm()&0022 != 0) {
		e = errors.New("config file must be regular and not writable by other users")
	}
	if e == nil {
		uid := st.Sys().(*syscall.Stat_t).Uid
		if uid != 0 && uid != expectedUID {
			e = errUnexpectedConfigOwner
		}
	}
	if e != nil {
		f.Close()
		return nil, e
	}
	return f, nil
}

func config(path string, out any) error {
	f, e := openConfig(path)
	if e != nil {
		return e
	}
	defer f.Close()
	return decodeConfig(f, out)
}

func decodeConfig(r io.Reader, out any) error {
	err := localapi.DecodeDocument(r, out, true)
	if errors.Is(err, localapi.ErrMultipleDocuments) {
		return fmt.Errorf("config must contain one JSON object: %w", err)
	}
	return err
}

// The outer JSON and all management settings remain strict. Decode the
// optional section only for the monitoring worker; boot restore ignores it.
func parseTelemetry(raw json.RawMessage) (*telemetryConfig, error) {
	if len(raw) == 0 || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return nil, nil
	}
	var wire telemetryConfigWire
	if err := decodeConfig(bytes.NewReader(raw), &wire); err != nil {
		return nil, err
	}
	tc := telemetryConfig{SampleDelay: wire.SampleDelay, SampleTimeout: wire.SampleTimeout, BufferBytes: wire.BufferBytes}
	if tc.SampleDelay <= 0 || tc.SampleTimeout <= 0 || tc.BufferBytes <= 0 {
		return nil, errors.New("positive sample_delay, sample_timeout and buffer_bytes required")
	}
	decodeTelemetrySources(wire, &tc)
	return &tc, nil
}

// Optional deletion policy, isolated from Controller readiness. Omitted
// or invalid policy never deletes history; the critical config is strict.
func parseRetention(raw json.RawMessage, timeout time.Duration) (*controller.RetentionPolicy, error) {
	if len(raw) == 0 || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return nil, nil
	}
	var config struct {
		MaxAge        duration `json:"max_age"`
		SweepInterval duration `json:"sweep_interval"`
		BatchRows     int64    `json:"batch_rows"`
	}
	if err := decodeConfig(bytes.NewReader(raw), &config); err != nil {
		return nil, err
	}
	p := controller.RetentionPolicy{MaxAge: time.Duration(config.MaxAge), SweepInterval: time.Duration(config.SweepInterval), BatchRows: config.BatchRows, BatchTimeout: timeout}
	if err := p.Validate(); err != nil {
		return nil, err
	}
	return &p, nil
}

// loadedTLS binds the exact PEM inputs to the TLS configuration constructed
// from them. A later read of any configured path is not runtime evidence.
type loadedTLS struct {
	config                      *tls.Config
	certificate, privateKey, ca []byte
}

func loadTLS(c tlsFiles, server bool) (loadedTLS, error) {
	cert, e := os.ReadFile(c.Cert)
	if e != nil {
		return loadedTLS{}, fmt.Errorf("TLS key/certificate unavailable: %w", e)
	}
	key, e := os.ReadFile(c.Key)
	if e != nil {
		return loadedTLS{}, fmt.Errorf("TLS key/certificate unavailable: %w", e)
	}
	pair, e := tls.X509KeyPair(cert, key)
	if e != nil {
		return loadedTLS{}, fmt.Errorf("TLS key/certificate unavailable: %w", e)
	}
	ca, e := os.ReadFile(c.CA)
	if e != nil {
		return loadedTLS{}, e
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca) {
		return loadedTLS{}, errors.New("trusted CA certificate required")
	}
	t := &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{pair}}
	if server {
		t.ClientCAs = pool
		t.ClientAuth = tls.RequireAndVerifyClientCert
	} else {
		t.RootCAs = pool
		t.ServerName = c.ServerName
	}
	return loadedTLS{config: t, certificate: cert, privateKey: key, ca: ca}, nil
}

func tlsConfig(c tlsFiles, server bool) (*tls.Config, error) {
	loaded, e := loadTLS(c, server)
	return loaded.config, e
}
func bound(handler http.Handler, bytes int64) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, bytes)
		handler.ServeHTTP(w, r)
	})
}
func ownerFunc(uids []uint32) func(uint32) bool {
	return func(uid uint32) bool {
		if uid == 0 {
			return true
		}
		for _, v := range uids {
			if uid == v {
				return true
			}
		}
		return false
	}
}

type running struct {
	srv      *http.Server
	listener net.Listener
}

func serve(ctx context.Context, servers []running, worker func(context.Context)) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	errs := make(chan error, len(servers))
	for _, s := range servers {
		go func(s running) {
			e := s.srv.Serve(s.listener)
			if !errors.Is(e, http.ErrServerClosed) {
				errs <- e
			} else {
				errs <- nil
			}
		}(s)
	}
	done := make(chan struct{})
	if worker != nil {
		go func() { defer close(done); worker(ctx) }()
	} else {
		close(done)
	}
	var first error
	select {
	case <-ctx.Done():
	case first = <-errs:
	}
	cancel()
	for _, s := range servers {
		// A graceful process stop may interrupt management. Independently
		// supervised engine services are never tied to this server lifecycle.
		shutdown, c := context.WithTimeout(context.Background(), 30*time.Second)
		e := s.srv.Shutdown(shutdown)
		c()
		if e != nil {
			s.srv.Close()
			if first == nil {
				first = e
			}
		}
	}
	<-done
	return first
}
func runController(ctx context.Context, path string) error {
	return runControllerWithPanel(ctx, path, "")
}

func runControllerWithPanel(ctx context.Context, path, panelPath string) error {
	runtime, e := openControllerRuntime(ctx, path)
	if e != nil {
		return e
	}
	defer runtime.store.Close()
	c, t, s := runtime.config, runtime.tls, runtime.store
	manager := newBackupManager(runtime, path)
	manager.panelPath = panelPath
	owner := ownerFunc(c.LocalOwners)
	admin, l, e := localapi.Listen(c.Socket, bound(s.LocalWithOwnerCreation(time.Duration(c.RequestTimeout), owner, controller.AlertLocalOperations{Configuration: manager.alertConfiguration, Test: manager.testAlert}), c.RequestBytes), owner)
	if e != nil {
		return e
	}
	defer l.Close()
	tcp, e := net.Listen("tcp", c.Listen)
	if e != nil {
		return e
	}
	defer tcp.Close()
	remote := &http.Server{Handler: bound(s.RemoteWithRenewal(time.Duration(c.RequestTimeout), runtime.clientIssuer()), c.RequestBytes), ReadHeaderTimeout: time.Duration(c.RequestTimeout), ReadTimeout: time.Duration(c.RequestTimeout), WriteTimeout: time.Duration(c.RequestTimeout)}
	slog.Info("controller ready", "epoch", c.Epoch, "address", tcp.Addr().String(), "local_socket", c.Socket)
	var workers []func(context.Context)
	workers = append(workers, manager.run, s.RunAutomaticChecks)
	if path == "/var/lib/nodrix-controller/configuration/controller.json" {
		workers = append(workers, automaticUpdateChecks)
	}
	var panelCreationOwner string
	workers = append(workers, func(ctx context.Context) {
		s.RunCreationPlans(ctx, owner, panelCreationOwner, time.Duration(c.RequestTimeout))
	})
	var accessDefaultCatalog string
	if panelPath != "" {
		panelCtx, cancelPanel := context.WithCancel(ctx)
		defer cancelPanel()
		p, err := loadPanelConfig(panelPath)
		if err == nil {
			// The configured principal remains the authority for reviewed
			// work even if the optional browser listener is unavailable.
			panelCreationOwner = p.Owner
			err = panelPrivateDir(p.State, false)
		}
		var h http.Handler
		if err == nil {
			accessDefaultCatalog = p.Catalog
			h, err = newPanel(panelCtx, p, manager, "")
		}
		var listener net.Listener
		if err == nil {
			listener, err = panelListener(p)
		}
		if err != nil {
			slog.Error("optional panel unavailable", diagnostic.Describe(err).Attrs()...)
		} else {
			defer listener.Close()
			workers = append(workers, func(ctx context.Context) {
				stopPanel := context.AfterFunc(ctx, cancelPanel)
				defer stopPanel()
				defer cancelPanel()
				slog.Info("panel ready", "address", p.Listen)
				if err := serve(ctx, []running{{panelHTTPServer(h), listener}}, nil); err != nil {
					slog.Error("panel stopped", diagnostic.Describe(err).Attrs()...)
				}
			})
		}
	}
	s.SetUpdateOwner(panelCreationOwner)
	workers = append(workers, func(ctx context.Context) { s.RunAgentRollouts(ctx, time.Duration(c.RequestTimeout)) })
	if c.RemoteAccess != nil && c.RemoteAccess.Enabled {
		selected, err := openRemoteAccess(*c.RemoteAccess, s, time.Duration(c.RequestTimeout), c.RequestBytes, func() []string { return manager.catalogPaths(accessDefaultCatalog) })
		if err != nil {
			d := diagnostic.Describe(err)
			manager.observeMachineListener(machineListenerObservation{Stage: d.Stage, Class: d.Class})
			slog.Error("optional delegated HTTPS access unavailable", d.Attrs()...)
		} else {
			defer selected.listener.Close()
			workers = append(workers, func(ctx context.Context) { manager.serveRemoteAccess(ctx, selected) })
		}
	}
	var worker func(context.Context)
	if len(workers) != 0 {
		worker = func(ctx context.Context) {
			var wg sync.WaitGroup
			for _, run := range workers {
				wg.Add(1)
				go func() { defer wg.Done(); run(ctx) }()
			}
			wg.Wait()
		}
	}
	return serve(ctx, []running{{admin, l}, {remote, tls.NewListener(tcp, t)}}, worker)
}
func agentRegistry(c agentConfig) (engine.Registry, error) {
	registry := engine.Registry{}
	if c.STL != nil {
		stl := *c.STL
		stl.Certificates = c.Certificates
		registry["stl"] = stl
	}
	if c.LogicalAddressIP != "" {
		if !filepath.IsAbs(c.LogicalAddressIP) {
			return nil, errors.New("logical address adapter requires an absolute ip executable path")
		}
		registry["address"] = engine.LogicalAddress{IP: c.LogicalAddressIP}
	}
	if b := c.Backhaul; b != nil {
		registry["backhaul"] = engine.Backhaul{Binary: b.Binary, Digest: b.Digest, Root: b.Root, Credentials: b.Credentials, Certificates: c.Certificates, Systemctl: b.Systemctl, Busctl: b.Busctl, SS: b.SS, Template: b.Template, TemplateDigest: b.TemplateDigest, EngineUID: b.EngineUID, EngineGID: b.EngineGID, ObserveInterval: time.Duration(b.ObserveInterval), Instances: b.Instances, MigrationTargets: b.MigrationTargets}
	}
	if f := c.FRP; f != nil {
		role := func(b *nativeServiceConfig) *engine.FRPRoleRuntime {
			if b == nil {
				return nil
			}
			return &engine.FRPRoleRuntime{Binary: b.Binary, Digest: b.Digest, Root: b.Root, Credentials: b.Credentials, Certificates: c.Certificates, Systemctl: b.Systemctl, Busctl: b.Busctl, SS: b.SS, Template: b.Template, TemplateDigest: b.TemplateDigest, EngineUID: b.EngineUID, EngineGID: b.EngineGID, ObserveInterval: time.Duration(b.ObserveInterval), Instances: b.Instances, MigrationTargets: b.MigrationTargets}
		}
		if f.Server != nil || f.Client != nil {
			registry["frp"] = engine.FRP{Server: role(f.Server), Client: role(f.Client)}
		}
	}
	if c.RouteBindings {
		// Preserve the existing explicit native ip selection when present.
		// Independent routes use the selected local address client or the
		// installed native ip on PATH. Actual attachment resolution belongs
		// to its configured provider; a missing tool/provider is capability
		// or effect evidence, not a reason to disable local management.
		ip := c.LogicalAddressIP
		if c.STL != nil && c.STL.IP != "" {
			ip = c.STL.IP
		}
		if ip == "" {
			ip = "ip"
		}
		registry["route"] = engine.NewRouteBinding(ip, registry)
	}
	// A new or management-only node can enroll and synchronize before
	// any engine is installed. Unsupported effects remain adapter errors.
	return registry, nil
}

// This one-shot is separately enabled by the local administrator. It uses
// the same private configuration, journal lock and adapter registry as Agent.
func runNetworkRestore(ctx context.Context, path string) error {
	var c agentConfig
	if e := config(path, &c); e != nil {
		return e
	}
	if c.EffectTimeout <= 0 {
		return errors.New("positive effect budget required")
	}
	managed, registry, e := newManagedEngineRuntime(ctx, path, c)
	if e != nil {
		return e
	}
	j, e := agent.Open(ctx, c.Journal, c.Node, c.Epoch, registry)
	if e != nil {
		return e
	}
	defer j.Close()
	if err := managed.repairRetainedNativeAccess(); err != nil {
		slog.Warn("retained native engine access not reconciled; inspect selected local engine ownership", "error", err.Error())
	}
	return j.RestoreNetwork(ctx, time.Duration(c.EffectTimeout), func(r protocol.Receipt) {
		slog.Info("boot network recovery result", "operation", r.ID, "resource", r.Resource, "state", r.State, "detail", r.Detail)
	})
}

func runAgent(ctx context.Context, path string) error {
	err := runAgentInstance(ctx, path)
	if errors.Is(err, errReopenAgent) && ctx.Err() == nil {
		return runAgentInstance(ctx, path)
	}
	return err
}

var errReopenAgent = errors.New("reopen Agent after initial writer review")

func runAgentInstance(ctx context.Context, path string) error {
	var c agentConfig
	if e := config(path, &c); e != nil {
		return e
	}
	if c.RequestBytes <= 0 || c.EffectTimeout <= 0 {
		return errors.New("positive request envelope and effect budget required")
	}
	managed, registry, e := newManagedEngineRuntime(ctx, path, c)
	if e != nil {
		return e
	}
	joinFile := ""
	if c.ControllerURL != "" {
		joinFile = c.JoinFile
	}
	j, e := agent.OpenForEnrollment(ctx, c.Journal, c.Node, c.Epoch, registry, joinFile)
	if e != nil {
		return e
	}
	defer j.Close()
	if managed != nil {
		if err := managed.repairRetainedNativeAccess(); err != nil {
			slog.Warn("retained native engine access not reconciled; inspect selected local engine ownership", "error", err.Error())
		}
		j.ConfigureEngineProvisioning(managed.provision)
		j.ConfigureHandoffPreview(managed.previewHandoff)
		defer managed.closeSTLInput()
	}
	if c.ControllerURL != "" {
		if err := j.StartManagedRelays(ctx, c.ControllerURL, time.Duration(c.RequestTimeout), time.Duration(c.EffectTimeout)); err != nil {
			slog.Warn("managed relay restoration incomplete; inspect relay operations", "error", err.Error())
		}
	}
	// Decode once before constructing workers. The loaded report describes
	// precisely this process's selection, even if a later file edit occurs.
	selection, telemetryErr := readTelemetryConfiguration(path, c)
	var tc *telemetryConfig
	var collectionEnabled bool
	selectionKnown := telemetryErr == nil
	if selectionKnown {
		tc, collectionEnabled, telemetryErr = selectedTelemetry(c, selection)
	}
	loadedReport := loadedTelemetryRuntime(tc, telemetryErr)
	if !collectionEnabled && telemetryErr == nil {
		loadedReport = loadedTelemetryRuntime(nil, nil)
	}
	if selectionKnown {
		loadedReport.Selection = &selection
	}
	telemetryStatus := agent.NewTelemetryStatus(loadedReport)
	var syncWorker func(context.Context)
	var telemetrySync *agent.Syncer
	runtimeCtx, drain := context.WithCancel(ctx)
	defer drain()
	if c.ControllerURL == "" {
		// An explicitly local installation must not require a fictitious
		// remote endpoint or missing TLS/join files. The same durable
		// node identity, journal and authority fence still govern effects.
		slog.Info("local-only operation configured", "node", c.Node)
	} else {
		t, tlsErr := tlsConfig(c.TLS, false)
		routes, routeErr := readLocalManagementPaths(path, c)
		if routeErr != nil {
			slog.Warn("management route selection unavailable; local authority remains active", diagnostic.Describe(routeErr).Attrs()...)
		} else if tlsErr == nil {
			pathRunner := engine.PathRunner{}
			if c.PathWorkload != nil {
				pathRunner = *c.PathWorkload
			}
			syncer, syncErr := agent.NewSyncer(j, agent.SyncConfig{DrainForInitialWriter: drain, PathRunner: pathRunner, URL: c.ControllerURL, PrimaryAddress: routes.Primary, AlternateAddresses: routes.Alternates, ObserveRuntime: observeAgentRuntime, ObserveUpdates: observeAgentUpdates(path), Telemetry: telemetryStatus, ManagementChanges: true, TelemetryChanges: true, HandleUpdate: makeRemoteUpdateHandler(j, path), JoinFile: c.JoinFile, TLS: t, RequestTimeout: time.Duration(c.RequestTimeout), PollInterval: time.Duration(c.PollInterval), EffectTimeout: time.Duration(c.EffectTimeout), Parallelism: c.Parallelism})
			if syncErr == nil {
				syncWorker = syncer.Run
				telemetrySync = syncer
			} else {
				slog.Warn("remote synchronization unavailable; local authority remains active", "reason", syncErr.Error())
			}
		} else {
			slog.Warn("controller TLS configuration unavailable; local authority remains active", "reason", tlsErr.Error())
		}
	}
	var probes *agent.ReachabilitySelection
	// A damaged optional override stops periodic collection, not the
	// independently configured local probe ownership/measurement catalog.
	probeConfig, probeErr := tc, telemetryErr
	if !selectionKnown {
		probeConfig, probeErr = parseTelemetry(c.Telemetry)
	}
	if probeErr != nil {
		j.ConfigureProbeControl(nil, false, false)
	} else if probeConfig != nil {
		j.ConfigureProbeControl(probeConfig.Reachability, probeConfig.ReachabilityKnown, collectionEnabled && probeConfig.ReachabilityKnown)
		probes = probeConfig.Reachability
	} else {
		j.ConfigureProbeControl(nil, true, false)
	}
	if telemetryErr != nil {
		slog.Warn("telemetry disabled; invalid optional configuration", "node", c.Node, "error", telemetryErr.Error())
	}
	if tc != nil {
		for _, issue := range tc.SourceIssues {
			slog.Warn("optional telemetry configuration partially unavailable", "node", c.Node, "source", issue.Source, "reason", issue.Detail)
		}
	}
	if collectionEnabled {
		monitor := func(ctx context.Context) { runTelemetry(ctx, j, c, *tc, telemetrySync, telemetryStatus) }
		if syncWorker == nil {
			syncWorker = monitor
		} else {
			management := syncWorker
			syncWorker = func(ctx context.Context) {
				var wg sync.WaitGroup
				wg.Add(1)
				go func() { defer wg.Done(); monitor(ctx) }()
				management(ctx)
				wg.Wait()
			}
		}
	}
	local, l, e := localapi.Listen(c.Socket, bound(j.Local(agent.Policy{File: c.GrantFile}, time.Duration(c.EffectTimeout), probes), c.RequestBytes), func(uint32) bool { return true })
	if e != nil {
		return e
	}
	defer l.Close()
	slog.Info("agent local executor ready", "node", c.Node, "epoch", c.Epoch, "local_socket", c.Socket)
	if err := serve(runtimeCtx, []running{{local, l}}, syncWorker); err != nil {
		return err
	}
	if ctx.Err() != nil {
		return nil
	}
	if selected, err := telemetrySync.CompleteInitialWriter(ctx); errors.Is(err, agent.ErrInitialWork) {
		slog.Warn("initial writer selection deferred", "node", c.Node, "reason", err.Error())
		return errReopenAgent
	} else if err != nil {
		return err
	} else if selected {
		return errReopenAgent
	}
	return nil
}

// Opening or trimming the optional spool must not delay the local
// management listener or the first remote receipt exchange. Retry a
// transient open failure on the configured sampling delay.
func runTelemetry(ctx context.Context, j *agent.Journal, c agentConfig, tc telemetryConfig, syncer *agent.Syncer, status *agent.TelemetryStatus) {
	reported := false
	for ctx.Err() == nil {
		spool, err := agent.OpenTelemetrySpool(ctx, c.Journal, c.Node, c.Epoch, tc.BufferBytes)
		if err == nil {
			defer spool.Close()
			collector, err := agent.NewTelemetryCollector(j, spool, time.Duration(tc.SampleDelay), time.Duration(tc.SampleTimeout), tc.TelemetrySources)
			if err != nil {
				status.Collector("collector_unavailable")
				slog.Warn("telemetry collector unavailable; local authority remains active", "node", c.Node, "error", err.Error())
				return
			}
			slog.Info("telemetry collection active", "node", c.Node, "buffer_bytes", tc.BufferBytes)
			var wg sync.WaitGroup
			conflict := spool.DeliveryConflict(ctx)
			if conflict != nil {
				slog.Warn("telemetry delivery state", "node", c.Node, "error", conflict.Error())
			}
			switch {
			case syncer == nil:
				status.Delivery("not_applicable")
			case errors.Is(conflict, agent.ErrTelemetryReconciliation):
				status.Delivery("reconciliation_required")
			default:
				if conflict != nil {
					status.Delivery("retrying")
				} else {
					status.Delivery("waiting")
				}
				wg.Go(func() { syncer.RunTelemetry(ctx, spool) })
			}
			if syncer != nil {
				syncer.AwaitInitialPoll(ctx, time.Duration(tc.SampleDelay))
			}
			collector.RunObserved(ctx, status)
			wg.Wait()
			return
		}
		if ctx.Err() == nil {
			status.Collector("spool_unavailable")
		}
		if !reported && ctx.Err() == nil {
			slog.Warn("telemetry spool unavailable; local authority remains active; retrying", "node", c.Node, "error", err.Error())
			reported = true
		}
		timer := time.NewTimer(time.Duration(tc.SampleDelay))
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

const commandUsage = `Usage: nodrix COMMAND [options]
  nodrix                         Interactive console on a terminal
  tui | install                  Operator menu or installation menu (-lang en|fa)
  setup controller|agent         Install a verified release
  update                         Check and review a Controller update
  ops                            Read state or submit via a local socket
  panel                          Configure the web panel and owner access
  enrollment | access            Register nodes or prepare delegated access
  recovery                       Backup and recovery
  deployment-local | deployment-worker
                                 Prepare or activate a deployment
  wireguard-local | ipsec-local | carrier-local
                                 Local link management
  controller | agent             Role console, or service with -config FILE
  restore-network -config FILE   Restore network resources
  version                        Show the build revision

Use nodrix COMMAND -help for options. Examples:
  nodrix tui -lang fa
  nodrix ops -socket /run/nodrix-controller/api.sock nodes
  nodrix ops -socket /run/nodrix-agent/api.sock local-capabilities
`

func helpArgument(arg string) bool {
	switch arg {
	case "help", "-h", "--help", "-help":
		return true
	}
	return false
}

func commandInfo(args []string, out io.Writer) bool {
	if len(args) == 1 {
		if helpArgument(args[0]) {
			fmt.Fprint(out, commandUsage)
			return true
		}
		switch args[0] {
		case "version", "--version", "-version":
			fmt.Fprintln(out, "NODRIX", buildRevision())
			return true
		}
	}
	if len(args) != 2 || !helpArgument(args[1]) {
		return false
	}
	switch args[0] {
	case "panel":
		fmt.Fprintln(out, "Usage: nodrix panel init|configure|password|check|recovery -help")
	case "setup":
		fmt.Fprintln(out, "Usage: nodrix setup controller|agent -help\nUse the verified launcher to supply the release version and SHA-256.")
	case "deployment-local":
		fmt.Fprintln(out, "Usage: nodrix deployment-local -action ACTION -plan /absolute/plan.json\nExamples: install-preview, update-prepare, unit-status. See docs/OPERATIONS.md for plan fields and effects.")
	case "deployment-worker":
		fmt.Fprintln(out, "Usage: nodrix deployment-worker -store STORE -status ID | -store STORE -prepared ID | -plan FILE [-plan-sha256 DIGEST]\nA plan executes an activation. Inspect the retained operation before retrying.")
	default:
		return false
	}
	return true
}

func main() {
	// Secret-bearing config belongs to the service user; don't inherit a
	// permissive umask for state, WAL or generated files.
	syscall.Umask(0077)
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stderr, nil)))
	if commandInfo(os.Args[1:], os.Stdout) {
		return
	}
	if args, installOnly, console := operatorInvocation(os.Args[1:], operatorTerminal()); console {
		ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer cancel()
		if err := runOperatorConsole(ctx, args, os.Stdin, os.Stdout, operatorTerminal(), installOnly); err != nil {
			if operatorTerminal() && isTerminal(os.Stderr) {
				writeHumanCommandError(os.Stderr, "Console", err)
			} else {
				slog.Error("operator console stopped", diagnostic.Describe(err).Attrs()...)
			}
			os.Exit(1)
		}
		return
	}
	if len(os.Args) >= 2 && (os.Args[1] == "update" || os.Args[1] == "update-service") {
		ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer cancel()
		var err error
		if os.Args[1] == "update-service" {
			err = runUpdateService(ctx)
		} else {
			err = runGuidedCLI(ctx, os.Args[2:], os.Stdin, os.Stdout)
		}
		if err != nil {
			if os.Args[1] == "update" {
				writeHumanCommandError(os.Stderr, "Update", err)
			} else {
				slog.Error("update service stopped", diagnostic.Describe(err).Attrs()...)
			}
			os.Exit(1)
		}
		return
	}
	if len(os.Args) >= 2 && os.Args[1] == "access" {
		ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer cancel()
		if err := runAccessCommand(ctx, os.Args[2:], os.Stdout, os.Stderr); err != nil {
			slog.Error("access preparation stopped", diagnostic.Describe(err).Attrs()...)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) >= 2 && os.Args[1] == "ops" {
		ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer cancel()
		if err := runOpsCommand(ctx, os.Args[2:], os.Stdin, os.Stdout, os.Stderr); err != nil {
			slog.Error("operations command stopped", opsFailureAttrs(err)...)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) >= 2 && os.Args[1] == "panel" {
		ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer cancel()
		if err := panelCommand(ctx, os.Args[2:], os.Stdin, os.Stdout); err != nil {
			slog.Error("panel stopped", diagnostic.Describe(err).Attrs()...)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) >= 2 && (os.Args[1] == "wireguard-local" || os.Args[1] == "ipsec-local" || os.Args[1] == "carrier-local") {
		ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer cancel()
		run, name := runWireGuardLocal, "WireGuard"
		switch os.Args[1] {
		case "ipsec-local":
			run, name = runIPsecLocal, "IPsec"
		case "carrier-local":
			run, name = runCarrierLocal, "STL carrier"
		}
		if err := run(ctx, os.Args[2:], os.Stdout, os.Stderr); err != nil {
			slog.Error("local "+name+" operation stopped", diagnostic.Describe(err).Attrs()...)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) >= 2 && os.Args[1] == "enrollment" {
		ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer cancel()
		if err := runEnrollmentCommand(ctx, os.Args[2:], os.Stdout, os.Stderr); err != nil {
			slog.Error("enrollment operation stopped", diagnostic.Describe(err).Attrs()...)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) >= 2 && os.Args[1] == "setup" {
		ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer cancel()
		if err := setupCommand(ctx, os.Args[2:], os.Stdout, os.Stderr); err != nil {
			if operatorTerminal() && isTerminal(os.Stderr) && !setupStructuredOutput(os.Args[2:]) {
				writeHumanCommandError(os.Stderr, "Setup", err)
			} else {
				slog.Error("setup stopped", diagnostic.Describe(err).Attrs()...)
			}
			os.Exit(1)
		}
		return
	}
	// Internal structured local lifecycle; the public interactive
	// presentation will consume the same exact native contracts.
	if len(os.Args) >= 2 && os.Args[1] == "deployment-local" {
		ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer cancel()
		run := func() error { return runLocalLifecycle(ctx, os.Args[2:], os.Stdout) }
		if len(os.Args) == 3 && os.Args[2] == "-prerequisite-probe" {
			run = func() error { return runInstallationPrerequisiteProbe(ctx, os.Stdin, os.Stdout) }
		}
		if len(os.Args) == 3 && os.Args[2] == "-prerequisite-probe-as-account" {
			run = func() error { return runInstallationAccountPrerequisiteProbe(ctx, os.Stdin, os.Stdout) }
		}
		if len(os.Args) == 3 && os.Args[2] == "-controller-setup-input" {
			run = func() error { return runControllerSetupInput(ctx, os.Stdin, os.Stdout) }
		}
		if len(os.Args) == 3 && os.Args[2] == "-controller-setup-certificate-check" {
			run = func() error { return runControllerSetupCertificateCheck(os.Stdin) }
		}
		if len(os.Args) == 3 && os.Args[2] == "-controller-setup-panel-probe" {
			run = func() error { return runControllerSetupPanelProbe(ctx, os.Stdin, os.Stdout) }
		}
		if len(os.Args) == 3 && os.Args[2] == "-provision-local-database" {
			run = func() error { return runProvisionLocalDatabase(ctx, os.Stdin) }
		}
		if err := run(); err != nil {
			slog.Error("local deployment stopped", diagnostic.Describe(err).Attrs()...)
			os.Exit(1)
		}
		return
	}
	// Internal local one-shot execution. A separately managed worker can
	// survive the selected Agent's exit; never run an Agent self-update
	// in the same terminating service cgroup.
	if len(os.Args) >= 2 && os.Args[1] == "deployment-worker" {
		ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer cancel()
		if err := runDeploymentWorker(ctx, os.Args[2:], os.Stdout); err != nil {
			slog.Error("deployment worker stopped", diagnostic.Describe(err).Attrs()...)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) >= 2 && os.Args[1] == "recovery" {
		ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer cancel()
		if err := runRecoveryCommand(ctx, os.Args[2:], os.Stdin, os.Stdout, os.Stderr); err != nil {
			slog.Error("recovery stopped", diagnostic.Describe(err).Attrs()...)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, commandUsage)
		os.Exit(2)
	}
	switch os.Args[1] {
	case "controller", "agent", "restore-network":
	default:
		fmt.Fprintln(os.Stderr, "Unknown command. Use nodrix -help.")
		os.Exit(2)
	}
	f := flag.NewFlagSet(os.Args[1], flag.ExitOnError)
	path := f.String("config", "", "service configuration file")
	panelPath := f.String("panel-config", "", "optional local dashboard configuration (Controller only)")
	if e := f.Parse(os.Args[2:]); e != nil || f.NArg() != 0 || *path == "" {
		fmt.Fprintln(os.Stderr, "Select a service configuration with -config FILE. Use nodrix "+os.Args[1]+" -help.")
		os.Exit(2)
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	var e error
	switch os.Args[1] {
	case "controller":
		e = runControllerWithPanel(ctx, *path, *panelPath)
	case "agent":
		e = runAgent(ctx, *path)
	case "restore-network":
		e = runNetworkRestore(ctx, *path)
	default:
		e = errors.New("unknown runtime mode")
	}
	if e != nil {
		if d := diagnostic.Describe(e); d.Stage != "" {
			slog.Error("runtime stopped", append([]any{"mode", os.Args[1]}, d.Attrs()...)...)
		} else {
			slog.Error("runtime stopped", "mode", os.Args[1], "error", e.Error())
		}
		os.Exit(1)
	}
}
