package agent

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/protocol"
)

type SyncConfig struct {
	URL, JoinFile, PrimaryAddress               string
	AlternateAddresses                          []string
	ObserveRuntime                              func(context.Context) (protocol.AgentRuntimeIdentity, error)
	Telemetry                                   *TelemetryStatus
	ManagementChanges                           bool
	TelemetryChanges                            bool
	HandleUpdate                                func(context.Context, protocol.AgentUpdateRequest, protocol.AgentRuntimeIdentity) (protocol.AgentUpdateReport, error)
	RequestTimeout, PollInterval, EffectTimeout time.Duration
	Parallelism                                 int
	TLS                                         *tls.Config
	PathRunner                                  engine.PathRunner
}
type Syncer struct {
	clientMu             sync.RWMutex
	credential           *clientCredential
	credentialWarned     bool
	proofRoute           int
	peerProtectedHandoff bool
	handoffPending       bool
	handoffReady         chan handoffOpportunity
	j                    *Journal
	c                    SyncConfig
	client               *http.Client
	alternateClients     []*http.Client
	// Only the management cycle writes preferredRoute. Concurrent optional
	// requests snapshot the authenticated route and never select a route.
	preferredRoute int
	activeRoute    atomic.Int64
	firstPoll      chan struct{}
	firstPollOnce  sync.Once
	// An unbuffered opportunity is offered only after a successful
	// management cycle; absent/busy telemetry never delays the cycle.
	telemetryReady   chan struct{}
	telemetryAllowed atomic.Bool
	// Advisory peer capabilities from the authenticated poll. A missing
	// advertisement is not a new admission rule or a version lock.
	telemetryCapabilities          atomic.Pointer[telemetryPeerCapabilities]
	peerAgentRuntime               bool
	peerTelemetryRuntime           bool
	peerTelemetryChanges           bool
	peerManagementPaths            bool
	peerManagementChanges          bool
	managementPaths                protocol.ManagementPathSelection
	peerAgentUpdate                bool
	peerAgentUpdateResolution      bool
	updateReady                    chan agentUpdateTicket
	runtimeIdentity                *protocol.AgentRuntimeIdentity
	runtimeFailure                 string
	peerProbeControl               bool
	peerProbeCatalog               bool
	peerLinkDiagnosis              bool
	peerPathWorkload               bool
	peerPathService                bool
	peerNativeRepair               bool
	peerRouteTransition            bool
	peerRouteCancellation          bool
	peerRouteRecovery              bool
	peerTypedRouteAttachment       bool
	peerResourceFeatures           []string
	typedRouteCommandDeferred      bool
	repairCommandDeferred          bool
	routeTransitionDeferred        bool
	peerPathSTLNativeReport        bool
	catalogReady                   chan probeCatalogTicket
	catalogTicket                  probeCatalogTicket
	catalogProof                   atomic.Pointer[probeCatalogProof]
	measurementReceiptDeferred     bool
	nativeDiagnosisCommandDeferred bool
	preparationMu                  sync.Mutex
	preparation                    *activeEnginePreparation
	preparationWG                  sync.WaitGroup
	measureMu                      sync.Mutex
	measureWG                      sync.WaitGroup
	measurements                   map[string]activeMeasurement
}

func NewSyncer(j *Journal, c SyncConfig) (*Syncer, error) {
	c.PathRunner = c.PathRunner.WithServiceListeners()

	u, e := url.Parse(c.URL)
	if e != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Path != "" && u.Path != "/" || c.TLS == nil || c.TLS.InsecureSkipVerify {
		return nil, errors.New("trusted HTTPS Controller URL required")
	}
	if c.RequestTimeout <= 0 || c.PollInterval <= 0 || c.EffectTimeout <= 0 || c.Parallelism <= 0 {
		return nil, errors.New("positive sync configuration required")
	}
	paths := protocol.ManagementPathSelection{Node: j.node, Epoch: j.epoch, ControllerURL: c.URL,
		ServerName: c.TLS.ServerName, Primary: c.PrimaryAddress, Alternates: slices.Clone(c.AlternateAddresses)}
	c.URL = strings.TrimRight(c.URL, "/")
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = nil
	tr.TLSClientConfig = c.TLS.Clone()
	var credential *clientCredential
	if len(c.TLS.Certificates) == 1 && c.TLS.GetClientCertificate == nil && j.path != "" {
		var pair tls.Certificate
		credential, pair, e = loadCredential(j.path, j.node, j.epoch, c.TLS.Certificates[0])
		if e != nil {
			return nil, e
		}
		tr.TLSClientConfig.Certificates = []tls.Certificate{pair}
		tr.TLSClientConfig.ClientSessionCache = nil
	}
	if j.writerGeneration != "" {
		// Preserve ordinary chain/name verification and any caller's
		// existing verifier. The selected public key binds only this
		// explicitly migrated journal to its new writer.
		prior := tr.TLSClientConfig.VerifyConnection
		tr.TLSClientConfig.VerifyConnection = func(state tls.ConnectionState) error {
			if len(state.PeerCertificates) == 0 || len(state.VerifiedChains) == 0 ||
				protocol.WriterKey(state.PeerCertificates[0]) != j.writerGeneration {
				return diagnostic.Known("sync.writer_key", "identity_mismatch", errors.New("authenticated Controller key differs from selected writer generation"))
			}
			if prior != nil {
				return prior(state)
			}
			return nil
		}
	}
	alternates, err := alternateManagementClients(tr, c.AlternateAddresses, c.RequestTimeout)
	if err != nil {
		return nil, err
	}
	primary, err := ManagementRouteTransport(tr, c.PrimaryAddress)
	if err != nil {
		return nil, err
	}
	return &Syncer{credential: credential, j: j, c: c, managementPaths: paths, handoffReady: make(chan handoffOpportunity), client: managementClient(primary, c.RequestTimeout), alternateClients: alternates, firstPoll: make(chan struct{}), telemetryReady: make(chan struct{}), catalogReady: make(chan probeCatalogTicket, 1), updateReady: make(chan agentUpdateTicket)}, nil
}

type httpStatus int

func (h httpStatus) Error() string { return fmt.Sprintf("controller HTTP %d", h) }

type controllerHTTPError struct {
	Method, Path, RequestID string
	Status                  httpStatus
}

func (e *controllerHTTPError) Unwrap() error { return e.Status }
func (e *controllerHTTPError) Error() string {
	msg := fmt.Sprintf("controller %s %s: %s", e.Method, e.Path, e.Status)
	if e.RequestID != "" {
		msg += " (request_id=" + e.RequestID + ")"
	}
	return msg
}

// The correlation ID changes for each response. Deduplicate repeated
// telemetry failures by stable cause, not by that random identifier.
func syncFailureKey(err error) string {
	var httpErr *controllerHTTPError
	if errors.As(err, &httpErr) && httpErr.RequestID != "" {
		// Preserve any additional local reconciliation cause in the key.
		return strings.ReplaceAll(err.Error(), " (request_id="+httpErr.RequestID+")", "")
	}
	return err.Error()
}
func syncFailureAttrs(err error) []any {
	var httpErr *controllerHTTPError
	if errors.As(err, &httpErr) {
		class := "http_status"
		switch int(httpErr.Status) {
		case http.StatusForbidden:
			class = "denied"
		case http.StatusConflict:
			class = "conflict"
		case http.StatusUnprocessableEntity:
			class = "not_admitted"
		case http.StatusRequestEntityTooLarge:
			class = "request_envelope"
		}
		a := []any{"stage", "controller.response", "method", httpErr.Method, "route", httpErr.Path, "status", int(httpErr.Status), "class", class, "cause", http.StatusText(int(httpErr.Status))}
		if httpErr.RequestID != "" {
			a = append(a, "request_id", httpErr.RequestID)
		}
		return a
	}
	return diagnostic.Describe(err).Attrs()
}
func (s *Syncer) request(ctx context.Context, method, path string, in, out any) error {
	return s.requestAdmitted(ctx, method, path, in, out, nil)
}

// Admission is the linearization point for an optional network request.
// Prepare/marshal first; an atomic idle-window read never holds a lock
// across HTTP or makes management wait. An admitted request may finish
// independently when the next management cycle starts.
func (s *Syncer) requestAdmitted(ctx context.Context, method, path string, in, out any, admit func() bool) error {
	return s.requestVia(ctx, s.managementClientAt(int(s.activeRoute.Load())), method, path, in, out, admit)
}

func (s *Syncer) requestVia(ctx context.Context, client *http.Client, method, path string, in, out any, admit func() bool) error {
	var body io.Reader
	if in != nil {
		b, e := json.Marshal(in)
		if e != nil {
			return diagnostic.Wrap("controller."+method+" "+path+".encode_request", e)
		}
		body = bytes.NewReader(b)
	}
	req, e := http.NewRequestWithContext(ctx, method, s.c.URL+path, body)
	if e != nil {
		return diagnostic.Wrap("controller."+method+" "+path+".build_request", e)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if err := ctx.Err(); err != nil {
		return diagnostic.Wrap("controller."+method+" "+path+".before_request", err)
	}
	if admit != nil && !admit() {
		return errTelemetryPaused
	}
	resp, e := client.Do(req)
	if e != nil {
		// A verified HTTPS Controller URL carries no credentials/query.
		// Preserve the transport cause and identify the operation path.
		return &managementTransportFailure{diagnostic.Wrap("controller."+method+" "+path+".transport", e)}
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		id := resp.Header.Get(diagnostic.RequestIDHeader)
		if !diagnostic.ValidRequestID(id) {
			id = ""
		}
		return &controllerHTTPError{Method: method, Path: path, Status: httpStatus(resp.StatusCode), RequestID: id}
	}
	if out != nil {
		err := json.NewDecoder(resp.Body).Decode(out)
		if interruptedResponse(err) {
			return &managementTransportFailure{diagnostic.Wrap("controller."+method+" "+path+".decode_response", err)}
		}
		return diagnostic.Wrap("controller."+method+" "+path+".decode_response", err)
	}
	_, e = io.Copy(io.Discard, resp.Body)
	if e != nil {
		return &managementTransportFailure{diagnostic.Wrap("controller."+method+" "+path+".read_response", e)}
	}
	return nil
}

// ReadJoinCredential reads the exact credential representation used by
// ordinary enrollment. Its returned value is private local material and
// must never be emitted in an operator result or a log.
func ReadJoinCredential(path string) (string, error) {
	secret, err := os.ReadFile(path)
	if err != nil {
		return "", diagnostic.Wrap("controller.join.read_credential", err)
	}
	return strings.TrimSpace(string(secret)), nil
}

func (s *Syncer) joinVia(ctx context.Context, client *http.Client, v *protocol.JoinResult) error {
	secret, err := ReadJoinCredential(s.c.JoinFile)
	if err != nil {
		return err
	}
	return s.requestVia(ctx, client, "POST", "/v1/join", protocol.Join{Version: protocol.Version, Node: s.j.node, Epoch: s.j.epoch, WriterGeneration: s.j.writerGeneration, Secret: secret}, v, nil)
}
func (s *Syncer) verifySession(v protocol.JoinResult) error {
	if v.Version != protocol.Version || v.Node != s.j.node || v.Epoch != s.j.epoch || v.WriterGeneration != s.j.writerGeneration {
		return diagnostic.Known("controller.session.verify_identity", "identity_mismatch", errors.New("controller/node identity or protocol mismatch"))
	}
	return nil
}
func (s *Syncer) reportManagementPath(ctx context.Context, index int) {
	slog.InfoContext(ctx, "authenticated management path selected", "node", s.j.node, "path_index", index, "primary", index == 0)
}
func (s *Syncer) session(ctx context.Context) error {
	s.resumeCredential(ctx)
	v, e := s.managementSession(ctx)
	if e != nil {
		return e
	}

	s.renewCredential(ctx, v.CredentialRenewal)
	s.peerProtectedHandoff = v.ProtectedHandoff
	s.peerAgentRuntime = v.AgentRuntime
	s.peerTelemetryRuntime = v.AgentRuntime && v.TelemetryRuntime
	s.peerTelemetryChanges = v.AgentUpdate && v.TelemetryRuntime && v.TelemetryChanges
	s.peerManagementPaths = v.AgentRuntime && v.ManagementPaths
	s.peerManagementChanges = v.AgentUpdate && v.ManagementChanges
	s.peerAgentUpdate = v.AgentUpdate
	s.peerAgentUpdateResolution = v.AgentUpdate && v.AgentUpdateResolution
	s.peerProbeControl = v.ProbeControl
	s.peerProbeCatalog = v.ProbeCatalog
	s.peerLinkDiagnosis = v.LinkDiagnosis
	s.peerPathWorkload = v.PathWorkload
	s.peerPathService = v.PathWorkload && v.PathService
	s.peerNativeRepair = v.NativeRepair
	s.peerRouteTransition = v.RouteTransition
	s.peerRouteCancellation = v.RouteTransition && v.RouteCancellation
	s.peerRouteRecovery = v.RouteTransition && v.RouteCancellation && v.RouteRecovery
	s.peerTypedRouteAttachment = v.TypedRouteAttachment
	s.peerResourceFeatures = protocol.SharedResourceFeatures(v.ResourceFeatures)
	s.peerPathSTLNativeReport = v.PathWorkload && v.PathSTLNativeReport
	return nil
}

// Report-format negotiation does not authorize native execution.
func (s *Syncer) acceptsPathReceipt(v Evidence) bool {
	if !v.Command.IsPathWorkload() {
		return true
	}
	if !s.peerPathWorkload || (v.Command.Action == protocol.PathServiceAction && !s.peerPathService) {
		return false
	}
	p := v.Receipt.PathResult
	return p == nil || p.Native == nil || p.Native.Executor != protocol.PathSTLExecutor || s.peerPathSTLNativeReport
}

func (s *Syncer) flushReceipts(ctx context.Context, oversized map[string]bool) error {
	out, e := s.j.Outbox(ctx)
	if e != nil {
		return sqliteFailure("sync.read_outbox", e)
	}
	deferred := false
	for _, v := range out {
		// The journal orders both sources by sequence. Do not send a later
		// receipt (including a fence change) ahead of an oversized one.
		scope := v.Command.Scope()
		if oversized[scope] {
			continue
		}
		// An older strict peer cannot admit the new typed configuration
		// receipts. Preserve them and continue independent native receipts.
		if (v.Command.UsesTypedAttachment() && !s.peerTypedRouteAttachment) || !v.Command.ResourceFeatureSupported(s.peerResourceFeatures) || (v.Command.IsRouteTransition() && (!s.peerRouteTransition || v.Command.RouteTransition.RecoverySHA256 != "" && !s.peerRouteRecovery)) || (v.Command.Action == "repair" && !s.peerNativeRepair) || (v.Command.Resource.Engine == "probe" && !s.peerProbeControl) ||
			(v.Command.Action == "measure" && v.Command.Resource.Engine == "stl" && !s.peerLinkDiagnosis) || !s.acceptsPathReceipt(v) || (v.Receipt.CreationNativeIdentity != "" && !slices.Contains(s.peerResourceFeatures, protocol.ResourceFeatureCreationCleanup)) || (v.Receipt.EnsureContinuity != "" && !slices.Contains(s.peerResourceFeatures, protocol.ResourceFeatureEnsureContinuity)) {
			deferred = true
			continue
		}
		path := "/v1/receipt"
		var payload any = v.Receipt
		if v.Source == "local" {
			path = "/v1/local-evidence"
			payload = protocol.LocalEvidence{Command: v.Command, Receipt: v.Receipt}
		}
		if e = s.request(ctx, "POST", path, payload, nil); e != nil {
			if v.Command.RequiresExtendedStorage() && (errors.Is(e, httpStatus(400)) || errors.Is(e, httpStatus(422))) {
				deferred = true
				slog.WarnContext(ctx, "extended resource receipt rejected; retained", append([]any{"operation", v.Command.ID, "resource", v.Command.Resource.Key()}, syncFailureAttrs(e)...)...)
				continue
			}
			if errors.Is(e, httpStatus(http.StatusRequestEntityTooLarge)) {
				oversized[scope] = true
				attrs := []any{"node", s.j.node, "epoch", s.j.epoch, "operation", v.Command.ID, "resource", scope}
				if v.Command.IsPathWorkload() {
					attrs = append(attrs, "run", v.Command.Path.RunID)
				}
				slog.WarnContext(ctx, "receipt exceeds Controller request envelope; retained", append(attrs, syncFailureAttrs(e)...)...)
				continue
			}
			if errors.Is(e, httpStatus(409)) {
				attrs := []any{"node", s.j.node, "epoch", s.j.epoch, "operation", v.Command.ID, "resource", v.Command.Resource.Key()}
				slog.ErrorContext(ctx, "receipt conflict retained", append(attrs, syncFailureAttrs(e)...)...)
				continue
			}
			return e
		}
		if e = s.j.MarkSent(ctx, v); e != nil {
			return sqliteFailure("sync.mark_receipt_sent", e)
		}
	}
	if deferred && !s.measurementReceiptDeferred {
		slog.WarnContext(ctx, "typed operation receipts retained; Controller does not advertise the corresponding capability", "node", s.j.node)
	}
	s.measurementReceiptDeferred = deferred
	return nil
}
func (s *Syncer) cycle(ctx context.Context) (resultErr error) {
	s.catalogTicket = probeCatalogTicket{}
	s.handoffPending = false
	if e := s.session(ctx); e != nil {
		return e
	}
	// On an interrupted write or poll, select a candidate at the next
	// authenticated session. Do not replay within this failed cycle.
	defer func() {
		if managementPathFailure(resultErr) && s.routeCount() > 1 && ctx.Err() == nil {
			s.preferredRoute = (int(s.activeRoute.Load()) + 1) % s.routeCount()
		}
	}()
	// Retry an oversized head once per authenticated cycle, even though
	// independent operations can add receipts during the poll.
	oversized := make(map[string]bool)
	if e := s.flushReceipts(ctx, oversized); e != nil {
		return e
	}
	var p protocol.PollResult
	report := protocol.PollRequest{
		Version: protocol.Version, Node: s.j.node, Epoch: s.j.epoch, WriterGeneration: s.j.writerGeneration,
		ConfiguredAdapters: s.j.adapterRegistry().Configured(), ProbeControl: s.peerProbeControl && s.j.SupportsProbeControl(),
	}
	report.ProtectedHandoff = s.peerProtectedHandoff && s.j.supportsHandoffDelivery()
	report.Runtime = s.runtimeReport(ctx)
	report.ManagementChanges = s.peerManagementChanges && s.c.ManagementChanges && s.c.HandleUpdate != nil
	report.TelemetryChanges = s.peerTelemetryChanges && s.c.TelemetryChanges && s.c.HandleUpdate != nil
	report.AgentUpdate = s.peerAgentUpdate && s.c.HandleUpdate != nil && report.Runtime != nil
	report.AgentUpdateResolution = s.peerAgentUpdateResolution && s.c.HandleUpdate != nil && report.Runtime == nil
	report.ProbeCatalog = s.peerProbeCatalog && s.j.SupportsProbeControl()
	report.LinkDiagnosis = s.peerLinkDiagnosis
	report.PathWorkload = s.peerPathWorkload
	report.PathService = s.peerPathService
	report.NativeRepair = s.peerNativeRepair
	report.RouteTransition = s.peerRouteTransition
	report.RouteCancellation = s.peerRouteCancellation
	report.RouteRecovery = s.peerRouteRecovery
	report.TypedRouteAttachment = s.peerTypedRouteAttachment
	report.ResourceFeatures = s.peerResourceFeatures
	supportsFRP := slices.Contains(report.ResourceFeatures, protocol.ResourceFeatureFRP)
	if report.PathWorkload {
		report.PathReady = s.pathReadiness()
	}
	if proof := s.catalogProof.Load(); report.ProbeCatalog && proof != nil && proof.version == s.j.probeChange.Load() && (!proof.usesFRP || supportsFRP) {
		report.ProbeCatalogDigest = proof.digest
	}
	// Snapshot the active preparation before the authenticated poll. Even
	// if it completes during this request, a subsequent poll must supply
	// the command for ordinary effect admission.
	activePreparation := s.enginePreparationSnapshot()
	pollStart := time.Now()
	if e := s.request(ctx, "POST", "/v1/poll", report, &p); e != nil {
		return e
	}
	if p.Version != protocol.Version || p.Epoch != s.j.epoch || p.WriterGeneration != s.j.writerGeneration {
		return diagnostic.Known("controller.poll.verify_identity", "identity_mismatch", errors.New("controller poll identity mismatch"))
	}
	s.handoffPending = report.ProtectedHandoff && p.ProtectedHandoffPending
	s.telemetryCapabilities.Store(&telemetryPeerCapabilities{p.TelemetryKinds, p.TelemetryFeatures})
	if report.ProbeCatalog && p.ProbeCatalogSequence > 0 {
		s.catalogTicket = probeCatalogTicket{sequence: p.ProbeCatalogSequence, digest: p.ProbeCatalogDigest, supportsFRP: supportsFRP}
	}
	// An older peer may omit the anchor. Never attach a new poll to an
	// already acquired or durably buffered observation.
	s.publishPollAnchor(p.SourceAnchor)
	sem := make(chan struct{}, s.c.Parallelism)
	var wg sync.WaitGroup
	var deferredMu sync.Mutex
	deferredPreparation := map[string]bool{}
	canceled := make(map[string]bool, len(p.CancelMeasurements))
	for _, id := range p.CancelMeasurements {
		canceled[id] = true
	}
	for _, id := range p.CancelRouteTransitions {
		canceled[id] = true
	}
	deferredNative, deferredRepair, deferredRoute, deferredTypedRoute := false, false, false, false
	for _, c := range p.Commands {
		if (c.UsesTypedAttachment() && !s.peerTypedRouteAttachment) || !c.ResourceFeatureSupported(s.peerResourceFeatures) {
			if !deferredTypedRoute && !s.typedRouteCommandDeferred {
				slog.WarnContext(ctx, "extended resource command deferred; compatible Controller required", "node", s.j.node, "operation", c.ID)
			}
			deferredTypedRoute = true
			continue
		}
		// Decode success is not semantic validation. Reject malformed
		// negotiated route commands before reading their typed fields;
		// the journal must never receive an invalid effect or receipt.
		if c.IsRouteTransition() && c.Validate() != nil {
			slog.WarnContext(ctx, "invalid remote route command", "node", s.j.node, "operation", c.ID)
			continue
		}
		if c.IsRouteTransition() && (!s.peerRouteTransition || c.RouteTransition.RecoverySHA256 != "" && !s.peerRouteRecovery) {
			if !deferredRoute && !s.routeTransitionDeferred {
				slog.WarnContext(ctx, "route transition deferred; compatible Controller required", "node", s.j.node, "operation", c.ID)
			}
			deferredRoute = true
			continue
		}
		if c.Action == "repair" && !s.peerNativeRepair {
			if !deferredRepair && !s.repairCommandDeferred {
				slog.WarnContext(ctx, "repair deferred; compatible Controller required for retained operation", "node", s.j.node, "operation", c.ID, "resource", c.Resource.Key())
			}
			deferredRepair = true
			continue
		}
		if c.IsPathWorkload() {
			s.dispatchPath(ctx, c, p.PathDispatch[c.ID], pollStart, canceled[c.ID], s.peerPathWorkload && (c.Action != protocol.PathServiceAction || s.peerPathService))
			continue
		}
		if c.Action == "measure" {
			// A legacy Controller may dispatch an already retained new
			// measurement after an ordinary rollback. Do not launch it
			// while the authenticated peer cannot accept its receipt.
			// An admitted attempt may finish, or receive its exact cancel.
			compatible := c.Resource.Engine != "stl" || s.peerLinkDiagnosis
			if !compatible {
				if !deferredNative && !s.nativeDiagnosisCommandDeferred {
					slog.WarnContext(ctx, "native diagnosis command deferred; compatible Controller required for retained operation", "node", s.j.node, "operation", c.ID, "resource", c.Resource.Key())
				}
				deferredNative = true
			}
			s.dispatchMeasurement(ctx, c, canceled[c.ID], compatible)
			continue
		}
		if activePreparation.blocks(c) {
			continue
		}
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			wg.Wait()
			return ctx.Err()
		}
		wg.Add(1)
		go func(c protocol.Command) {
			defer wg.Done()
			defer func() { <-sem }()
			op, cancel := context.WithTimeout(ctx, s.c.EffectTimeout)
			defer cancel()
			r, e := s.j.executeWithPreparation(op, c, "remote", nil, false, c.IsRouteTransition() && canceled[c.ID], slices.Contains(s.peerResourceFeatures, protocol.ResourceFeatureCreationCleanup), slices.Contains(s.peerResourceFeatures, protocol.ResourceFeatureEnsureContinuity), prepareDeferred, p.CreationMaterials[c.ID])
			if errors.Is(e, errEnginePreparationDeferred) {
				deferredMu.Lock()
				deferredPreparation[c.ID] = true
				deferredMu.Unlock()
				return
			}
			if e != nil {
				slog.Error("remote operation journal failure", "operation", c.ID, "resource", c.Resource.Key(), "error", e.Error())
				return
			}
			slog.Info("local operation result", "operation", r.ID, "resource", r.Resource, "state", r.State, "detail", r.Detail)
		}(c)
	}
	s.nativeDiagnosisCommandDeferred = deferredNative
	s.repairCommandDeferred = deferredRepair
	s.routeTransitionDeferred = deferredRoute
	s.typedRouteCommandDeferred = deferredTypedRoute
	wg.Wait()
	if err := s.flushReceipts(ctx, oversized); err != nil {
		return err
	}
	// Start only after all ordinary workers release their locks. The
	// Controller retains the other dispatched jobs; do not build a
	// duplicate queue or execute them on stale in-memory admissions.
	if activePreparation == nil {
		for _, c := range p.Commands {
			if deferredPreparation[c.ID] {
				s.dispatchEnginePreparation(ctx, c)
				break
			}
		}
	}
	// The existing authenticated poll carries the exact pending head.
	// No separate idle network poll; slow acquisition does not block
	// ordinary management or telemetry. Never queue stale opportunities.
	if (report.AgentUpdate || report.AgentUpdateResolution) && p.AgentUpdate != nil {
		if err := s.j.checkUpdateRequest(*p.AgentUpdate); err != nil || (p.AgentUpdate.ManagementChange != nil && !report.ManagementChanges) || (p.AgentUpdate.TelemetryChange != nil && !report.TelemetryChanges) {
			slog.WarnContext(ctx, "invalid Agent update scope", "node", s.j.node)
		} else {
			var runtime *protocol.AgentRuntimeIdentity
			var paths *protocol.ManagementPathSelection
			var selection *protocol.TelemetryConfiguration
			if report.Runtime != nil {
				runtime = &report.Runtime.Identity
				paths = report.Runtime.ManagementPaths
				if report.Runtime.Telemetry != nil {
					selection = report.Runtime.Telemetry.Selection
				}
			}
			select {
			case s.updateReady <- agentUpdateTicket{Request: *p.AgentUpdate, Runtime: runtime, ManagementPaths: paths, Telemetry: selection, Route: int(s.activeRoute.Load()), ResolutionSupported: s.peerAgentUpdateResolution}:
			default:
			}
		}
	}
	return nil
}

// scheduledCycle closes network admission before starting management
// and opens it only on a successful complete session/receipt/poll cycle.
func (s *Syncer) scheduledCycle(ctx context.Context) error {
	s.telemetryAllowed.Store(false)
	if err := s.cycle(ctx); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	s.telemetryAllowed.Store(true)
	if s.handoffPending {
		select {
		case s.handoffReady <- s.handoffOpportunity():
		default:
		}
	}
	if s.catalogTicket.sequence > 0 {
		// Coalesce opportunities; management must never wait for publication.
		select {
		case <-s.catalogReady:
		default:
		}
		select {
		case s.catalogReady <- s.catalogTicket:
		default:
		}
	}
	select {
	case s.telemetryReady <- struct{}{}:
	default:
	}
	return nil
}

func (s *Syncer) Run(ctx context.Context) {
	defer s.stopMeasurements()
	defer s.stopEnginePreparation()
	defer s.closeManagementClients()
	defer s.telemetryAllowed.Store(false)
	if s.j.supportsHandoffDelivery() || s.j.provisionEngine != nil {
		// A managed provider may become available during this Agent process.
		// Start the existing worker now, but advertise/poll only when its
		// actual protected preview adapter has been established.
		handoffCtx, stopHandoff := context.WithCancel(ctx)
		done := make(chan struct{})
		go func() { defer close(done); s.runHandoffs(handoffCtx) }()
		defer func() { stopHandoff(); <-done }()
	}
	catalogCtx, stopCatalog := context.WithCancel(ctx)
	catalogDone := make(chan struct{})
	go func() { defer close(catalogDone); s.runProbeCatalog(catalogCtx) }()
	defer func() { stopCatalog(); <-catalogDone }()
	if s.c.HandleUpdate != nil {
		updateCtx, stopUpdate := context.WithCancel(ctx)
		updateDone := make(chan struct{})
		go func() { defer close(updateDone); s.runAgentUpdates(updateCtx) }()
		defer func() { stopUpdate(); <-updateDone }()
	}
	for {
		if err := s.scheduledCycle(ctx); err != nil && ctx.Err() == nil {
			attrs := []any{"node", s.j.node, "epoch", s.j.epoch, "error", err.Error()}
			slog.WarnContext(ctx, "controller synchronization unavailable", append(attrs, syncFailureAttrs(err)...)...)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(s.nextSyncDelay()):
		}
	}
}

func (s *Syncer) publishPollAnchor(anchor protocol.SourceAnchor) {
	s.j.sourceAnchor.Store(&anchor)
	if s.firstPoll != nil {
		s.firstPollOnce.Do(func() { close(s.firstPoll) })
	}
}

// AwaitInitialPoll lets the first local acquisition carry an authenticated
// source clock bound after restart. Never require connectivity to collect,
// wait on the management path, or retag evidence already captured.
func (s *Syncer) AwaitInitialPoll(ctx context.Context, delay time.Duration) {
	if s.firstPoll == nil {
		return
	}
	timer := time.NewTimer(min(time.Second, delay, s.c.PollInterval))
	defer timer.Stop()
	select {
	case <-ctx.Done():
	case <-s.firstPoll:
	case <-timer.C:
	}
}
