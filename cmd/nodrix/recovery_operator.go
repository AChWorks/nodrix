package main

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"time"

	"github.com/AChWorks/nodrix/internal/agent"
	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/AChWorks/nodrix/internal/recovery"
	"github.com/jackc/pgx/v5/pgxpool"
)

// The private local plan binds accepted source bytes, an independently
// observed destination and the selected writer. It does not duplicate
// native restore/transition/admission journals or store credentials.
type operatorRecoveryPlan struct {
	Version           int                          `json:"version"`
	Report            recoveryReconciliation       `json:"report"`
	SourceCertificate []byte                       `json:"source_certificate"`
	Generation        string                       `json:"writer_generation"`
	Native            controller.NativeDumpProfile `json:"native_restore_profile"`
}

func operatorError(stage, detail string) error {
	return diagnostic.Known("recovery.operator."+stage, "configuration", errors.New(detail))
}

func emitRecovery(w io.Writer, value any) error {
	// Consumers in the same process may receive the typed native result
	// directly. CLI output remains the existing JSON encoding.
	if receiver, ok := w.(interface{ receiveRecoveryResult(any) error }); ok {
		return receiver.receiveRecoveryResult(value)
	}

	encoder := json.NewEncoder(w)
	encoder.SetIndent("", "  ")
	return diagnostic.Wrap("recovery.operator.output", encoder.Encode(value))
}

func readSelectedConfig(path string, out any) error {
	if path == "" {
		return operatorError("configuration", "select a configuration or record file")
	}
	absolute, err := filepath.Abs(path)
	if err != nil {
		return diagnostic.Wrap("recovery.operator.path", err)
	}
	return diagnostic.Wrap("recovery.operator.read_config", config(absolute, out))
}

func loadSelectedController(path string) (*loadedController, error) {
	if path == "" {
		return nil, operatorError("configuration", "select the destination Controller configuration")
	}
	absolute, err := filepath.Abs(path)
	if err != nil {
		return nil, diagnostic.Wrap("recovery.operator.path", err)
	}
	loaded, err := loadControllerRuntime(absolute)
	return loaded, diagnostic.Wrap("recovery.operator.load_controller", err)
}

func publicCertificateChain(raw []byte) ([][]byte, *x509.Certificate, error) {
	var chain [][]byte
	for len(raw) > 0 {
		block, rest := pem.Decode(raw)
		if block == nil {
			break
		}
		raw = rest
		if block.Type == "CERTIFICATE" {
			chain = append(chain, block.Bytes)
		}
	}
	if len(chain) == 0 {
		return nil, nil, operatorError("certificate", "selected public certificate chain is missing")
	}
	leaf, err := x509.ParseCertificate(chain[0])
	return chain, leaf, diagnostic.Wrap("recovery.operator.certificate", err)
}

func loadPublicChain(path string) ([][]byte, *x509.Certificate, error) {
	if path == "" {
		return nil, nil, operatorError("certificate", "select the independently trusted public certificate chain")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, diagnostic.Wrap("recovery.operator.read_certificate", err)
	}
	return publicCertificateChain(raw)
}

// Publish a new private plan in the caller's stable directory, without
// replacing an earlier accepted selection. Sync before reporting success.
func publishOperatorPlan(path string, p operatorRecoveryPlan) error {
	if path == "" {
		return operatorError("plan", "select a new plan file")
	}
	absolute, err := filepath.Abs(path)
	if err != nil {
		return diagnostic.Wrap("recovery.operator.plan_path", err)
	}
	parent := filepath.Dir(absolute)
	f, err := os.CreateTemp(parent, ".nodrix-recovery-plan-")
	if err != nil {
		return diagnostic.Wrap("recovery.operator.plan_create", err)
	}
	defer func() { _ = os.Remove(f.Name()) }()
	if err := json.NewEncoder(f).Encode(p); err != nil {
		f.Close()
		return diagnostic.Wrap("recovery.operator.plan_write", err)
	}
	if err := errors.Join(f.Sync(), f.Close()); err != nil {
		return diagnostic.Wrap("recovery.operator.plan_sync", err)
	}
	if err := os.Link(f.Name(), absolute); err != nil {
		return diagnostic.Wrap("recovery.operator.plan_publish", err)
	}
	if err := os.Remove(f.Name()); err != nil {
		return diagnostic.WithDetail("recovery.operator.plan_cleanup", "publication_uncertain", "plan exists; staging cleanup or durability unconfirmed", err)
	}
	dir, err := os.Open(parent)
	if err == nil {
		err = errors.Join(dir.Sync(), dir.Close())
	}
	if err != nil {
		return diagnostic.WithDetail("recovery.operator.plan_sync_parent", "publication_uncertain", "plan exists; inspect it before retrying", err)
	}
	return nil
}

func (p operatorRecoveryPlan) predecessor() string {
	// readOperatorPlan has already validated the source certificate bytes.
	_, cert, _ := publicCertificateChain(p.SourceCertificate)
	return protocol.WriterKey(cert)
}

func (p operatorRecoveryPlan) preview() controller.RestorePreview {
	r := p.Report
	return controller.RestorePreview{
		Source: r.Source, SourceCatalogState: r.SourceCatalogState, Target: r.Target,
		Properties: r.Properties, Native: r.Native, Cluster: r.Cluster, ClusterComparison: r.ClusterComparison,
	}
}

func readOperatorPlan(path string) (p operatorRecoveryPlan, err error) {
	if err = readSelectedConfig(path, &p); err != nil {
		return
	}
	if p.Version != 1 || p.Report.Target == nil || !protocol.ValidDigest(p.Generation) {
		return p, operatorError("plan", "invalid or unobserved recovery plan")
	}
	if err = recovery.ValidateManifest(p.Report.Source); err != nil {
		return
	}
	_, leaf, err := publicCertificateChain(p.SourceCertificate)
	if err != nil {
		return p, err
	}
	if protocol.WriterKey(leaf) == p.Generation {
		return p, operatorError("plan", "recovered writer must use the accepted fresh key")
	}
	for _, c := range p.Report.Source.Components {
		if c.Name == recovery.CertMember && c.SHA256 == protocol.Digest(p.SourceCertificate) && c.Bytes == uint64(len(p.SourceCertificate)) {
			return p, nil
		}
	}
	return p, operatorError("plan", "original public certificate differs from the accepted archive")
}

func selectedPlanController(p operatorRecoveryPlan, configPath string) (*loadedController, *x509.Certificate, error) {
	loaded, err := loadSelectedController(configPath)
	if err != nil {
		return nil, nil, err
	}
	leaf, err := x509.ParseCertificate(loaded.tls.Certificates[0].Certificate[0])
	if err != nil {
		return nil, nil, diagnostic.Wrap("recovery.operator.writer_certificate", err)
	}
	if loaded.config.Epoch != p.Report.Source.Snapshot.Epoch || protocol.WriterKey(leaf) != p.Generation {
		return nil, nil, operatorError("selection", "selected Controller epoch or writer key differs from the accepted plan")
	}
	return loaded, leaf, nil
}

func selectedAgentTrust(c agentConfig) (*recoveryTrustInput, error) {
	if c.RequestBytes <= 0 || c.RequestTimeout <= 0 || c.PollInterval <= 0 || c.EffectTimeout <= 0 || c.Parallelism <= 0 {
		return nil, operatorError("agent_config", "replacement requires the existing positive management request, effect, poll and concurrency settings")
	}
	loaded, err := loadTLS(c.TLS, false)
	if err != nil {
		return nil, diagnostic.Wrap("recovery.operator.agent_tls", err)
	}
	u, err := url.Parse(c.ControllerURL)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return nil, operatorError("agent_endpoint", "select the intended trusted HTTPS Controller URL")
	}
	name := loaded.config.ServerName
	if name == "" {
		name = u.Hostname()
	}
	chain, err := agent.EffectiveClientChain(c.Journal, c.Node, c.Epoch, loaded.config.Certificates[0])
	if err != nil {
		return nil, err
	}
	return &recoveryTrustInput{ServerRoots: loaded.config.RootCAs, ServerName: name, ClientChain: chain}, nil
}

// This checks the actual combined restore-and-writer consumer, not archive
// integrity or the general native restore primitive. Inspection and backup
// of incompatible sources remain available.
func operatorWriterSchema(version int) error {
	if controller.SupportsControllerSchema(version) {
		return nil
	}
	return operatorError("writer_schema", fmt.Sprintf("Controller schema %d is unsupported for writer preparation by this runtime; preserve the archive and select a compatible runtime or a separate data-only recovery", version))
}

func createOperatorPlan(ctx context.Context, archive, configPath, agentPath, planPath string, native controller.NativeDumpProfile, psql string, daemonUID *uint32, w io.Writer) error {
	m, material, err := recovery.InspectMaterial(ctx, archive)
	if err != nil {
		return err
	}
	schemaErr := operatorWriterSchema(m.Snapshot.SchemaVersion)
	if configPath == "" || schemaErr != nil {
		report, err := previewControllerRecoveryMaterial(ctx, m, material, recoveryReconciliationInput{})
		result := map[string]any{"state": "source_inspected", "report": report, "next": "Select and observe an independent destination to produce an executable plan."}
		if schemaErr != nil {
			action := diagnostic.Describe(schemaErr).Cause
			report.finding("writer_preparation_schema", "unsupported", action, schemaErr)
			result["report"], result["next"] = report, action
			if configPath != "" {
				// No target access or executable plan for a known
				// incompatible combined operation. Retain source evidence.
				result["state"] = "not_published"
				return errors.Join(schemaErr, err, emitRecovery(w, result))
			}
		}
		return errors.Join(err, emitRecovery(w, result))
	}
	loaded, err := loadSelectedController(configPath)
	if err != nil {
		return err
	}
	c := loaded.config
	_, old, err := publicCertificateChain(material.Certificate)
	if err != nil {
		return err
	}
	_, next, err := publicCertificateChain(loaded.material.Certificate)
	if err != nil {
		return err
	}
	generation := protocol.WriterKey(next)
	if c.Epoch != m.Snapshot.Epoch || generation == protocol.WriterKey(old) {
		return operatorError("writer_selection", "destination must retain the data epoch and select a fresh management writer key")
	}
	var trust *recoveryTrustInput
	if agentPath != "" {
		var a agentConfig
		if err := readSelectedConfig(agentPath, &a); err != nil {
			return err
		}
		trust, err = selectedAgentTrust(a)
		if err != nil {
			return err
		}
	}
	report, err := previewControllerRecoveryMaterial(ctx, m, material, recoveryReconciliationInput{
		Binding:         &controllerRestoreBinding{DSN: c.DSN, Listen: c.Listen, Socket: c.Socket, LocalOwners: c.LocalOwners, TLS: &c.TLS},
		ObserveDatabase: true, DaemonUID: daemonUID, Trust: trust, SelectedMaterial: &loaded.material,
		Native: &controller.RestoreNativeProfile{Psql: psql, Service: native.Service, ServiceFile: native.ServiceFile},
	})
	if err != nil {
		return err
	}
	result := map[string]any{"state": "not_published", "report": report, "writer_generation": generation}
	if report.Target == nil {
		return errors.Join(operatorError("plan", "destination not observed; resolve the reported connection issue and plan again"), emitRecovery(w, result))
	}
	p := operatorRecoveryPlan{Version: 1, Report: report, SourceCertificate: material.Certificate, Generation: generation, Native: native}
	if err := publishOperatorPlan(planPath, p); err != nil {
		return errors.Join(err, emitRecovery(w, result))
	}
	result["state"], result["plan"] = "planned", planPath
	result["next"] = "Resolve applicable dependencies, exclusive destination and old-writer isolation; confirm apply. Observed dependencies alone do not authorize activation."
	return emitRecovery(w, result)
}

func recordForPlan(recordPath string, p operatorRecoveryPlan) (controller.RestoreOperation, error) {
	record, err := controller.ReadRestoreOperation(recordPath)
	if err != nil {
		return record, err
	}
	if record.Intent != nil {
		if !reflect.DeepEqual(record.Intent.Source, p.Report.Source) || record.Intent.Target == nil || p.Report.Target == nil {
			return record, operatorError("record_selection", "restore record differs from the accepted plan")
		}
		before := *record.Intent.Target
		before.ObservedAt = p.Report.Target.ObservedAt
		if !reflect.DeepEqual(before, *p.Report.Target) {
			return record, operatorError("record_selection", "restore record selects a different destination observation")
		}
	}
	return record, nil
}

func operatorRecordPath(plan, selected string) string {
	if selected != "" {
		return selected
	}
	return plan + ".restore"
}

func inspectOperatorRecovery(ctx context.Context, planPath, configPath, recordPath string, w io.Writer, panel bool) error {
	p, err := readOperatorPlan(planPath)
	if err != nil {
		return err
	}
	if _, err := os.Lstat(recordPath); errors.Is(err, os.ErrNotExist) {
		return emitRecovery(w, map[string]any{"state": "planned", "writer_generation": p.Generation, "findings": p.Report.Findings})
	} else if err != nil {
		return diagnostic.Wrap("recovery.operator.record", err)
	}
	record, err := recordForPlan(recordPath, p)
	if err != nil {
		return err
	}
	if configPath == "" {
		return emitRecovery(w, record)
	}
	var selected controllerConfig
	if err := readSelectedConfig(configPath, &selected); err != nil {
		return err
	}
	if selected.Epoch != p.Report.Source.Snapshot.Epoch {
		return operatorError("selection", "selected Controller epoch differs from the accepted plan")
	}
	cfg, err := pgxpool.ParseConfig(selected.DSN)
	if err != nil {
		return diagnostic.Wrap("recovery.operator.target", err)
	}
	observe := controller.ObserveRecoveryWriter
	if panel {
		observe = controller.ObservePanelRecoveryWriter
	}
	status, err := observe(ctx, recordPath, cfg.ConnConfig, p.Generation, p.predecessor())
	if err != nil {
		return errors.Join(err, emitRecovery(w, map[string]any{"restore": record, "writer": status}))
	}
	return emitRecovery(w, map[string]any{"restore": record, "writer": status,
		"note": "Current-generation contact is historical evidence, not continuous data-plane health. Verify actual services separately."})
}

func applyOperatorRecovery(ctx context.Context, action, archive, configPath, planPath, recordPath, scratch string, confirm, reconciled bool, w io.Writer) (err error) {
	report := map[string]any{}
	defer func() {
		if len(report) != 0 {
			err = errors.Join(err, emitRecovery(w, report))
		}
	}()
	if !confirm {
		return operatorError("confirm", "review selected dependencies, exclusive destination, old-writer isolation and rollback; use -confirm to execute the accepted operation")
	}
	p, err := readOperatorPlan(planPath)
	if err != nil {
		return err
	}
	// Revalidate even a plan published by an earlier executable. Do not
	// enter the native executor or create an admitted restore record when
	// the combined operation cannot prepare this source schema.
	if err := operatorWriterSchema(p.Report.Source.Snapshot.SchemaVersion); err != nil {
		return err
	}
	loaded, leaf, err := selectedPlanController(p, configPath)
	if err != nil {
		return err
	}
	cfg, err := pgxpool.ParseConfig(loaded.config.DSN)
	if err != nil {
		return diagnostic.Wrap("recovery.operator.target", err)
	}
	_, statErr := os.Lstat(recordPath)
	if errors.Is(statErr, os.ErrNotExist) {
		if action == "resume" {
			return operatorError("resume", "no restore record exists; use apply with the accepted plan and selected archive")
		}
		if archive == "" {
			return operatorError("archive", "select the accepted backup archive")
		}
		result, restoreErr := controller.RestoreRecoveryDatabaseRecorded(ctx, archive, controller.RestoreDatabaseInput{
			Expected: p.preview(), Target: cfg.ConnConfig, ScratchParent: scratch, Native: p.Native,
		}, recordPath)
		report["restore_result"] = result
		if restoreErr != nil {
			return restoreErr
		}
	} else if statErr != nil {
		return diagnostic.Wrap("recovery.operator.record", statErr)
	} else if action == "apply" {
		return operatorError("record_exists", "restore record already exists; use status or resume, not another native restore")
	}
	record, err := recordForPlan(recordPath, p)
	if err != nil {
		return err
	}
	status, err := controller.ObserveRecoveryWriter(ctx, recordPath, cfg.ConnConfig, p.Generation, p.predecessor())
	if err != nil {
		return err
	}
	report["restore"] = record
	report["writer_before"] = status
	if record.Intent == nil || record.State == controller.RestoreNotStarted {
		return operatorError("restore_not_started", "no admitted restore; inspect the record and select a fresh plan/record if appropriate")
	}
	if status.State != "prepared" && record.State != controller.RestoreIdentityVerified {
		// Native outcome/termination and data equality are not inferred
		// from the identity alone. Never re-run an admitted native restore.
		_, observation, err := controller.ReconcileRestoreOperation(ctx, recordPath, cfg.ConnConfig)
		report["reconciliation"] = observation
		if err != nil {
			return err
		}
		if !reconciled || observation.State != controller.RestoreIdentityMatches {
			return operatorError("uncertain_restore", "restore outcome is not verified; reconcile native process termination and actual data independently before explicit -accept-reconciled")
		}
	}
	transition, err := controller.PrepareRestoredWriter(ctx, recordPath, cfg.ConnConfig, controller.WriterTransitionInput{
		Expected: record, SourceCertificatePEM: p.SourceCertificate, SelectedCertificate: leaf,
	})
	report["transition"] = transition
	return err
}

func prepareOperatorNode(ctx context.Context, configPath, replacement, certPath, artifact, previous, expectedGeneration, clientCAPath string, confirm bool, w io.Writer) error {
	if !confirm {
		return operatorError("node_confirm", "stop the selected Agent, preserve its native service state, and confirm the selected endpoint and writer with -confirm")
	}
	var current, next agentConfig
	if err := readSelectedConfig(configPath, &current); err != nil {
		return err
	}
	if replacement == "" {
		next = current
	} else if err := readSelectedConfig(replacement, &next); err != nil {
		return err
	}
	if next.Node != current.Node || next.Epoch != current.Epoch || next.Journal != current.Journal {
		return operatorError("node_identity", "replacement configuration must select the actual same node, epoch and configured journal")
	}
	// Startup reads overrides next to the installed config, not the
	// replacement proposal. Surface a mismatch before binding the journal.
	if _, err := readLocalManagementPaths(configPath, next); err != nil {
		return diagnostic.WithDetail("recovery.operator.node_prepare", "configuration", "Check the installed Agent routes with recovery node management-paths show. Prepare the replacement routes and explicitly select inherit before handover if the saved override belongs to the old Controller.", err)
	}
	if _, err := agentRegistry(next); err != nil {
		return diagnostic.Wrap("recovery.operator.agent_registry", err)
	}
	trust, err := selectedAgentTrust(next)
	if err != nil {
		return err
	}
	chain, leaf, err := loadPublicChain(certPath)
	if err != nil {
		return err
	}
	if err := verifyRecoveryChain(chain, trust.ServerRoots, trust.ServerName, x509.ExtKeyUsageServerAuth, time.Now()); err != nil {
		return diagnostic.Wrap("recovery.operator.server_trust", err)
	}
	generation := protocol.WriterKey(leaf)
	if expectedGeneration != "" && expectedGeneration != generation {
		return operatorError("node_generation", "selected Controller certificate differs from the independently accepted writer generation")
	}
	if clientCAPath != "" {
		ca, err := os.ReadFile(clientCAPath)
		if err != nil {
			return diagnostic.Wrap("recovery.operator.client_ca", err)
		}
		roots := x509.NewCertPool()
		if !roots.AppendCertsFromPEM(ca) {
			return operatorError("client_ca", "selected destination client CA bundle is invalid")
		}
		if err := verifyRecoveryChain(trust.ClientChain, roots, "", x509.ExtKeyUsageClientAuth, time.Now()); err != nil {
			return diagnostic.Wrap("recovery.operator.client_trust", err)
		}
	}
	binding, manifest, err := agent.BindAndBackupWriterGeneration(ctx, current.Journal, current.Node, current.Epoch, artifact, previous, generation)
	if err != nil {
		return errors.Join(err, emitRecovery(w, map[string]any{"binding": binding, "next": "If an artifact exists, inspect it with node status before retrying. If binding committed without publication, retry the exact generation with a new private artifact path; never restore a stale journal."}))
	}
	b, err := json.Marshal(manifest)
	if err != nil {
		return diagnostic.Wrap("recovery.operator.manifest", err)
	}
	return emitRecovery(w, map[string]any{"state": "prepared", "binding": binding, "manifest": manifest,
		"manifest_sha256": protocol.Digest(b), "certificate_sha256": protocol.Digest(trust.ClientChain[0]),
		"next": "Transfer the protected artifact and independently accepted manifest digest and public client certificate to the destination; admit before resuming remote management."})
}

// A lost command response need not cause another native capture. Reopen
// published metadata and compute the canonical digest; actual component
// verification remains the admission executor's responsibility.
func inspectOperatorNodeArtifact(ctx context.Context, artifact, certPath string, w io.Writer) error {
	if artifact == "" {
		return operatorError("node_artifact", "select a published Agent artifact directory")
	}
	manifest, err := recovery.ReadAgentStateManifest(ctx, artifact)
	if err != nil {
		return err
	}
	data, err := json.Marshal(manifest)
	if err != nil {
		return diagnostic.Wrap("recovery.operator.manifest", err)
	}
	out := map[string]any{"state": "manifest_observed", "manifest": manifest, "manifest_sha256": protocol.Digest(data),
		"note": "Metadata only; verify independent provenance and select the actual native artifact for admission."}
	if certPath != "" {
		_, leaf, err := loadPublicChain(certPath)
		if err != nil {
			return err
		}
		out["certificate_sha256"] = protocol.Digest(leaf.Raw)
	}
	return emitRecovery(w, out)
}

func admitOperatorNode(ctx context.Context, planPath, configPath, recordPath, artifact, manifestDigest, certPath, registrationPath, scratch string, confirm bool, w io.Writer) (err error) {
	if !confirm {
		return operatorError("node_confirm", "confirm the actual stopped Agent selection, protected artifact, trusted client identity and reconciled native effects")
	}
	p, err := readOperatorPlan(planPath)
	if err != nil {
		return err
	}
	loaded, _, err := selectedPlanController(p, configPath)
	if err != nil {
		return err
	}
	if _, err := recordForPlan(recordPath, p); err != nil {
		return err
	}
	cfg, err := pgxpool.ParseConfig(loaded.config.DSN)
	if err != nil {
		return diagnostic.Wrap("recovery.operator.target", err)
	}
	chain, leaf, err := loadPublicChain(certPath)
	if err != nil {
		return err
	}
	if err := verifyRecoveryChain(chain, loaded.tls.ClientCAs, "", x509.ExtKeyUsageClientAuth, time.Now()); err != nil {
		return diagnostic.Wrap("recovery.operator.client_trust", err)
	}
	manifest, err := recovery.ReadAgentStateManifest(ctx, artifact)
	if err != nil {
		return err
	}
	data, err := json.Marshal(manifest)
	if err != nil {
		return diagnostic.Wrap("recovery.operator.manifest", err)
	}
	if !protocol.ValidDigest(manifestDigest) || protocol.Digest(data) != manifestDigest {
		return operatorError("node_manifest", "artifact manifest does not match the independently accepted digest")
	}
	selection := controller.WriterHandoverSelection{CertificateSHA256: protocol.Digest(leaf.Raw)}
	if registrationPath != "" {
		var r protocol.NodeRegistration
		if err := readSelectedConfig(registrationPath, &r); err != nil {
			return err
		}
		selection.Registration = &r
	}
	stage, err := os.MkdirTemp(scratch, "nodrix-operator-node-")
	if err != nil {
		return diagnostic.Wrap("recovery.operator.node_stage", err)
	}
	defer func() {
		err = errors.Join(err, diagnostic.Wrap("recovery.operator.node_stage_cleanup", os.RemoveAll(stage)))
	}()
	handover, err := agent.StageWriterHandover(ctx, artifact, filepath.Join(stage, "verified"), manifest)
	if err != nil {
		return err
	}
	if handover.Generation != p.Generation || manifest.Epoch != loaded.config.Epoch {
		return operatorError("node_generation", "selected Agent artifact belongs to another writer or epoch")
	}
	status, err := controller.ObserveRecoveryWriter(ctx, recordPath, cfg.ConnConfig, p.Generation, p.predecessor())
	if err != nil {
		return err
	}
	if status.State != "prepared" {
		return operatorError("writer_not_prepared", "selected destination writer is not prepared; inspect or resume recovery")
	}
	store, err := controller.OpenWithWriterKey(ctx, loaded.config.DSN, loaded.config.Epoch, p.Generation)
	if err != nil {
		return err
	}
	defer store.Close()
	result, err := store.AdmitWriterHandover(ctx, handover, selection)
	if outputErr := emitRecovery(w, result); outputErr != nil {
		return errors.Join(err, outputErr)
	}
	return err
}
