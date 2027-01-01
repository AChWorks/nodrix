package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/recovery"
)

type panelImport struct {
	ID              string            `json:"id"`
	At              time.Time         `json:"at"`
	Bytes           uint64            `json:"bytes"`
	SHA256          string            `json:"sha256"`
	Manifest        recovery.Manifest `json:"manifest"`
	SourceBackupID  string            `json:"source_backup_id,omitempty"`
	SourceCatalogID string            `json:"source_catalog_id,omitempty"`
}
type panelPlanSummary struct {
	ID, Target string
	At         time.Time
}
type panelPlanSelection struct {
	Target string `json:"target"`
}
type panelNativeResult struct{ Value any }

func (r *panelNativeResult) Write([]byte) (int, error) {
	return 0, errors.New("expected typed recovery result")
}
func (r *panelNativeResult) receiveRecoveryResult(v any) error { r.Value = v; return nil }

func publishPanelJSON(path string, value any) error {
	f, e := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		return e
	}
	e = json.NewEncoder(f).Encode(value)
	if e == nil {
		e = f.Sync()
	}
	e = errors.Join(e, f.Close())
	if e != nil {
		return e
	}
	dir, e := os.Open(filepath.Dir(path))
	if e != nil {
		return e
	}
	defer dir.Close()
	return dir.Sync()
}
func (p *panel) readImport(id string) (panelImport, error) {
	var m panelImport
	dir, e := p.restoreDir(id)
	if e != nil {
		return m, e
	}
	if e = config(filepath.Join(dir, "import.json"), &m); e != nil {
		return m, e
	}
	if m.ID != id || m.Bytes == 0 || m.SHA256 == "" {
		return m, panelError("restore.import", "The selected import record is invalid.")
	}
	return m, nil
}
func (p *panel) restoreHome(w http.ResponseWriter, r *http.Request, s panelSession) {
	v := p.page(r, s, "restore")
	// Local selection is optional. Offline imports must still work when
	// the source catalog is unavailable.
	if path, err := p.catalog(&v, r.URL.Query().Get("catalog")); err == nil {
		if c, err := controller.ListBackupCatalog(r.Context(), path); err == nil {
			v.Overview.Catalog = c
			v.CatalogObserved = true
		}
	}
	var e error
	v.Imports, v.IncompleteImports, e = p.listImports(r.Context())
	if e != nil {
		p.fail(w, r, v, "restore.list", e)
		return
	}
	p.render(w, r, v, http.StatusOK)
}

// Import the exact selected catalog artifact, not a path supplied by the
// browser. OpenCatalogBackup verifies its receipt (or the archive itself);
// ReceiveArchive verifies both its identity and native structure again while
// publishing the private restore copy.
func (p *panel) importCatalogBackup(w http.ResponseWriter, r *http.Request, s panelSession) {
	if !panelForm(w, r, s) {
		return
	}
	v, catalog, err := p.backupPage(r, s, "backup", r.PostForm.Get("catalog"))
	if err != nil {
		p.fail(w, r, v, "restore.catalog", err)
		return
	}
	backupID := r.PathValue("id")
	if backupID == "" && r.URL.Path == "/restore/catalog" {
		backupID = r.PostForm.Get("backup_id")
	}
	if !diagnostic.ValidRequestID(backupID) {
		http.NotFound(w, r)
		return
	}
	f, entry, artifact, err := controller.OpenCatalogBackup(r.Context(), catalog, backupID)
	if entry.ID == "" {
		entry = controller.BackupEntry{ID: backupID, State: controller.BackupOutcomeUnknown, ArtifactState: controller.BackupArtifactUnavailable}
	}
	v.Backup = &entry
	// Error rendering does not load the catalog-filtered delivery choices.
	v.Destinations = nil
	if err != nil {
		p.fail(w, r, v, "restore.source", err)
		return
	}
	defer f.Close()
	id := diagnostic.NewRequestID()
	dir := filepath.Join(p.cfg.State, "restore-"+id)
	if err = os.Mkdir(dir, 0700); err != nil {
		p.fail(w, r, v, "restore.directory", err)
		return
	}
	archive := filepath.Join(dir, "archive.zip")
	result, err := recovery.ReceiveArchive(r.Context(), archive, f,
		recovery.ArchiveExpectation{Bytes: &artifact.Bytes, SHA256: artifact.SHA256}, nil)
	if err != nil {
		cleanupFailedImport(dir, archive)
		p.fail(w, r, v, "restore.import", err)
		return
	}
	m := panelImport{ID: id, At: time.Now().UTC(), Bytes: result.Bytes, SHA256: result.SHA256, Manifest: result.Manifest,
		SourceBackupID: backupID, SourceCatalogID: v.Catalog}
	p.publishImport(w, r, v, dir, m)
}

func (p *panel) publishImport(w http.ResponseWriter, r *http.Request, v panelPage, dir string, m panelImport) {
	if err := publishPanelJSON(filepath.Join(dir, "import.json"), m); err != nil {
		slog.Warn("panel import record publication uncertain", "import_id", m.ID)
		p.fail(w, r, v, "restore.import_record", err)
		return
	}
	slog.Info("panel restore import verified", "actor", "panel-owner:"+p.cfg.Owner, "import_id", m.ID, "bytes", m.Bytes)
	p.redirect(w, r, "/restore/"+m.ID)
}

func cleanupFailedImport(dir, archive string) {
	// Do not remove a usable final name when native publication may
	// have completed. No import record means it is not admitted.
	if _, err := os.Lstat(archive); errors.Is(err, os.ErrNotExist) {
		_ = os.Remove(dir)
	}
}

func (p *panel) importBackup(w http.ResponseWriter, r *http.Request, s panelSession) {
	v := p.page(r, s, "restore")
	id := diagnostic.NewRequestID()
	dir := filepath.Join(p.cfg.State, "restore-"+id)
	archive := filepath.Join(dir, "archive.zip")
	var result recovery.ArchiveReceipt
	var err error
	// The multipart form streams after session and CSRF validation.
	// The browser's filenames are never used as filesystem paths.
	if strings.HasPrefix(r.Header.Get("Content-Type"), "multipart/form-data") {
		reader, e := r.MultipartReader()
		if e != nil {
			p.fail(w, r, v, "restore.upload", e)
			return
		}
		first, e := reader.NextPart()
		if e != nil || first.FormName() != "csrf" {
			http.Error(w, "Missing upload confirmation.", http.StatusForbidden)
			return
		}
		// This bound describes the small CSRF field, not the archive.
		token, e := io.ReadAll(io.LimitReader(first, 256))
		first.Close()
		if e != nil || !panelCSRF(w, r, s, string(token)) {
			return
		}
		kind, e := reader.NextPart()
		if e != nil || kind.FormName() != "kind" {
			http.Error(w, "Select the backup file type.", http.StatusBadRequest)
			return
		}
		mode, e := io.ReadAll(io.LimitReader(kind, 64))
		kind.Close()
		if e != nil {
			p.fail(w, r, v, "restore.upload", e)
			return
		}
		if e = os.Mkdir(dir, 0700); e != nil {
			p.fail(w, r, v, "restore.directory", e)
			return
		}
		switch string(mode) {
		case "ordinary":
			part, e := reader.NextPart()
			if e != nil || part.FormName() != "files" || part.FileName() == "" {
				err = panelError("restore.upload", "Select one complete native ZIP.")
				break
			}
			// Validate the enclosing form before ReceiveArchive publishes the
			// private staged bytes. Keep uncertain publication evidence intact.
			result, err = recovery.ReceiveArchive(r.Context(), archive, part, recovery.ArchiveExpectation{}, func(recovery.ArchiveReceipt) error {
				if _, nextErr := reader.NextPart(); nextErr != io.EOF {
					return panelError("restore.upload", "For multiple ZIP parts, select multipart import.")
				}
				return nil
			})
			part.Close()
		case "multipart":
			var paths []string
			for {
				part, e := reader.NextPart()
				if e == io.EOF {
					break
				}
				if e != nil {
					err = e
					break
				}
				if part.FormName() != "files" || part.FileName() == "" {
					part.Close()
					err = panelError("restore.upload", "Select ZIP part files.")
					break
				}
				f, e := os.CreateTemp(dir, "part-")
				if e != nil {
					part.Close()
					err = e
					break
				}
				paths = append(paths, f.Name())
				_, e = io.Copy(f, part)
				part.Close()
				if e == nil {
					e = f.Sync()
				}
				e = errors.Join(e, f.Close())
				if e != nil {
					err = e
					break
				}
			}
			if err == nil {
				result, err = recovery.MergeParts(r.Context(), archive, paths, recovery.ArchiveExpectation{})
			}
			for _, path := range paths {
				_ = os.Remove(path)
			}
		default:
			err = panelError("restore.upload", "Select ordinary ZIP or multipart ZIP import.")
		}
	} else {
		if !panelForm(w, r, s) {
			return
		}
		paths := []string{}
		for _, path := range strings.Split(r.PostForm.Get("paths"), "\n") {
			path = strings.TrimSpace(path)
			if path == "" {
				continue
			}
			if !filepath.IsAbs(path) {
				p.fail(w, r, v, "restore.local", panelError("restore.path", "Select absolute server-local ZIP paths."))
				return
			}
			paths = append(paths, path)
		}
		if len(paths) == 0 {
			p.fail(w, r, v, "restore.local", panelError("restore.path", "Select at least one server-local ZIP."))
			return
		}
		if e := os.Mkdir(dir, 0700); e != nil {
			p.fail(w, r, v, "restore.directory", e)
			return
		}
		switch r.PostForm.Get("kind") {
		case "ordinary":
			if len(paths) != 1 {
				err = panelError("restore.path", "Select one complete native ZIP.")
				break
			}
			f, e := recovery.OpenArchiveInput(paths[0])
			if e != nil {
				err = e
				break
			}
			result, err = recovery.ReceiveArchive(r.Context(), archive, f, recovery.ArchiveExpectation{}, nil)
			f.Close()
		case "multipart":
			result, err = recovery.MergeParts(r.Context(), archive, paths, recovery.ArchiveExpectation{})
		default:
			err = panelError("restore.path", "Select ordinary ZIP or multipart ZIP import.")
		}
	}
	if err != nil {
		cleanupFailedImport(dir, archive)
		p.fail(w, r, v, "restore.import", err)
		return
	}
	m := panelImport{ID: id, At: time.Now().UTC(), Bytes: result.Bytes, SHA256: result.SHA256, Manifest: result.Manifest}
	p.publishImport(w, r, v, dir, m)
}
func (p *panel) importPage(r *http.Request, s panelSession) (panelPage, string, error) {
	v := p.page(r, s, "import")
	id := r.PathValue("id")
	m, e := p.readImport(id)
	if e != nil {
		return v, "", e
	}
	v.Import = &m
	dir, e := p.restoreDir(id)
	if e != nil {
		return v, "", e
	}
	files, e := os.ReadDir(dir)
	if e != nil {
		return v, "", e
	}
	for _, f := range files {
		pid, ok := strings.CutPrefix(f.Name(), "plan-")
		if !ok || !diagnostic.ValidRequestID(pid) || !f.IsDir() {
			continue
		}
		var selectTarget panelPlanSelection
		pd := filepath.Join(dir, f.Name())
		if config(filepath.Join(pd, "selection.json"), &selectTarget) != nil {
			continue
		}
		if _, e := readOperatorPlan(filepath.Join(pd, "plan.json")); e != nil {
			continue
		}
		var at time.Time
		if info, e := f.Info(); e == nil {
			at = info.ModTime()
		}
		v.Plans = append(v.Plans, panelPlanSummary{ID: pid, Target: selectTarget.Target, At: at})
	}
	return v, dir, nil
}
func (p *panel) restoreImport(w http.ResponseWriter, r *http.Request, s panelSession) {
	v, _, e := p.importPage(r, s)
	if e != nil {
		p.fail(w, r, v, "restore.import", e)
		return
	}
	p.render(w, r, v, http.StatusOK)
}
func (p *panel) planRestore(w http.ResponseWriter, r *http.Request, s panelSession) {
	if !panelForm(w, r, s) {
		return
	}
	v, dir, e := p.importPage(r, s)
	if e != nil {
		p.fail(w, r, v, "restore.plan", e)
		return
	}
	target := r.PostForm.Get("target")
	if !filepath.IsAbs(target) {
		p.fail(w, r, v, "restore.target", panelError("restore.target", "Select an independently prepared absolute destination configuration."))
		return
	}
	if e = verifyPanelImport(r.Context(), filepath.Join(dir, "archive.zip"), *v.Import); e != nil {
		p.fail(w, r, v, "restore.source", e)
		return
	}
	pid := diagnostic.NewRequestID()
	pd := filepath.Join(dir, "plan-"+pid)
	if e = os.Mkdir(pd, 0700); e != nil {
		p.fail(w, r, v, "restore.plan", e)
		return
	}
	var result panelNativeResult
	native := p.cfg.NativeRestore
	e = createOperatorPlan(r.Context(), filepath.Join(dir, "archive.zip"), target, r.PostForm.Get("agent_config"), filepath.Join(pd, "plan.json"), native, p.cfg.Psql, nil, &result)
	if m, ok := result.Value.(map[string]any); ok {
		if report, ok := m["report"].(recoveryReconciliation); ok {
			v.Report = &report
			v.SourceRunning = p.sourceWriterRunning(report.Source.Snapshot.Epoch)
		}
	}
	if e != nil {
		p.fail(w, r, v, "restore.plan", e)
		return
	}
	if _, e = readOperatorPlan(filepath.Join(pd, "plan.json")); e != nil {
		p.fail(w, r, v, "restore.plan", panelError("restore.plan", "No executable plan was produced. Review the source and destination findings."))
		return
	}
	if e = publishPanelJSON(filepath.Join(pd, "selection.json"), panelPlanSelection{Target: target}); e != nil {
		p.fail(w, r, v, "restore.plan_record", e)
		return
	}
	p.redirect(w, r, "/restore/"+v.Import.ID+"/plans/"+pid)
}
func (p *panel) planPage(r *http.Request, s panelSession) (panelPage, string, string, error) {
	v, dir, e := p.importPage(r, s)
	v.Page = "plan"
	if e != nil {
		return v, "", "", e
	}
	id := r.PathValue("plan")
	if !diagnostic.ValidRequestID(id) {
		return v, "", "", panelError("restore.plan", "Invalid plan identifier.")
	}
	pd := filepath.Join(dir, "plan-"+id)
	if e = panelPrivateDir(pd, false); e != nil {
		return v, "", "", e
	}
	var selection panelPlanSelection
	if e = config(filepath.Join(pd, "selection.json"), &selection); e != nil {
		return v, "", "", e
	}
	plan := filepath.Join(pd, "plan.json")
	rec := filepath.Join(pd, "record")
	native, e := readOperatorPlan(plan)
	if e != nil {
		return v, "", "", e
	}
	v.PlanID = id
	v.Plan = &native
	v.Report = &native.Report
	v.SourceRunning = p.sourceWriterRunning(native.Report.Source.Snapshot.Epoch)
	v.TargetConfig = selection.Target
	if _, e = os.Lstat(rec); e == nil {
		v.RecordPresent = true
		result := panelNativeResult{}
		e = inspectOperatorRecovery(r.Context(), plan, selection.Target, rec, &result, true)
		if m, ok := result.Value.(map[string]any); ok {
			if record, ok := m["restore"].(controller.RestoreOperation); ok {
				v.Restore = &record
			}
			if writer, ok := m["writer"].(controller.RecoveryWriterStatus); ok {
				v.Writer = &writer
				v.LocalSuccessor = v.SourceRunning && writer.State == "prepared" && p.backup.store != nil && p.backup.store.WriterGeneration() == writer.Generation
			}
		}
		if e != nil {
			v.Error = diagnostic.Describe(e).String()
		}
	} else if !errors.Is(e, os.ErrNotExist) {
		return v, "", "", e
	}
	return v, plan, rec, nil
}
func (p *panel) restorePlan(w http.ResponseWriter, r *http.Request, s panelSession) {
	v, _, _, e := p.planPage(r, s)
	if e != nil {
		p.fail(w, r, v, "restore.plan", e)
		return
	}
	p.render(w, r, v, http.StatusOK)
}
func (p *panel) sourceWriterRunning(epoch string) bool {
	if p.backup == nil {
		return false
	}
	g, _ := p.backup.snapshot()
	return g.config.Epoch == epoch
}

func (v panelPage) RecoveryUID() int { return os.Geteuid() }

func (p *panel) applyRestore(w http.ResponseWriter, r *http.Request, s panelSession) {
	if !panelForm(w, r, s) {
		return
	}
	v, plan, rec, e := p.planPage(r, s)
	if e != nil {
		p.fail(w, r, v, "restore.apply", e)
		return
	}
	if r.PostForm.Get("confirm") != "yes" {
		p.fail(w, r, v, "restore.confirm", panelError("restore.confirm", "Confirm exclusive destination, old-writer isolation, dependency preparation and rollback."))
		return
	}
	// A running Controller for the source epoch is not isolated. Use
	// the same panel's independent recovery mode after the local
	// operator stops the old writer, as required by native recovery.
	if p.sourceWriterRunning(v.Plan.Report.Source.Snapshot.Epoch) {
		p.fail(w, r, v, "restore.writer", panelError("restore.writer", "The source epoch Controller is running here. Isolate the old writer and use the destination-local recovery panel."))
		return
	}
	dir, e := p.restoreDir(v.Import.ID)
	if e != nil {
		p.fail(w, r, v, "restore.import", e)
		return
	}
	action := r.PostForm.Get("action")
	if action == "apply" {
		if e = verifyPanelImport(r.Context(), filepath.Join(dir, "archive.zip"), *v.Import); e != nil {
			p.fail(w, r, v, "restore.source", e)
			return
		}
	}
	if action != "apply" && action != "resume" {
		p.fail(w, r, v, "restore.action", panelError("restore.action", "Select apply or resume."))
		return
	}
	var result panelNativeResult
	e = applyOperatorRecovery(p.ctx, action, filepath.Join(dir, "archive.zip"), v.TargetConfig, plan, rec, "", true, r.PostForm.Get("reconciled") == "yes", &result)
	slog.Info("panel native restore request", "actor", "panel-owner:"+p.cfg.Owner, "import_id", v.Import.ID, "plan_id", v.PlanID, "action", action)
	if e != nil {
		current, _, _, readErr := p.planPage(r, s)
		if readErr == nil {
			v = current
		}
		p.fail(w, r, v, "restore.apply", e)
		return
	}
	p.redirect(w, r, "/restore/"+v.Import.ID+"/plans/"+v.PlanID)
}
func (p *panel) admitNode(w http.ResponseWriter, r *http.Request, s panelSession) {
	if !panelForm(w, r, s) {
		return
	}
	v, plan, rec, e := p.planPage(r, s)
	if e != nil {
		p.fail(w, r, v, "restore.node", e)
		return
	}
	var result panelNativeResult
	e = admitOperatorNode(p.ctx, plan, v.TargetConfig, rec, r.PostForm.Get("artifact"), r.PostForm.Get("digest"), r.PostForm.Get("client_cert"), r.PostForm.Get("registration"), "", r.PostForm.Get("confirm") == "yes", &result)
	if e != nil {
		p.fail(w, r, v, "restore.node", e)
		return
	}
	p.redirect(w, r, "/restore/"+v.Import.ID+"/plans/"+v.PlanID)
}

func verifyPanelImport(ctx context.Context, path string, expected panelImport) error {
	f, err := openConfig(path)
	if err != nil {
		return diagnostic.Wrap("panel.restore.source", err)
	}
	defer f.Close()
	h := sha256.New()
	buf := make([]byte, 128*1024)
	var n uint64
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		count, e := f.Read(buf)
		if count > 0 {
			h.Write(buf[:count])
			n += uint64(count)
		}
		if e == io.EOF {
			break
		}
		if e != nil {
			return diagnostic.Wrap("panel.restore.source", e)
		}
	}
	if n != expected.Bytes || hex.EncodeToString(h.Sum(nil)) != expected.SHA256 {
		return panelError("restore.source", "The imported archive differs from its verified byte identity; import the intended file again.")
	}
	return nil
}
