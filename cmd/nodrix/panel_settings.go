package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"syscall"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/recovery"
)

// The existing Controller configuration is the single authority for backup
// policies. Each worker set and on-demand snapshot uses the same immutable
// effective configuration/material generation. The optional panel does not
// run a second scheduler, open another writer or maintain a policy database.
type backupGeneration struct {
	config     controllerConfig
	material   recovery.Material
	schedules  []controller.BackupSchedule
	deliveries []controller.BackupDeliveryPolicy
	retention  []controller.BackupRetentionPolicy
	failures   []string
	revision   string
}

func backupGenerationFor(c controllerConfig, material recovery.Material) backupGeneration {
	g := backupGeneration{config: c, material: material}
	sum := sha256.Sum256(material.Config)
	g.revision = hex.EncodeToString(sum[:])
	var err error
	g.schedules, err = parseBackupSchedules(c.BackupSchedules)
	if err != nil {
		g.failures = append(g.failures, "backup_schedules: "+err.Error())
	} else {
		g.deliveries, err = parseBackupDeliveryPolicies(c.BackupDeliveries, g.schedules)
		if err != nil {
			g.failures = append(g.failures, "backup_deliveries: "+err.Error())
		}
		for _, p := range g.deliveries {
			if p.Paused {
				continue
			}
			selection, _ := p.Selection()
			for i := range g.schedules {
				if g.schedules[i].ID == p.ScheduleID {
					g.schedules[i].Deliveries = append(g.schedules[i].Deliveries, selection)
				}
			}
		}
	}
	g.retention, err = parseBackupRetention(c.BackupRetention)
	if err != nil {
		g.failures = append(g.failures, "backup_retention: "+err.Error())
	}
	return g
}

type backupWorkers struct {
	stop context.CancelFunc
	done chan struct{}
}

func startBackupWorkers(ctx context.Context, store *controller.Store, g backupGeneration) backupWorkers {
	stop, cancel := context.WithCancel(ctx)
	w := backupWorkers{stop: cancel, done: make(chan struct{})}
	for _, failure := range g.failures {
		slog.Warn("optional backup configuration unavailable", "detail", failure)
	}
	var wg sync.WaitGroup
	launch := func(run func()) { wg.Add(1); go func() { defer wg.Done(); run() }() }
	for _, p := range g.schedules {
		if !p.Paused {
			launch(func() { store.RunBackupScheduleUntil(ctx, stop, p, g.material) })
		}
	}
	for _, p := range g.deliveries {
		if !p.Paused {
			launch(func() { controller.RunBackupDeliveryPolicyUntil(ctx, stop, p, nil) })
		}
	}
	for _, p := range g.retention {
		if !p.Paused {
			launch(func() { controller.RunBackupRetentionUntil(ctx, stop, p) })
		}
	}
	go func() { wg.Wait(); close(w.done) }()
	return w
}

type backupManager struct {
	store    *controller.Store
	path     string
	mu       sync.RWMutex
	current  backupGeneration
	applying bool
	updateMu sync.Mutex
	ready    chan struct{}
	ctx      context.Context
	workers  backupWorkers
}

func newBackupManager(r *controllerRuntime, path string) *backupManager {
	return &backupManager{store: r.store, path: path, current: backupGenerationFor(r.config, r.material), ready: make(chan struct{})}
}
func (m *backupManager) snapshot() (backupGeneration, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.current, m.applying
}
func (m *backupManager) run(ctx context.Context) {
	m.ctx = ctx
	m.workers = startBackupWorkers(ctx, m.store, m.current)
	close(m.ready)
	<-ctx.Done()
	m.updateMu.Lock()
	defer m.updateMu.Unlock()
	m.workers.stop()
	<-m.workers.done
}

// Only an explicitly selected, service-owned config is editable. Never
// replace a root/admin-owned installation file via a browser-side operation.
func panelConfigWritable(path string) error {
	st, err := os.Lstat(path)
	if err != nil {
		return diagnostic.Wrap("panel.settings.stat", err)
	}
	parent, err := os.Lstat(filepath.Dir(path))
	if err != nil {
		return diagnostic.Wrap("panel.settings.parent", err)
	}
	uid := uint32(os.Geteuid())
	if !st.Mode().IsRegular() || st.Sys().(*syscall.Stat_t).Uid != uid || st.Mode().Perm()&0022 != 0 || !parent.IsDir() || parent.Sys().(*syscall.Stat_t).Uid != uid || parent.Mode().Perm()&0022 != 0 {
		return panelError("settings.permission", "Select a protected Controller configuration and parent owned by the service identity to manage policies from the panel. Existing administrator-owned configuration is not replaced.")
	}
	return nil
}

func readConfigBytes(path string) ([]byte, error) {
	f, e := openConfig(path)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	return io.ReadAll(f)
}

func replacePanelSettings(path string, previous, next []byte) error {
	if err := panelConfigWritable(path); err != nil {
		return err
	}
	readMatch := func() error {
		b, e := readConfigBytes(path)
		if e != nil {
			return diagnostic.Wrap("panel.settings.read", e)
		}
		if !bytes.Equal(b, previous) {
			return panelError("settings.conflict", "The Controller configuration changed outside this loaded generation. Reconcile the local configuration and restart explicitly before editing.")
		}
		return nil
	}
	if e := readMatch(); e != nil {
		return e
	}
	f, e := os.CreateTemp(filepath.Dir(path), ".nodrix-settings-")
	if e != nil {
		return diagnostic.Wrap("panel.settings.stage", e)
	}
	name := f.Name()
	defer os.Remove(name)
	if _, e = f.Write(next); e == nil {
		e = f.Sync()
	}
	e = errors.Join(e, f.Close())
	if e != nil {
		return diagnostic.Wrap("panel.settings.stage", e)
	}
	if e = readMatch(); e != nil {
		return e
	}
	if e = os.Rename(name, path); e != nil {
		return diagnostic.Wrap("panel.settings.publish", e)
	}
	dir, e := os.Open(filepath.Dir(path))
	if e != nil {
		return diagnostic.Wrap("panel.settings.sync", e)
	}
	defer dir.Close()
	return diagnostic.Wrap("panel.settings.sync", dir.Sync())
}

func (m *backupManager) apply(ctx context.Context, revision string, edit func(map[string]json.RawMessage) error) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-m.ready:
	}
	m.updateMu.Lock()
	defer m.updateMu.Unlock()
	if m.ctx.Err() != nil {
		return m.ctx.Err()
	}
	old, _ := m.snapshot()
	if revision != old.revision {
		return panelError("settings.conflict", "Settings changed. Reload the current values before saving.")
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(old.material.Config, &fields); err != nil {
		return diagnostic.Wrap("panel.settings.decode", err)
	}
	if err := edit(fields); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(fields, "", "  ")
	if err != nil {
		return diagnostic.Wrap("panel.settings.encode", err)
	}
	raw = append(raw, '\n')
	c, err := decodeControllerRuntimeConfig(raw)
	if err != nil {
		return diagnostic.Wrap("panel.settings.validate", err)
	}
	material := old.material
	material.Config = raw
	next := backupGenerationFor(c, material)
	if len(next.failures) != 0 {
		return panelError("settings.validate", next.failures[0])
	}
	if err = replacePanelSettings(m.path, old.material.Config, raw); err != nil {
		// A rename may have completed before a directory sync failed. Do
		// not start another generation or replay an ambiguous config write.
		if observed, readErr := readConfigBytes(m.path); readErr == nil && bytes.Equal(observed, raw) {
			m.mu.Lock()
			m.applying = true
			m.mu.Unlock()
			m.workers.stop()
			<-m.workers.done
			return diagnostic.WithDetail("panel.settings.publication", "outcome_unknown", "New bytes are visible but durable publication was not verified. Reconcile the configuration locally before restarting workers.", err)
		}
		return err
	}
	m.mu.Lock()
	m.applying = true
	m.mu.Unlock()
	// Stop admission, finish current native effects, then start the new
	// generation. Existing receipts and cadence are reconstructed natively.
	m.workers.stop()
	<-m.workers.done
	m.mu.Lock()
	m.current = next
	m.applying = false
	m.mu.Unlock()
	m.workers = startBackupWorkers(m.ctx, m.store, next)
	return m.ctx.Err()
}

// Preserve opaque advanced/native fields and credentials unless the owner
// explicitly changes them. A change of delivery destination is a fresh
// selection generation; it must not redirect previously selected backups.
func updatePolicyRow(fields map[string]json.RawMessage, section, id string, change func(map[string]json.RawMessage) error) error {
	var rows []map[string]json.RawMessage
	if len(fields[section]) != 0 {
		if err := json.Unmarshal(fields[section], &rows); err != nil {
			return diagnostic.Wrap("panel.settings.rows", err)
		}
	}
	var row map[string]json.RawMessage
	idx := -1
	for i, r := range rows {
		var key string
		if json.Unmarshal(r["id"], &key) == nil && key == id {
			row = r
			idx = i
			break
		}
	}
	if row == nil {
		row = map[string]json.RawMessage{}
		if id != "" {
			return panelError("settings.selection", "The selected policy is no longer configured. Reload the settings.")
		}
		id = diagnostic.NewRequestID()
		setPolicy(row, "id", id)
	}
	if err := change(row); err != nil {
		return err
	}
	if idx < 0 {
		rows = append(rows, row)
	} else {
		rows[idx] = row
	}
	encoded, err := json.Marshal(rows)
	if err != nil {
		return err
	}
	fields[section] = encoded
	return nil
}
func setPolicy(fields map[string]json.RawMessage, key string, value any) {
	b, _ := json.Marshal(value)
	fields[key] = b
}
