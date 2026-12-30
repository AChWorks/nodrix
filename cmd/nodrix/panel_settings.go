package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/recovery"
)

// The existing Controller configuration is the single authority for
// configured worker policies. Each worker set and on-demand snapshot uses the same immutable
// effective configuration/material generation. The optional panel does not
// run a second scheduler, open another writer or maintain a policy database.
type backupGeneration struct {
	config                    controllerConfig
	material                  recovery.Material
	schedules                 []controller.BackupSchedule
	pathSchedules             []controller.PathSchedule
	probeHealthPolicies       []probeHealthScheduleConfig
	alerts                    *configuredAlerts
	deliveries                []controller.BackupDeliveryPolicy
	retention                 []controller.BackupRetentionPolicy
	telemetryRetention        *controller.RetentionPolicy
	telemetryRetentionInvalid bool
	failures                  []string
	revision                  string
}

func backupGenerationFor(c controllerConfig, material recovery.Material) backupGeneration {
	g := backupGeneration{config: c, material: material}
	// A -> B -> A restores the bytes but must not revive a prior review.
	// The in-memory revision gates admission. Publication separately
	// compares the original configuration bytes with the on-disk file.
	var generation [32]byte
	rand.Read(generation[:])
	g.revision = hex.EncodeToString(generation[:])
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
	g.pathSchedules, err = parsePathSchedules(c.PathSchedules)
	if err != nil {
		g.failures = append(g.failures, "path_schedules: "+err.Error())
	}
	g.probeHealthPolicies, err = parseProbeHealthPolicies(c.ProbeHealthPolicies)
	if err != nil {
		g.failures = append(g.failures, "probe_health_policies: "+err.Error())
	}
	g.alerts, err = parseAlertConfiguration(c.Alerting)
	if err != nil {
		g.failures = append(g.failures, "alerting: "+err.Error())
	}
	g.retention, err = parseBackupRetention(c.BackupRetention)
	if err != nil {
		g.failures = append(g.failures, "backup_retention: "+err.Error())
	}
	// Preserve independent optional retention failure semantics. An invalid
	// existing telemetry policy cannot delete observations and does not
	// newly prevent an unrelated backup/schedule edit.
	g.telemetryRetention, err = parseRetention(c.TelemetryRetention, time.Duration(c.RequestTimeout))
	g.telemetryRetentionInvalid = err != nil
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
		slog.Warn("optional Controller worker configuration unavailable", "detail", failure)
	}
	var wg sync.WaitGroup
	launch := func(run func()) { wg.Add(1); go func() { defer wg.Done(); run() }() }
	for _, p := range g.schedules {
		if !p.Paused {
			launch(func() { store.RunBackupScheduleUntil(ctx, stop, p, g.material) })
		}
	}
	for _, p := range g.pathSchedules {
		if !p.Paused {
			launch(func() { store.RunPathScheduleUntil(ctx, stop, p, time.Duration(g.config.RequestTimeout)) })
		}
	}
	// Same configured cadence shares the existing generation worker
	// and batches evidence by freshness and exact selection.
	healthGroups := map[time.Duration][]controller.ProbeHealthPolicy{}
	for _, p := range g.probeHealthPolicies {
		if !p.Paused {
			healthGroups[p.Interval] = append(healthGroups[p.Interval], p.Policy)
		}
	}
	var routing *controller.AlertRouting
	if g.alerts != nil && g.alerts.enabled {
		routing = &g.alerts.routing
		for _, c := range g.alerts.channels {
			if !c.paused {
				launch(func() {
					store.RunAlertChannelUntil(ctx, stop, *routing, c.channel, c.interval, time.Duration(g.config.RequestTimeout), c.backoff)
				})
			}
		}
	}
	for interval, policies := range healthGroups {
		launch(func() {
			store.RunProbeHealthPoliciesWithAlertsUntil(ctx, stop, policies, interval, time.Duration(g.config.RequestTimeout), routing)
		})
	}
	for _, p := range g.deliveries {
		if !p.Paused {
			launch(func() { controller.RunBackupDeliveryPolicyUntil(ctx, stop, p, nil) })
		}
	}
	if g.telemetryRetentionInvalid {
		slog.Warn("telemetry retention disabled; invalid optional policy")
	}
	go func() { wg.Wait(); close(w.done) }()
	return w
}

type backupManager struct {
	store          *controller.Store
	requestTimeout time.Duration
	path           string
	mu             sync.RWMutex
	current        backupGeneration
	applying       bool
	uncertain      bool
	manual         sync.WaitGroup
	changed        chan struct{}
	publish        func(string, []byte, []byte) error
	startWorkers   func(context.Context, *controller.Store, backupGeneration) backupWorkers
	updateMu       sync.Mutex
	ready          chan struct{}
	ctx            context.Context
	workers        backupWorkers
	retention      controller.RetentionWorkers

	machineListener machineListenerObservation
	panelPath       string
}

func newBackupManager(r *controllerRuntime, path string) *backupManager {
	return &backupManager{store: r.store, requestTimeout: time.Duration(r.config.RequestTimeout), path: path, current: backupGenerationFor(r.config, r.material), ready: make(chan struct{}), changed: make(chan struct{}), publish: replacePanelSettings, startWorkers: startBackupWorkers}
}
func (m *backupManager) snapshot() (backupGeneration, bool) {
	g, applying, _ := m.generationState()
	return g, applying
}
func (m *backupManager) generationState() (backupGeneration, bool, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.current, m.applying, m.uncertain
}
func (m *backupManager) run(ctx context.Context) {
	m.ctx = ctx
	m.retention.Pause()
	m.retention.Resume(ctx, m.store, m.current.retention, m.current.telemetryRetention)
	m.workers = m.startWorkers(ctx, m.store, m.current)
	close(m.ready)
	<-ctx.Done()
	m.updateMu.Lock()
	defer m.updateMu.Unlock()
	m.mu.Lock()
	m.applying = true
	m.workers.stop()
	m.mu.Unlock()
	<-m.workers.done
	m.retention.Wait()
	m.manual.Wait()
}

// Admission and generation replacement share one boundary. Ordinary updates
// wait for admitted work and allow new requests to wait for the next
// generation. Uncertain publication requires local reconciliation instead.
func (m *backupManager) admit(ctx context.Context, revision string) (backupGeneration, func(), error) {
	select {
	case <-ctx.Done():
		return backupGeneration{}, nil, ctx.Err()
	case <-m.ready:
	}
	for {
		m.mu.Lock()
		if m.ctx.Err() != nil {
			m.mu.Unlock()
			return backupGeneration{}, nil, m.ctx.Err()
		}
		if m.uncertain {
			m.mu.Unlock()
			return backupGeneration{}, nil, panelError("settings.uncertain", "Configuration publication is uncertain. Reconcile the local configuration before admitting new backup or delivery work.")
		}
		if !m.applying {
			g := m.current
			if revision != g.revision {
				m.mu.Unlock()
				return backupGeneration{}, nil, panelError("settings.conflict", "Settings changed. Reload the current values before saving.")
			}
			m.manual.Add(1)
			m.mu.Unlock()
			return g, m.manual.Done, nil
		}
		changed := m.changed
		m.mu.Unlock()
		select {
		case <-ctx.Done():
			return backupGeneration{}, nil, ctx.Err()
		case <-m.ctx.Done():
			return backupGeneration{}, nil, m.ctx.Err()
		case <-changed:
		}
	}
}

func (m *backupManager) finishGeneration(g backupGeneration, uncertain bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.uncertain = uncertain
	if uncertain || m.ctx.Err() != nil {
		m.retention.Resume(m.ctx, m.store, nil, nil)
	} else {
		m.retention.Resume(m.ctx, m.store, g.retention, g.telemetryRetention)
	}
	if !uncertain {
		m.current = g
		if m.ctx.Err() == nil {
			m.workers = m.startWorkers(m.ctx, m.store, g)
		}
	}
	m.applying = uncertain
	close(m.changed)
	m.changed = make(chan struct{})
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
	m.mu.RLock()
	uncertain := m.uncertain
	m.mu.RUnlock()
	if uncertain {
		return panelError("settings.uncertain", "Configuration publication is uncertain. Reconcile the local configuration before admitting new backup or delivery work.")
	}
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
	// Close manual and scheduled admission before changing the file.
	// Already-admitted operations finish with their original generation.
	m.mu.Lock()
	m.applying = true
	m.workers.stop()
	m.mu.Unlock()
	m.retention.Pause()
	<-m.workers.done
	m.manual.Wait()
	if m.ctx.Err() != nil {
		m.finishGeneration(old, false)
		return m.ctx.Err()
	}
	if err = m.publish(m.path, old.material.Config, raw); err != nil {
		// Only proven unchanged bytes justify resuming the old generation.
		observed, readErr := readConfigBytes(m.path)
		if readErr == nil && bytes.Equal(observed, old.material.Config) {
			m.finishGeneration(old, false)
			return err
		}
		m.finishGeneration(old, true)
		return diagnostic.WithDetail("panel.settings.publication", "outcome_unknown", "Configuration publication or its identity could not be verified. Reconcile the configuration locally before restarting workers.", err)
	}
	m.finishGeneration(next, false)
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

// Reuse the current configured generation in both owner Web and machine
// metadata reads. No caller-provided paths or archived configuration.
func (m *backupManager) catalogPaths(defaultPath string) []string {
	paths := []string{defaultPath}
	if m != nil {
		g, _ := m.snapshot()
		for _, s := range g.schedules {
			paths = append(paths, s.Catalog)
		}
		for _, s := range g.retention {
			paths = append(paths, s.Catalog)
		}
	}
	return paths
}
