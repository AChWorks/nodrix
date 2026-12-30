package controller

import (
	"context"
	"reflect"
	"sync"
)

// RetentionWorkers belongs to one Controller. A settings revision is not a
// cleanup trigger. Keep unchanged workers, including their monotonic timers,
// while fencing individual backup sweeps and bounded telemetry batches.
type RetentionWorkers struct {
	admission     sync.RWMutex
	running       sync.WaitGroup
	backups       map[string]backupRetentionWorker
	telemetry     *RetentionPolicy
	stopTelemetry context.CancelFunc
}

type backupRetentionWorker struct {
	policy BackupRetentionPolicy
	stop   context.CancelFunc
}

// Pause drains admitted work. The generation publisher serializes Pause and
// Resume, including on failed publication. An uncertain outcome resumes with
// no active policies.
func (w *RetentionWorkers) Pause() { w.admission.Lock() }

func (w *RetentionWorkers) Resume(ctx context.Context, s *Store, backups []BackupRetentionPolicy, telemetry *RetentionPolicy) {
	defer w.admission.Unlock()
	next := make(map[string]backupRetentionWorker, len(backups))
	for _, p := range backups {
		if p.Paused {
			continue
		}
		if old, ok := w.backups[p.ID]; ok && reflect.DeepEqual(old.policy, p) {
			next[p.ID] = old
			delete(w.backups, p.ID)
			continue
		}
		run, stop := context.WithCancel(ctx)
		next[p.ID] = backupRetentionWorker{p, stop}
		w.running.Go(func() { w.runBackupRetention(run, p) })
	}
	for _, old := range w.backups {
		old.stop()
	}
	w.backups = next

	if !reflect.DeepEqual(w.telemetry, telemetry) {
		if w.stopTelemetry != nil {
			w.stopTelemetry()
			w.stopTelemetry = nil
		}
		w.telemetry = telemetry
		if telemetry != nil {
			run, stop := context.WithCancel(ctx)
			w.stopTelemetry = stop
			w.running.Go(func() { w.runTelemetryRetention(run, s, *telemetry) })
		}
	}
}

// Wait joins current and retired workers after Controller cancellation.
func (w *RetentionWorkers) Wait() { w.running.Wait() }
