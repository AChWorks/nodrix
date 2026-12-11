package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/protocol"
	"modernc.org/sqlite"
)

type backhaulRuntimeFixtureEngine struct {
	backhaulAddressFixtureEngine
	reads   int
	onRead  func()
	reading engine.BackhaulRuntimeReading
	readErr error
}

func (a *backhaulRuntimeFixtureEngine) ObserveBackhaulRuntime(_ context.Context, _ protocol.Resource) (engine.BackhaulRuntimeReading, error) {
	a.reads++
	if a.onRead != nil {
		a.onRead()
	}
	return a.reading, a.readErr
}

func TestManagedBackhaulRuntimeEvidenceIsolation(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	a := &backhaulRuntimeFixtureEngine{
		backhaulAddressFixtureEngine: backhaulAddressFixtureEngine{routeFixtureEngine{state: map[string]bool{}}},
		reading: engine.BackhaulRuntimeReading{Role: "server", ConfigurationState: "verified", ProcessState: "verified", UnitActiveState: "active", UnitFileState: "enabled",
			Listeners: &engine.BackhaulListenerEvidence{Complete: true, Control: engine.ListenerEvidence{State: "verified", OwnedMatch: true}, EntryTCP: engine.ListenerEvidence{State: "absent"}, EntryUDP: engine.ListenerEvidence{State: "absent"}}},
	}
	address := &addressFixtureEngine{routeFixtureEngine{state: map[string]bool{}}}
	j, err := Open(ctx, filepath.Join(t.TempDir(), "journal.db"), "node-a", "epoch-a", engine.Registry{"backhaul": a, "address": address})
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	v := protocol.Resource{Engine: "backhaul", Instance: "runtime", Backhaul: &protocol.Backhaul{
		Role: "server", Transport: "tcp", Tunnel: "192.0.2.10:19000", Entry: "192.0.2.10:19001", Backend: "localhost:19002", Credential: "private-fixture-reference", UDP: true}}
	skip := func(v protocol.Resource, want string) {
		t.Helper()
		reads := a.reads
		got, err := j.ObserveManagedBackhaul(ctx, v)
		if err != nil || got.Reason != want || got.Reading != nil || got.PeerState != "unmeasured" || got.ServiceState != "unmeasured" || a.reads != reads {
			t.Fatalf("unexpected skipped observation: %+v err=%v reads=%d", got, err, a.reads)
		}
	}
	skip(v, "not_managed")
	execute(t, j, cmd("create", "ensure", v, 0), "remote", "verified")
	before, err := j.Outbox(ctx)
	if err != nil {
		t.Fatal(err)
	}
	status, err := j.Status(ctx, v.Key())
	if err != nil {
		t.Fatal(err)
	}
	var claimsBefore int
	if err = j.db.QueryRowContext(ctx, "SELECT count(*) FROM claims").Scan(&claimsBefore); err != nil {
		t.Fatal(err)
	}
	a.onRead = func() {
		for key := range operationLockRequests(v) {
			j.locksMu.Lock()
			h := j.locks[key]
			j.locksMu.Unlock()
			if h == nil {
				t.Fatal("missing existing operation dependency read lock", key)
			}
			if h.mu.TryLock() {
				h.mu.Unlock()
				t.Fatal("dependency unlocked during native I/O", key)
			}
		}
		if _, err := j.Status(ctx, v.Key()); err != nil {
			t.Fatal("journal held across native read", err)
		}
	}
	got, err := j.ObserveManagedBackhaul(ctx, v)
	if err != nil || got.Node != "node-a" || got.Epoch != "epoch-a" || got.Resource != v.Key() ||
		got.Fence == nil || *got.Fence != 0 || got.SpecSHA256 != protocol.Digest(mustJSON(v)) ||
		got.Reason != "" || got.ObservedAt.Before(got.StartedAt) || got.PeerState != "unmeasured" || got.ServiceState != "unmeasured" ||
		got.Reading == nil || got.Reading.Listeners == nil || got.Reading.Listeners.EntryTCP.State != "absent" ||
		got.Reading.Listeners.Control.State != "verified" || a.reads != 1 {
		t.Fatalf("local evidence %+v err=%v", got, err)
	}
	raw, err := json.Marshal(got)
	if err != nil || strings.Contains(string(raw), v.Backhaul.Credential) {
		t.Fatal("credential reference or config included in runtime evidence", err)
	}
	a.onRead = nil
	stale := v
	changed := *v.Backhaul
	changed.Entry = "192.0.2.10:19003"
	stale.Backhaul = &changed
	skip(stale, "stale_backhaul_intent")
	for key := range operationLockRequests(v) {
		func() {
			unlock := j.lockResource(key, true)
			defer unlock()
			skip(v, "effect_in_progress")
		}()
	}
	j.locksMu.Lock()
	if len(j.locks) != 0 {
		t.Fatal("partial acquisition leaked locks")
	}
	j.locksMu.Unlock()
	a.readErr = fmt.Errorf("synthetic private marker: %w", engine.ErrForeign)
	a.reading.Reason = "process_identity_unverified"
	a.reading.ProcessState = "unknown"
	a.reading.Listeners = nil
	got, err = j.ObserveManagedBackhaul(ctx, v)
	if !errors.Is(err, engine.ErrForeign) || strings.Contains(err.Error(), "synthetic private marker") ||
		got.Reason != "adapter_observation_failed" || got.Reading == nil || got.Reading.ConfigurationState != "verified" || got.Reading.ProcessState != "unknown" ||
		got.Reading.Reason != "process_identity_unverified" || got.PeerState != "unmeasured" || got.ServiceState != "unmeasured" {
		t.Fatal("partial runtime failure evidence/cause lost", got, err)
	}
	a.readErr = nil
	j.adapterRegistry()["backhaul"] = &a.backhaulAddressFixtureEngine
	skip(v, "runtime_observation_unavailable")
	delete(j.adapterRegistry(), "backhaul")
	reads := a.reads
	got, err = j.ObserveManagedBackhaul(ctx, v)
	if err == nil || got.Reason != "adapter_unavailable" || got.Reading != nil || a.reads != reads {
		t.Fatal(got, err)
	}
	j.adapterRegistry()["backhaul"] = a
	after, err := j.Outbox(ctx)
	if err != nil || !reflect.DeepEqual(before, after) || a.count != 1 {
		t.Fatal("observation changed effect/receipt state", err)
	}
	statusAfter, err := j.Status(ctx, v.Key())
	if err != nil || !reflect.DeepEqual(status, statusAfter) {
		t.Fatal("managed intent changed", err)
	}
	var claimsAfter int
	if err = j.db.QueryRowContext(ctx, "SELECT count(*) FROM claims").Scan(&claimsAfter); err != nil || claimsAfter != claimsBefore {
		t.Fatal("claims changed", err)
	}

	// The dependent local bind was externally provisioned. An unresolved
	// managed allocation is not evidence that the Backhaul service is down.
	dep := protocol.Resource{Engine: "address", Instance: "dependency", Address: &protocol.LogicalAddress{IP: "192.0.2.10"}}
	address.fail = true
	execute(t, j, cmd("dependency-lost", "ensure", dep, 0), "remote", "uncertain")
	skip(v, "pending_dependency")
	address.fail = false
	execute(t, j, cmd("dependency-reconcile", "reconcile", dep, 0), "local", "verified")
	execute(t, j, cmd("dependency-lost", "ensure", dep, 0), "remote", "rejected")
	// Reconcile the synthetic ownership boundary and leave it stable.
	execute(t, j, cmd("dependency-adopt", "adopt", dep, 0), "remote", "verified")
	execute(t, j, cmd("remove", "remove", v, 0), "remote", "verified")
	skip(v, "not_managed")
	a.fail = true
	execute(t, j, cmd("lost", "ensure", v, 0), "remote", "uncertain")
	skip(v, "pending_effect")
}

func TestManagedBackhaulRuntimeJournalFailure(t *testing.T) {
	ctx := context.Background()
	a := &backhaulRuntimeFixtureEngine{backhaulAddressFixtureEngine: backhaulAddressFixtureEngine{routeFixtureEngine{state: map[string]bool{}}}}
	j, err := Open(ctx, filepath.Join(t.TempDir(), "journal.db"), "node-a", "epoch-a", engine.Registry{"backhaul": a})
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	v := protocol.Resource{Engine: "backhaul", Instance: "runtime", Backhaul: &protocol.Backhaul{Role: "client", Transport: "tcp", Tunnel: "127.0.0.1:19000", Credential: "fixture"}}
	execute(t, j, cmd("create", "ensure", v, 0), "remote", "verified")
	// The production read encounters a real SQLite failure in this
	// disposable test journal. It must not be interpreted as absence.
	if _, err = j.db.ExecContext(ctx, "ALTER TABLE resources RENAME TO fixture_unavailable_resources"); err != nil {
		t.Fatal(err)
	}
	got, err := j.ObserveManagedBackhaul(ctx, v)
	var dbErr *sqlite.Error
	d := diagnostic.Describe(err)
	if !errors.As(err, &dbErr) || d.Stage != "observation.intent.read" || d.Class != "sqlite" ||
		!strings.Contains(d.Cause, "SQLite result code") || got.Reason != "journal_unavailable" ||
		got.Fence != nil || got.SpecSHA256 != "" || got.Reading != nil || a.reads != 0 {
		t.Fatalf("journal failure was misclassified: %+v %+v %v", got, d, err)
	}
}
