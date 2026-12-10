package agent

import (
	"context"
	"errors"
	"path/filepath"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// A one-shot scripted read is consumed under a mutex, but executes outside
// that mutex. A blocked reader never serializes other observations.
type counterTestEngine struct {
	*fakeEngine
	scriptsMu sync.Mutex
	scripts   map[string][]func(context.Context, protocol.Resource) (engine.Observation, error)
}

func (a *counterTestEngine) script(v protocol.Resource, reads ...func(context.Context, protocol.Resource) (engine.Observation, error)) {
	a.scriptsMu.Lock()
	defer a.scriptsMu.Unlock()
	a.scripts[v.Key()] = append(a.scripts[v.Key()], reads...)
}
func (a *counterTestEngine) Inspect(ctx context.Context, v protocol.Resource) (engine.Observation, error) {
	a.scriptsMu.Lock()
	queue := a.scripts[v.Key()]
	var read func(context.Context, protocol.Resource) (engine.Observation, error)
	if len(queue) > 0 {
		read = queue[0]
		a.scripts[v.Key()] = queue[1:]
	}
	a.scriptsMu.Unlock()
	if read != nil {
		return read(ctx, v)
	}
	return a.verified(ctx, v)
}
func (a *counterTestEngine) verified(ctx context.Context, v protocol.Resource) (engine.Observation, error) {
	o, e := a.fakeEngine.Inspect(ctx, v)
	if o.Present {
		o.Owned = true
		bytes := uint64(100)
		o.PassiveLink = &engine.NativeLinkReading{Source: engine.LinuxStats64Source, ArtifactSHA256: protocol.Digest([]byte("fixture-artifact")), Interface: "test", IfIndex: 6, Ingress: engine.DirectionCounters{Bytes: &bytes}}
	}
	return o, e
}
func newCounterTest(t *testing.T) (*Journal, *counterTestEngine, protocol.Resource, protocol.Resource) {
	t.Helper()
	a := &counterTestEngine{fakeEngine: &fakeEngine{state: map[string]bool{}}, scripts: map[string][]func(context.Context, protocol.Resource) (engine.Observation, error){}}
	j := open(t, filepath.Join(t.TempDir(), "journal.db"), a)
	t.Cleanup(j.Close)
	v := link("11111111111111111111111111111111", "10.0.0.1/30", "10.0.0.2/30")
	sibling := link("22222222222222222222222222222222", "10.0.1.1/30", "10.0.1.2/30")
	execute(t, j, cmd("ensure", "ensure", v, 0), "remote", "verified")
	execute(t, j, cmd("sibling", "ensure", sibling, 0), "remote", "verified")
	return j, a, v, sibling
}
func qualifiedSample(t *testing.T, j *Journal, v protocol.Resource) evidence.ManagedLinkEvidence {
	t.Helper()
	got, e := j.ObserveManagedLink(context.Background(), v.Key())
	if e != nil || got.LocalState != "verified" || got.Reason != "" || got.Reading == nil ||
		got.CounterSeries == "" || got.CounterSequence == 0 || got.CounterWindow == nil ||
		got.BootID == "" || got.NetworkNamespace == "" {
		t.Fatalf("unqualified sample=%+v err=%v", got, e)
	}
	return got
}
func assertCounterContinuation(t *testing.T, a, b evidence.ManagedLinkEvidence) {
	t.Helper()
	got := evidence.DeriveLinkCounterInterval(&a, &b)
	if a.CounterSeries != b.CounterSeries || b.CounterSequence != a.CounterSequence+1 || got.State != "estimated" || got.Ingress.Bytes.Delta == nil {
		t.Fatalf("qualified continuation lost: %+v", got)
	}
}
func assertCounterGap(t *testing.T, a, b evidence.ManagedLinkEvidence) {
	t.Helper()
	got := evidence.DeriveLinkCounterInterval(&a, &b)
	if got.State == "estimated" || got.Ingress.Bytes.Delta != nil || got.Ingress.Bytes.PerSecond != nil {
		t.Fatalf("qualified rate across observed gap: %+v", got)
	}
}
func journalCounterState(t *testing.T, j *Journal, v protocol.Resource) (resourceState, int) {
	t.Helper()
	tx, e := j.db.BeginTx(context.Background(), nil)
	if e != nil {
		t.Fatal(e)
	}
	defer tx.Rollback()
	s, e := readState(context.Background(), tx, v.Key())
	if e != nil {
		t.Fatal(e)
	}
	var claims int
	if e = tx.QueryRow("SELECT count(*) FROM claims WHERE resource=?", v.Key()).Scan(&claims); e != nil {
		t.Fatal(e)
	}
	return s, claims
}

func TestConcurrentCounterLineageRetirement(t *testing.T) {
	for _, gapKind := range []string{"native_absent", "native_unavailable", "before_native", "writer_contention"} {
		t.Run(gapKind, func(t *testing.T) {
			j, a, v, sibling := newCounterTest(t)
			baseline, other := qualifiedSample(t, j, v), qualifiedSample(t, j, sibling)
			before, claims := journalCounterState(t, j, v)
			outbox, err := j.Outbox(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			entered, release := make(chan struct{}), make(chan struct{})
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			a.script(v, func(ctx context.Context, v protocol.Resource) (engine.Observation, error) {
				close(entered)
				select {
				case <-release:
					return a.verified(ctx, v)
				case <-ctx.Done():
					return engine.Observation{}, ctx.Err()
				}
			})
			type result struct {
				sample evidence.ManagedLinkEvidence
				err    error
			}
			resultCh := make(chan result, 1)
			readerDone := make(chan struct{})
			go func() {
				defer close(readerDone)
				s, e := j.ObserveManagedLink(ctx, v.Key())
				resultCh <- result{s, e}
			}()
			// Always unblock and join the old reader before closing the Journal.
			defer func() {
				cancel()
				select {
				case <-readerDone:
				case <-time.After(5 * time.Second):
					t.Error("reader did not finish")
				}
			}()
			select {
			case <-entered:
			case <-ctx.Done():
				t.Fatal("reader did not reach native acquisition")
			}
			var writerDone chan struct{}
			switch gapKind {
			case "native_absent":
				a.script(v, func(context.Context, protocol.Resource) (engine.Observation, error) {
					return engine.Observation{Exact: true}, nil
				})
				gap, e := j.ObserveManagedLink(ctx, v.Key())
				if e != nil || gap.LocalState != "absent" || gap.Reading != nil {
					t.Fatalf("absence=%+v %v", gap, e)
				}
			case "native_unavailable":
				a.script(v, func(context.Context, protocol.Resource) (engine.Observation, error) {
					return engine.Observation{}, errors.New("fixture inspection unavailable")
				})
				gap, e := j.ObserveManagedLink(ctx, v.Key())
				if e == nil || gap.Reason != "adapter_observation_failed" || gap.Reading != nil {
					t.Fatalf("unavailable=%+v %v", gap, e)
				}
			case "before_native":
				failed, stop := context.WithCancel(ctx)
				stop()
				gap, e := j.ObserveManagedLink(failed, v.Key())
				if e == nil || gap.Reason != "journal_unavailable" || gap.Reading != nil {
					t.Fatalf("early failure=%+v %v", gap, e)
				}
			case "writer_contention":
				// A queued writer causes TryRLock to refuse further readers even
				// while the old read is still in flight.
				h := j.retainResourceLock(v.Key())
				writerDone = make(chan struct{})
				go func() {
					h.mu.Lock()
					//lint:ignore SA2001 The queued writer itself is the fixture; no protected data is modified.
					h.mu.Unlock()
					j.releaseResourceLock(v.Key(), h)
					close(writerDone)
				}()
				defer func() {
					cancel()
					select {
					case <-writerDone:
					case <-time.After(5 * time.Second):
						t.Error("writer did not finish")
					}
				}()
				// Do not acquire additional samples until the writer is queued.
				// The probe itself performs no native read.
				for {
					if !h.mu.TryRLock() {
						break
					}
					h.mu.RUnlock()
					if ctx.Err() != nil {
						t.Fatal("writer never queued")
					}
				}
				gap, e := j.ObserveManagedLink(ctx, v.Key())
				if e != nil || gap.Reason != "effect_in_progress" || gap.Reading != nil {
					t.Fatalf("contention=%+v %v", gap, e)
				}
			}
			var fresh evidence.ManagedLinkEvidence
			// Unless a writer is queued, establish the replacement while
			// the old acquisition is still blocked.
			if writerDone == nil {
				fresh = qualifiedSample(t, j, v)
			}
			close(release)
			var old result
			select {
			case old = <-resultCh:
			case <-ctx.Done():
				t.Fatal("old reader did not return")
			}
			if writerDone != nil {
				select {
				case <-writerDone:
				case <-ctx.Done():
					t.Fatal("writer did not finish")
				}
				fresh = qualifiedSample(t, j, v)
			}
			if fresh.CounterSeries == baseline.CounterSeries || fresh.CounterSequence != 1 {
				t.Fatal("replacement lineage not established")
			}
			if old.err != nil || old.sample.LocalState != "verified" || old.sample.Reading == nil || old.sample.Reading.Ingress.Bytes == nil || *old.sample.Reading.Ingress.Bytes != 100 ||
				old.sample.CounterSeries != "" || old.sample.CounterSequence != 0 || old.sample.Reason != "counter_lineage_retired" || old.sample.CounterWindow == nil {
				t.Fatalf("retired acquisition published or raw evidence lost: %+v %v", old.sample, old.err)
			}
			assertCounterGap(t, baseline, old.sample)
			assertCounterGap(t, baseline, fresh)
			assertCounterContinuation(t, fresh, qualifiedSample(t, j, v))
			assertCounterContinuation(t, other, qualifiedSample(t, j, sibling))
			after, afterClaims := journalCounterState(t, j, v)
			receipts, e := j.Outbox(context.Background())
			if e != nil || !reflect.DeepEqual(before, after) || claims != afterClaims || !reflect.DeepEqual(outbox, receipts) || a.count != 2 {
				t.Fatal("passive sampling changed durable state, claims or effects", e)
			}
		})
	}
}

func TestNoopEnsureReadbackRetiresCounterLineage(t *testing.T) {
	for _, kind := range []string{"absent", "drift", "unavailable"} {
		t.Run(kind, func(t *testing.T) {
			j, a, v, sibling := newCounterTest(t)
			baseline, other := qualifiedSample(t, j, v), qualifiedSample(t, j, sibling)
			before, claims := journalCounterState(t, j, v)
			execute(t, j, cmd("noop", "ensure", v, 0), "remote", "verified")
			preserved := qualifiedSample(t, j, v)
			assertCounterContinuation(t, baseline, preserved)
			a.script(v, a.verified, func(ctx context.Context, v protocol.Resource) (engine.Observation, error) {
				switch kind {
				case "absent":
					return engine.Observation{Exact: true}, nil
				case "drift":
					return engine.Observation{Present: true, Owned: true}, nil
				default:
					return engine.Observation{}, errors.New("fixture final readback unavailable")
				}
			})
			lost := cmd("uncertain-noop", "ensure", v, 0)
			uncertain := execute(t, j, lost, "remote", "uncertain")
			if _, ok := j.counterSeries.Load(v.Key()); ok {
				t.Fatal("unverified readback retained old lineage before reconciliation")
			}
			pending, pendingClaims := journalCounterState(t, j, v)
			if !pending.Pending.Valid || pending.Pending.String != operationKey("remote", lost.ID) || pending.Fence != before.Fence || !pending.Managed || pendingClaims != claims || a.count != 2 {
				t.Fatalf("unexpected pending state %+v", pending)
			}
			if execute(t, j, lost, "remote", "uncertain") != uncertain {
				t.Fatal("uncertain receipt changed before reconcile")
			}
			// No passive sample while pending; native identity is restored by
			// the synthetic adapter before the existing readback reconciliation.
			execute(t, j, cmd("recover", "reconcile", v, 0), "local", "verified")
			execute(t, j, lost, "remote", "verified")
			after, afterClaims := journalCounterState(t, j, v)
			if !reflect.DeepEqual(before, after) || afterClaims != claims || a.count != 2 {
				t.Fatal("reconcile changed native effects, ownership, fence or claims")
			}
			next := qualifiedSample(t, j, v)
			assertCounterGap(t, preserved, next)
			if next.CounterSeries == preserved.CounterSeries || next.CounterSequence != 1 {
				t.Fatal("reconciled gap retained old lineage")
			}
			assertCounterContinuation(t, next, qualifiedSample(t, j, v))
			assertCounterContinuation(t, other, qualifiedSample(t, j, sibling))
		})
	}
}

// Existing operations can report native absence or verification failure
// without changing anything. Their observed state, not the receipt label,
// determines whether an existing managed link's counter series survives.
func TestManagedLinkOperationReadbackGap(t *testing.T) {
	for _, tc := range []struct {
		name, action, source, want, kind string
		foreign, stale                   bool
	}{
		{"inspect_absent", "inspect", "remote", "verified", "absent", false, false},
		{"inspect_drift", "inspect", "remote", "rejected", "drift", false, false},
		{"inspect_unavailable", "inspect", "remote", "rejected", "error", false, false},
		{"ensure_initial_unavailable", "ensure", "remote", "rejected", "error", false, false},
		{"adopt_initial_absent", "adopt", "remote", "rejected", "absent", false, false},
		{"remove_initial_unavailable", "remove", "remote", "rejected", "error", false, false},
		{"release_absent", "release", "local", "rejected", "absent", false, false},
		{"release_drift", "release", "local", "rejected", "drift", false, false},
		{"release_unavailable", "release", "local", "rejected", "error", false, false},
		{"foreign_inspect", "inspect", "remote", "rejected", "drift", true, false},
		{"stale_inspect", "inspect", "remote", "rejected", "unused", false, true},
		{"verified_without_stats", "inspect", "remote", "verified", "no_stats", false, false},
		{"verified_noop_without_stats", "ensure", "remote", "verified", "no_stats", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			j, a, v, sibling := newCounterTest(t)
			fence := int64(0)
			if tc.action == "release" {
				execute(t, j, cmd("take", "takeover", v, 0), "local", "verified")
				fence = 1
			}
			baseline, other := qualifiedSample(t, j, v), qualifiedSample(t, j, sibling)
			before, claims := journalCounterState(t, j, v)
			subject := v
			if tc.foreign {
				l := *v.Link
				l.Peer = "10.0.0.6/30"
				subject.Link = &l
			}
			actualReads := 0
			read := func(ctx context.Context, v protocol.Resource) (engine.Observation, error) {
				actualReads++
				switch tc.kind {
				case "absent":
					return engine.Observation{Exact: true}, nil
				case "drift":
					return engine.Observation{Present: true, Owned: true}, nil
				case "error":
					return engine.Observation{}, errors.New("fixture readback unavailable")
				case "no_stats":
					return engine.Observation{Present: true, Exact: true, Owned: true}, nil
				default:
					t.Error("stale command performed native read")
					return a.verified(ctx, v)
				}
			}
			a.script(v, read)
			if tc.action == "ensure" && tc.kind == "no_stats" {
				a.script(v, read)
			}
			commandFence := fence
			if tc.stale {
				commandFence++
			}
			receipt := execute(t, j, cmd("operation", tc.action, subject, commandFence), tc.source, tc.want)
			if tc.kind == "absent" && tc.action == "inspect" && receipt.Observed != "absent" {
				t.Fatal("observed absence changed")
			}
			if tc.stale {
				// No read should have consumed the fixture.
				a.scriptsMu.Lock()
				remaining := len(a.scripts[v.Key()])
				delete(a.scripts, v.Key())
				a.scriptsMu.Unlock()
				if remaining != 1 || actualReads != 0 {
					t.Fatal("stale operation was inspected")
				}
			} else {
				wantReads := 1
				if tc.action == "ensure" && tc.kind == "no_stats" {
					wantReads = 2
				}
				if actualReads != wantReads {
					t.Fatalf("operation reads=%d want=%d", actualReads, wantReads)
				}
			}
			after, afterClaims := journalCounterState(t, j, v)
			if !reflect.DeepEqual(before, after) || claims != afterClaims || a.count != 2 {
				t.Fatal("readback changed durable ownership or effects")
			}
			next := qualifiedSample(t, j, v)
			if tc.foreign || tc.stale || tc.kind == "no_stats" {
				assertCounterContinuation(t, baseline, next)
			} else {
				assertCounterGap(t, baseline, next)
				if next.CounterSeries == baseline.CounterSeries || next.CounterSequence != 1 {
					t.Fatal("observed gap retained old lineage")
				}
			}
			assertCounterContinuation(t, other, qualifiedSample(t, j, sibling))
		})
	}
}
