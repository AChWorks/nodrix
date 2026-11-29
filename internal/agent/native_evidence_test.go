package agent

import (
	"context"
	"errors"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/protocol"
)

type evidenceEngine struct {
	*fakeEngine
	reads                         int
	drift, unavailable, noReading bool
}

func (a *evidenceEngine) Inspect(ctx context.Context, v protocol.Resource) (engine.Observation, error) {
	a.reads++
	if a.unavailable {
		return engine.Observation{}, errors.New("read unavailable")
	}
	o, e := a.fakeEngine.Inspect(ctx, v)
	if o.Present {
		o.Owned = true
		o.Exact = !a.drift
		if !a.noReading {
			zero := uint64(0)
			o.PassiveLink = &engine.NativeLinkReading{Interface: "test", IfIndex: 6, Ingress: engine.DirectionCounters{Bytes: &zero}}
		}
	}
	return o, e
}

func TestManagedLinkEvidenceIsolation(t *testing.T) {
	ctx := context.Background()
	a := &evidenceEngine{fakeEngine: &fakeEngine{state: map[string]bool{}}}
	j := open(t, filepath.Join(t.TempDir(), "journal.db"), a)
	defer j.Close()
	v := link("11111111111111111111111111111111", "10.0.0.1/30", "10.0.0.2/30")
	observe := func(want, reason string, reading bool) {
		t.Helper()
		got, e := j.ObserveManagedLink(ctx, v.Key())
		if e != nil || got.LocalState != want || got.Reason != reason || got.PeerState != "unmeasured" || (got.Reading != nil) != reading || got.ObservedAt.Before(got.StartedAt) {
			t.Fatalf("observation %+v err=%v", got, e)
		}
	}
	observe("unknown", "not_managed", false)
	if a.reads != 0 {
		t.Fatal("unmanaged read")
	}
	execute(t, j, cmd("create", "ensure", v, 0), "remote", "verified")
	before, e := j.Outbox(ctx)
	if e != nil {
		t.Fatal(e)
	}
	reads := a.reads
	got, e := j.ObserveManagedLink(ctx, v.Key())
	if e != nil || got.LocalState != "verified" || got.PeerState != "unmeasured" || got.Reading == nil || got.Reading.Ingress.Bytes == nil || *got.Reading.Ingress.Bytes != 0 || got.Node != "node-a" || got.Epoch != "epoch-a" || got.Resource != v.Key() || got.Local != v.Link.Local || got.Peer != v.Link.Peer || got.Fence == nil || *got.Fence != 0 || a.reads != reads+1 {
		t.Fatalf("observation %+v err=%v", got, e)
	}
	func() {
		unlock := j.lockResource(v.Key(), true)
		defer unlock()
		reads := a.reads
		observe("unknown", "effect_in_progress", false)
		if a.reads != reads {
			t.Fatal("contended read")
		}
	}()
	a.noReading = true
	observe("verified", "passive_reading_unavailable", false)
	a.noReading = false
	a.drift = true
	observe("present_unverified", "native_identity_unverified", false)
	a.drift = false
	a.unavailable = true
	got, e = j.ObserveManagedLink(ctx, v.Key())
	if e == nil || got.LocalState != "unknown" || got.Reason != "adapter_observation_failed" || got.Reading != nil {
		t.Fatal("failed read must be unknown")
	}
	a.unavailable = false
	a.state[v.Key()] = false
	observe("absent", "", false)
	a.state[v.Key()] = true
	after, e := j.Outbox(ctx)
	if e != nil || !reflect.DeepEqual(before, after) || a.count != 1 {
		t.Fatal("observation changed operation state")
	}
	execute(t, j, cmd("remove", "remove", v, 0), "remote", "verified")
	reads = a.reads
	observe("unknown", "not_managed", false)
	if reads != a.reads {
		t.Fatal("removed link sampled")
	}
	a.fail = true
	execute(t, j, cmd("lost", "ensure", v, 0), "remote", "uncertain")
	reads = a.reads
	observe("unknown", "pending_effect", false)
	if reads != a.reads {
		t.Fatal("pending effect sampled")
	}
}
