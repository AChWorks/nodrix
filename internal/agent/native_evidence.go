package agent

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"sync/atomic"
	"time"

	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
	"golang.org/x/sys/unix"
)

// ObserveManagedLink reads only the exact managed journal intent. It holds
// the existing per-resource read lock across native I/O, not a SQL
// transaction. Pending/unowned effects or contention are not measured as
// a working link. This is not yet a scheduler or external API.
func (j *Journal) ObserveManagedLink(ctx context.Context, key string) (out evidence.ManagedLinkEvidence, err error) {
	out = evidence.ManagedLinkEvidence{
		Node: j.node, Epoch: j.epoch, Resource: key, StartedAt: time.Now().UTC(),
		LocalState: "unknown", PeerState: "unmeasured",
	}
	defer func() { out.ObservedAt = time.Now().UTC() }()
	if !strings.HasPrefix(key, "stl:") || !protocol.ValidID(strings.TrimPrefix(key, "stl:")) {
		out.Reason = "invalid_resource_identity"
		return out, errors.New("managed STL resource key required")
	}
	unlock, ok := j.tryReadResource(key)
	if !ok {
		// Contention is an observed sampling gap, not a down link.
		// Retiring the advisory token does not acquire or change effect
		// authority. Concurrent readers may conservatively lose a rate.
		j.counterSeries.Delete(key)
		out.Reason = "effect_in_progress"
		return out, nil
	}
	defer unlock()
	// A failed or absent observation ends the sampled lineage. Obtain the
	// token before native IO so a concurrent failed observation cannot
	// cause an older reading to be stamped with a newly created lineage.
	defer func() {
		if out.Reading == nil {
			j.counterSeries.Delete(key)
		}
	}()

	tx, e := j.db.BeginTx(ctx, nil)
	if e != nil {
		out.Reason = "journal_unavailable"
		return out, e
	}
	s, e := readState(ctx, tx, key)
	if e != nil {
		_ = tx.Rollback()
		if errors.Is(e, sql.ErrNoRows) {
			out.Reason = "not_managed"
			return out, nil
		}
		out.Reason = "journal_unavailable"
		return out, e
	}
	if e = tx.Commit(); e != nil {
		out.Reason = "journal_unavailable"
		return out, e
	}
	out.Fence = &s.Fence
	if s.Pending.Valid {
		out.Reason = "pending_effect"
		return out, nil
	}
	if !s.Managed {
		out.Reason = "not_managed"
		return out, nil
	}
	var v protocol.Resource
	if json.Unmarshal(s.Spec, &v) != nil || v.Key() != key || v.Validate() != nil || v.Link == nil {
		out.Reason = "invalid_managed_spec"
		return out, errors.New("invalid managed STL specification")
	}
	out.Backend, out.Local, out.Peer = v.Link.Backend, v.Link.Local, v.Link.Peer
	out.SpecSHA256 = protocol.Digest(s.Spec)
	a, e := j.adapters.For(v)
	if e != nil {
		out.Reason = "adapter_unavailable"
		return out, e
	}
	series := j.linkCounterSeries(key)
	sequence := series.sequence.Add(1)
	beforeBoot, beforeNamespace := localCounterDomain()
	start, startOK := bootTimeNS()
	o, e := a.Inspect(ctx, v)
	end, endOK := bootTimeNS()
	afterBoot, afterNamespace := localCounterDomain()
	if e != nil {
		out.Reason = "adapter_observation_failed"
		return out, e
	}
	switch {
	case o.Present && o.Exact && o.Owned:
		out.LocalState = "verified"
		out.Reading = o.PassiveLink
		if out.Reading == nil {
			out.Reason = "passive_reading_unavailable"
		} else {
			if beforeBoot != "" && beforeBoot == afterBoot {
				out.BootID = beforeBoot
			}
			if beforeNamespace != "" && beforeNamespace == afterNamespace {
				out.NetworkNamespace = beforeNamespace
			}
			if startOK && endOK && end >= start {
				out.CounterWindow = &evidence.BootTimeWindow{StartNS: start, EndNS: end}
			}
			// Publication is linearized by the final map lookup, after
			// acquisition and context reads. Deletion retires the unique
			// lineage pointer; a later LoadOrStore cannot resurrect it.
			// Never stamp this acquisition with a replacement series.
			// A retirement after this lookup is outside this read window.
			if current, ok := j.counterSeries.Load(key); ok && current == series {
				out.CounterSeries, out.CounterSequence = series.id, sequence
			} else {
				// Keep independently verified native data and timing.
				// Do not delete a replacement series established by a
				// different reader; only this continuity is unqualified.
				out.Reason = "counter_lineage_retired"
			}
		}
	case !o.Present && o.Exact:
		out.LocalState = "absent"
	case o.Present:
		out.LocalState = "present_unverified"
		out.Reason = "native_identity_unverified"
	default:
		out.Reason = "native_state_unverified"
	}
	return out, nil
}

// Sample lineage is deliberately process-local and advisory. No persistent
// state or effect admission depends on entropy, clocks or telemetry reads.
// The map contains only sampled managed links; deletion/absence retires it.
type linkCounterLineage struct {
	id       string
	sequence atomic.Uint64
}

func (j *Journal) linkCounterSeries(key string) *linkCounterLineage {
	if existing, ok := j.counterSeries.Load(key); ok {
		return existing.(*linkCounterLineage)
	}
	series, _ := j.counterSeries.LoadOrStore(key, &linkCounterLineage{id: rand.Text()})
	return series.(*linkCounterLineage)
}

// Existing operation readbacks can observe a counter lifecycle gap even
// without a passive sample or native mutation. Only the exact owned intent
// can invalidate its lineage: a different caller-supplied spec is not
// evidence of drift in the managed link. Optional stats are not required
// for a successful native identity readback.
func (j *Journal) noteLinkReadback(v protocol.Resource, s resourceState, o engine.Observation, err error) {
	if v.Engine == "stl" && s.Managed &&
		(err != nil || !o.Present || !o.Exact || !o.Owned) &&
		sameSpec(s.Spec, v) {
		j.counterSeries.Delete(v.Key())
	}
}

func bootTimeNS() (int64, bool) {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_BOOTTIME, &ts); err != nil {
		return 0, false
	}
	ns := ts.Nano()
	return ns, ns >= 0
}

const (
	localBootIDPath           = "/proc/sys/kernel/random/boot_id"
	localNetworkNamespacePath = "/proc/self/ns/net"
)

func readBootID(read func(string) ([]byte, error)) (string, error) {
	raw, err := read(localBootIDPath)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(raw)), nil
}

func localCounterDomain() (boot, namespace string) {
	boot, _ = readBootID(os.ReadFile)
	if v, err := os.Readlink(localNetworkNamespacePath); err == nil {
		namespace = v
	}
	return boot, namespace
}
