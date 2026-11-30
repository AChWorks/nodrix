package agent

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"time"

	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// ManagedLinkEvidence is an internal, point-in-time passive observation.
// It deliberately has no mutation/receipt semantics or peer-health claim.
// Node, resource and local/peer attachment context are independent of the
// eventual directed path-pair identity. No raw engine config is copied.
type ManagedLinkEvidence struct {
	Node       string                    `json:"node"`
	Epoch      string                    `json:"epoch"`
	Resource   string                    `json:"resource"`
	Fence      *int64                    `json:"fence,omitempty"`
	Backend    string                    `json:"backend,omitempty"`
	Local      string                    `json:"local,omitempty"`
	Peer       string                    `json:"peer,omitempty"`
	StartedAt  time.Time                 `json:"started_at"`
	ObservedAt time.Time                 `json:"observed_at"`
	BootID     string                    `json:"boot_id,omitempty"`
	LocalState string                    `json:"local_state"`
	Reason     string                    `json:"reason,omitempty"`
	PeerState  string                    `json:"peer_state"`
	Reading    *engine.NativeLinkReading `json:"reading,omitempty"`
}

// ObserveManagedLink reads only the exact managed journal intent. It holds
// the existing per-resource read lock across native I/O, not a SQL
// transaction. Pending/unowned effects or contention are not measured as
// a working link. This is not yet a scheduler or external API.
func (j *Journal) ObserveManagedLink(ctx context.Context, key string) (out ManagedLinkEvidence, err error) {
	out = ManagedLinkEvidence{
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
		out.Reason = "effect_in_progress"
		return out, nil
	}
	defer unlock()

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
	a, e := j.adapters.For(v)
	if e != nil {
		out.Reason = "adapter_unavailable"
		return out, e
	}
	o, e := a.Inspect(ctx, v)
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
		} else if raw, readErr := os.ReadFile("/proc/sys/kernel/random/boot_id"); readErr == nil {
			out.BootID = strings.TrimSpace(string(raw))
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
