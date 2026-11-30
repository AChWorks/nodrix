package evidence

import (
	"errors"
	"time"

	"github.com/AChWorks/nodrix/internal/protocol"
)

// ManagementHealth describes historical authenticated contact, not
// physical node liveness, present reachability, or service/data-plane
// health. Revocation/enrollment are administrative states, not outages.
// Freshness is operator/caller policy; no default cadence is imposed.
type ManagementHealth struct {
	Node, Epoch string
	State       string
	Reason      string
	EvaluatedAt time.Time
	MaxAge      time.Duration
	LastContact *time.Time
	Age         *time.Duration
}

// AssessManagementContact uses a Controller database-clock evaluation
// instant and join/poll last_seen from the same read. A recent committed
// contact does not prove that a reply reached the Agent.
func AssessManagementContact(node protocol.NodeInventory, epoch string, now time.Time, maxAge time.Duration) (ManagementHealth, error) {
	if !protocol.ValidID(node.Node) || !protocol.ValidID(epoch) || now.IsZero() || maxAge <= 0 {
		return ManagementHealth{}, errors.New("management health requires a node/epoch, evaluation time and positive freshness policy")
	}
	out := ManagementHealth{Node: node.Node, Epoch: epoch, EvaluatedAt: now, MaxAge: maxAge, State: "unknown", Reason: "no_contact_evidence"}
	if node.LastSeen != nil {
		last := *node.LastSeen
		out.LastContact = &last
	}
	switch {
	case node.Revoked:
		out.State, out.Reason = "revoked", "node_revoked"
	case !node.Enrolled:
		out.State, out.Reason = "not_enrolled", "node_not_enrolled"
	case out.LastContact == nil || out.LastContact.IsZero():
	case out.LastContact.After(now):
		out.Reason = "controller_clock_regressed_or_inconsistent"
	default:
		out.Age, out.State = comparableWallAge(*out.LastContact, now, maxAge)
		if out.State == "stale" {
			out.Reason = "last_contact_exceeds_freshness_policy"
		} else {
			out.Reason = "authenticated_contact_within_freshness_policy"
		}
	}
	return out, nil
}

// Caller has established nonzero nonfuture timestamps and positive policy.
func comparableWallAge(at, now time.Time, maxAge time.Duration) (*time.Duration, string) {
	var age *time.Duration
	d := now.Sub(at)
	if at.Add(d).Equal(now) {
		age = &d
	}
	if now.After(at.Add(maxAge)) {
		return age, "stale"
	}
	return age, "recent"
}
