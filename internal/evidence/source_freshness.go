package evidence

import (
	"errors"
	"time"
)

// SourceFreshness is the age interval of an exact observation, not a
// current-state or continuity guarantee. The lower bound applies to the
// acquisition end; the upper bound covers its start and hence every read.
// The bounds are elapsed durations, unrelated to Agent wall time or DB
// receipt wall time. A nil bound is not zero.
type SourceFreshness struct {
	State, Reason      string
	MaxAge             time.Duration
	LowerAge, UpperAge *time.Duration
}

// AssessSourceFreshness accepts only bounds already verified in the same
// Controller clock incarnation. A late publication with a recent receipt
// but an old/missing start anchor cannot be promoted to recent source data.
func AssessSourceFreshness(now int64, clockOK bool, before, after *int64, maxAge time.Duration) (SourceFreshness, error) {
	if maxAge <= 0 {
		return SourceFreshness{}, errors.New("positive source freshness policy required")
	}
	out := SourceFreshness{State: "unknown", Reason: "controller_elapsed_clock_unavailable", MaxAge: maxAge}
	if !clockOK || now < 0 {
		return out, nil
	}
	out.Reason = "source_receipt_clock_unverified"
	if after == nil {
		return out, nil
	}
	if *after < 0 || *after > now || before != nil && (*before < 0 || *before > *after) {
		out.Reason = "source_clock_bounds_inconsistent"
		return out, nil
	}
	lower := time.Duration(now - *after)
	out.LowerAge = &lower
	if before != nil {
		upper := time.Duration(now - *before)
		out.UpperAge = &upper
	}
	switch {
	case lower > maxAge:
		out.State, out.Reason = "stale", "source_age_lower_bound_exceeds_policy"
	case out.UpperAge != nil && *out.UpperAge <= maxAge:
		out.State, out.Reason = "recent", "source_age_upper_bound_within_policy"
	case before == nil:
		out.Reason = "source_start_anchor_unverified"
	default:
		out.Reason = "source_age_bounds_straddle_policy"
	}
	return out, nil
}
