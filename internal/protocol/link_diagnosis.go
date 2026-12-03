package protocol

import (
	"encoding/json"
	"errors"
	"math"
	"slices"
	"strings"
	"time"
)

// LinkMTUDiagnosis separates a sampled, probe-confirmed candidate from a
// configured/effective MTU, a local ceiling and an unverified fallback.
// Neither a ceiling nor a fallback proves usable end-to-end packet size.
type LinkMTUDiagnosis struct {
	Mode            string `json:"mode"`
	Choice          string `json:"choice"`
	Selected        *int   `json:"selected_mtu,omitempty"`
	Effective       *int   `json:"effective_link_mtu,omitempty"`
	UnderlayCeiling *int   `json:"observed_underlay_ceiling_mtu,omitempty"`
	Ceiling         *int   `json:"ceiling_mtu,omitempty"`
	Attempts        *int   `json:"probe_attempts,omitempty"`
	Verified        *bool  `json:"verified,omitempty"`
	Reason          string `json:"reason,omitempty"`
}

func (m LinkMTUDiagnosis) Validate() error {
	if !slices.Contains([]string{"auto", "manual"}, m.Mode) ||
		!slices.Contains([]string{"manual", "probe_confirmed", "conservative_fallback"}, m.Choice) ||
		m.Selected == nil || m.Ceiling == nil || m.Attempts == nil || m.Verified == nil ||
		*m.Attempts < 0 || *m.Selected > *m.Ceiling || (*m.Verified != (m.Choice == "probe_confirmed")) ||
		(m.Mode == "manual") != (m.Choice == "manual") || (m.Reason != "" && !ValidID(m.Reason)) {
		return errors.New("invalid native MTU diagnosis")
	}
	for _, p := range []*int{m.Selected, m.Effective, m.UnderlayCeiling, m.Ceiling} {
		if p != nil && *p <= 0 {
			return errors.New("invalid native MTU size")
		}
	}
	// STL v1's ceiling accounts for positive encapsulation overhead and
	// the observed device MTU, where supplied. A confirmed candidate
	// necessarily records at least one actual probe; manual is unprobed.
	if (m.Effective != nil && *m.Ceiling > *m.Effective) ||
		(m.UnderlayCeiling != nil && *m.Ceiling >= *m.UnderlayCeiling) ||
		(*m.Verified && *m.Attempts == 0) || (m.Mode == "manual" && *m.Attempts != 0) {
		return errors.New("inconsistent native MTU ceiling or probe accounting")
	}
	return nil
}

// LinkQualityDiagnosis is a finite native round-trip sample. Unknown
// fields remain nil; an unavailable sample never becomes 100% packet loss.
// Jitter is the native RTT variation, not application or one-way jitter.
type LinkQualityDiagnosis struct {
	Status     string   `json:"status"`
	ProbeCalls *uint64  `json:"probe_calls,omitempty"`
	Sent       *uint64  `json:"packets_sent,omitempty"`
	Received   *uint64  `json:"packets_received,omitempty"`
	LossPct    *float64 `json:"packet_loss_pct,omitempty"`
	Reachable  *bool    `json:"reachable,omitempty"`
	MinRTTMS   *float64 `json:"min_rtt_ms,omitempty"`
	AvgRTTMS   *float64 `json:"avg_rtt_ms,omitempty"`
	MaxRTTMS   *float64 `json:"max_rtt_ms,omitempty"`
	P50RTTMS   *float64 `json:"p50_rtt_ms,omitempty"`
	P95RTTMS   *float64 `json:"p95_rtt_ms,omitempty"`
	JitterMS   *float64 `json:"jitter_ms,omitempty"`
	Reason     string   `json:"reason,omitempty"`
}

func (q LinkQualityDiagnosis) Validate() error {
	if !slices.Contains([]string{"measured", "partial", "unavailable"}, q.Status) ||
		q.ProbeCalls == nil || q.Sent == nil || q.Received == nil || q.Reachable == nil ||
		*q.Received > *q.Sent || *q.Sent > *q.ProbeCalls || *q.Reachable != (*q.Received > 0) ||
		(q.Status == "unavailable") != (*q.Sent == 0) || (q.Reason != "" && !ValidID(q.Reason)) {
		return errors.New("invalid native quality sample")
	}
	// Completed attempts include real timeouts, but not failed or
	// unsupported probe calls. Do not impose a particular sample count.
	if (q.Status == "measured" && *q.Sent != *q.ProbeCalls) ||
		(q.Status == "partial" && *q.Sent == *q.ProbeCalls) {
		return errors.New("quality status differs from completed probe accounting")
	}
	if *q.Sent == 0 {
		if q.LossPct != nil {
			return errors.New("loss without completed attempts")
		}
	} else {
		expected := float64(*q.Sent-*q.Received) * 100 / float64(*q.Sent)
		if q.LossPct == nil || math.IsNaN(*q.LossPct) || math.IsInf(*q.LossPct, 0) ||
			*q.LossPct < 0 || *q.LossPct > 100 || math.Abs(*q.LossPct-expected) > 1e-6 {
			return errors.New("loss differs from native sample counts")
		}
	}
	for _, p := range []*float64{q.MinRTTMS, q.AvgRTTMS, q.MaxRTTMS, q.P50RTTMS, q.P95RTTMS, q.JitterMS} {
		if p != nil && (*q.Received == 0 || *p < 0 || math.IsInf(*p, 0) || math.IsNaN(*p)) {
			return errors.New("invalid native RTT sample")
		}
	}
	if q.MinRTTMS != nil && q.MaxRTTMS != nil && *q.MinRTTMS > *q.MaxRTTMS {
		return errors.New("invalid RTT range")
	}
	for _, p := range []*float64{q.AvgRTTMS, q.P50RTTMS, q.P95RTTMS} {
		if p != nil && ((q.MinRTTMS != nil && *p < *q.MinRTTMS-1e-6) ||
			(q.MaxRTTMS != nil && *p > *q.MaxRTTMS+1e-6)) {
			return errors.New("RTT outside observed range")
		}
	}
	if q.P50RTTMS != nil && q.P95RTTMS != nil && *q.P50RTTMS > *q.P95RTTMS {
		return errors.New("native RTT percentiles out of order")
	}
	if q.JitterMS != nil && *q.Received < 2 {
		return errors.New("jitter without two replies")
	}
	return nil
}

// NativeLinkDiagnosis is a typed result of an optional link capability.
// Its initial producer is STL v1. Other engines and application-level
// probes do not require this capability. No raw executable output is sent.
type NativeLinkDiagnosis struct {
	Source         string                `json:"source"`
	LinkID         string                `json:"link_id"`
	Backend        string                `json:"backend"`
	Interface      string                `json:"interface"`
	IfIndex        int                   `json:"ifindex"`
	ArtifactSHA256 string                `json:"artifact_sha256"`
	ReportSHA256   string                `json:"report_sha256"`
	MTU            *LinkMTUDiagnosis     `json:"mtu,omitempty"`
	Quality        *LinkQualityDiagnosis `json:"quality,omitempty"`
}

func (v NativeLinkDiagnosis) Validate(spec Resource) error {
	if spec.Engine != "stl" || spec.Link == nil || v.Source != "stl_link_diagnose_v1" ||
		v.LinkID != spec.Instance || v.Backend != spec.Link.Backend ||
		v.Interface == "" || strings.ContainsAny(v.Interface, "\x00\r\n") || v.IfIndex <= 0 ||
		!ValidDigest(v.ArtifactSHA256) || !ValidDigest(v.ReportSHA256) ||
		(v.MTU == nil && v.Quality == nil) || (v.MTU != nil && v.MTU.Validate() != nil) ||
		(v.Quality != nil && v.Quality.Validate() != nil) {
		return errors.New("invalid native link diagnosis scope or reading")
	}
	return nil
}
func (v NativeLinkDiagnosis) Outcome() string {
	if v.MTU != nil && v.MTU.Verified != nil && *v.MTU.Verified && v.Quality != nil && v.Quality.Status == "measured" {
		return "observed"
	}
	return "partial"
}

// LinkDiagnosisAttempt is acquired against an exact managed spec/fence and
// retained by the existing operation receipt. A completed acquisition is
// not proof of service health, path continuity, or permission to change it.
type LinkDiagnosisAttempt struct {
	StartedAt    time.Time            `json:"started_at"`
	ObservedAt   time.Time            `json:"observed_at"`
	SourceAnchor SourceAnchor         `json:"source_anchor,omitempty"`
	SpecSHA256   string               `json:"spec_sha256"`
	Outcome      string               `json:"outcome"`
	Reason       string               `json:"reason"`
	Reading      *NativeLinkDiagnosis `json:"reading,omitempty"`
}

func (a LinkDiagnosisAttempt) Validate(spec Resource) error {
	raw, err := json.Marshal(spec)
	if err != nil || spec.Engine != "stl" || spec.Validate() != nil || a.SpecSHA256 != Digest(raw) ||
		a.StartedAt.IsZero() || a.ObservedAt.IsZero() || !ValidID(a.Reason) {
		return errors.New("invalid exact diagnosis attempt")
	}
	switch a.Outcome {
	case "observed", "partial":
		if a.Reading == nil || a.Reading.Validate(spec) != nil || a.Reading.Outcome() != a.Outcome {
			return errors.New("diagnosis reading unqualified")
		}
	case "unavailable", "canceled", "timeout", "unsupported":
		if a.Reading != nil {
			return errors.New("unqualified diagnosis cannot carry attributed reading")
		}
	default:
		return errors.New("unknown diagnosis outcome")
	}
	return nil
}
