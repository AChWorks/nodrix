package controller

import (
	"encoding/json"
	"errors"
	"time"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
)

const (
	AlertQueued     = "queued"
	AlertRetryWait  = "retry_wait"
	AlertSending    = "sending"
	AlertSuppressed = "suppressed"
	AlertHeld       = "held"
	AlertDismissed  = "dismissed"
)

// An independently selected channel identity excludes credentials.
// The key binds exact transport and recipient configuration, while the
// activation distinguishes intentional continuation from a new routing set.
type AlertDestination struct {
	ID   string `json:"id"`
	Kind string `json:"kind"`
	Key  string `json:"key"`
}

func (d AlertDestination) valid() bool {
	return incidentText(d.ID) && incidentText(d.Kind) && protocol.ValidDigest(d.Key)
}

type AlertMatch struct {
	Policy   string   `json:"policy,omitempty"`
	Revision string   `json:"revision,omitempty"`
	Node     string   `json:"node,omitempty"`
	Resource string   `json:"resource,omitempty"`
	Severity string   `json:"severity,omitempty"`
	Events   []string `json:"events,omitempty"`
}

func validAlertEvent(e string) bool {
	switch e {
	case "open", "reconfirmed", "unresolved", "resolved":
		return true
	}
	return false
}
func (m AlertMatch) valid(requireEvents bool) bool {
	if (m.Policy != "" && !incidentText(m.Policy)) || (m.Revision != "" && !incidentText(m.Revision)) ||
		(m.Node != "" && !protocol.ValidID(m.Node)) || (m.Resource != "" && protocol.TelemetryKind(m.Resource) == "") ||
		(m.Severity != "" && !incidentText(m.Severity)) || (requireEvents && len(m.Events) == 0) {
		return false
	}
	for _, e := range m.Events {
		if !validAlertEvent(e) {
			return false
		}
	}
	return true
}
func (m AlertMatch) matches(v AlertMessage) bool {
	if (m.Policy != "" && m.Policy != v.Policy) || (m.Revision != "" && m.Revision != v.Revision) ||
		(m.Node != "" && m.Node != v.Node) || (m.Resource != "" && m.Resource != v.Resource) || (m.Severity != "" && m.Severity != v.Severity) {
		return false
	}
	if len(m.Events) == 0 {
		return true
	}
	for _, e := range m.Events {
		if e == v.Event {
			return true
		}
	}
	return false
}

type AlertRoute struct {
	Channel string     `json:"channel"`
	Match   AlertMatch `json:"match"`
}
type AlertSilence struct {
	Channel string     `json:"channel,omitempty"`
	Match   AlertMatch `json:"match,omitempty"`
	From    time.Time  `json:"from"`
	Until   time.Time  `json:"until"`
	Mode    string     `json:"mode"` // explicit suppress or defer
}
type AlertRouting struct {
	Activation   string             `json:"activation"`
	Destinations []AlertDestination `json:"destinations"`
	Routes       []AlertRoute       `json:"routes"`
	Silences     []AlertSilence     `json:"silences,omitempty"`
}

func (r AlertRouting) Validate() error {
	bad := diagnostic.Known("alert.routing", "validation", errors.New("valid explicit activation, destination identities, route events and silence windows required"))
	if !incidentText(r.Activation) {
		return bad
	}
	seen := map[string]bool{}
	for _, d := range r.Destinations {
		if !d.valid() || seen[d.ID] {
			return bad
		}
		seen[d.ID] = true
	}
	for _, v := range r.Routes {
		if !seen[v.Channel] || !v.Match.valid(true) {
			return bad
		}
	}
	for _, v := range r.Silences {
		if (v.Channel != "" && !seen[v.Channel]) || !v.Match.valid(false) || v.From.IsZero() || !v.Until.After(v.From) || (v.Mode != "suppress" && v.Mode != "defer") {
			return bad
		}
	}
	return nil
}
func (r AlertRouting) destination(id string) (AlertDestination, bool) {
	for _, d := range r.Destinations {
		if d.ID == id {
			return d, true
		}
	}
	return AlertDestination{}, false
}
func (r AlertRouting) matches(channel string, m AlertMessage) bool {
	if m.Event == "test" {
		return true
	}
	for _, v := range r.Routes {
		if v.Channel == channel && v.Match.matches(m) {
			return true
		}
	}
	return false
}

// Suppress wins over defer when explicitly selected windows overlap.
// Deferral observes all windows covering now and is checked again at
// dispatch; an operator test is a separately requested effect.
func (r AlertRouting) window(channel string, m AlertMessage, now time.Time) (state string, next time.Time) {
	state, next = AlertQueued, now
	if m.Event == "test" {
		return
	}
	for _, v := range r.Silences {
		if (v.Channel != "" && v.Channel != channel) || !v.Match.matches(m) || now.Before(v.From) || !now.Before(v.Until) {
			continue
		}
		if v.Mode == "suppress" {
			return AlertSuppressed, now
		}
		if v.Until.After(next) {
			state, next = AlertRetryWait, v.Until
		}
	}
	return
}

type AlertMessage struct {
	Path                                                                                   *PathIncidentEvidence `json:",omitempty"`
	ID, Epoch, Policy, Revision, Domain, Node, Resource, Severity, Event, Incident, Reason string
	Sequence                                                                               int64
	ObservedAt                                                                             time.Time
	AdmittedAfterSequence                                                                  int64
	TestRequest                                                                            string
}

func alertDigest(v any) string { b, _ := json.Marshal(v); return protocol.Digest(b) }
func alertEvent(v IncidentTransition) string {
	if v.State == "open" && v.Reason == "sampled_condition_reconfirmed" {
		return "reconfirmed"
	}
	return v.State
}

type alertAdmission struct {
	Activation  string
	Destination AlertDestination
	Message     AlertMessage
	State       string
	NextAt      time.Time
}

// Only newly generated, exact sampled transitions are accepted here.
// No cursor over historical or previously non-delivery ledger rows.
func (r AlertRouting) admissions(epoch, key string, p ProbeHealthPolicy, after int64, events []IncidentTransition) ([]alertAdmission, error) {
	var out []alertAdmission
	for _, v := range events {
		if !validSampledTransition(v, p.Rule) || v.Sequence <= after {
			return nil, diagnostic.Known("alert.admission.transition", "integrity", errors.New("new sampled transition must follow the committed checkpoint"))
		}
		m := AlertMessage{Path: v.Path, Epoch: epoch, Policy: p.ID, Revision: p.Revision, Domain: key, Node: p.Rule.Selection.Node, Resource: protocol.TelemetryProbePrefix + p.Rule.Selection.ID, Severity: p.Rule.Severity, Event: alertEvent(v), Incident: v.IncidentID, Reason: v.Reason, Sequence: v.Sequence, ObservedAt: v.SnapshotAt, AdmittedAfterSequence: after}
		for _, d := range r.Destinations {
			if !r.matches(d.ID, m) {
				continue
			}
			// One effect per exact transition and channel recipient. Multiple
			// matching routes are a union, not a multiplication of sends.
			m.ID = alertDigest(struct {
				Epoch, Policy, Revision, Domain, Channel, Destination string
				Sequence                                              int64
			}{epoch, p.ID, p.Revision, key, d.ID, d.Key, v.Sequence})
			state, next := r.window(d.ID, m, v.SnapshotAt)
			out = append(out, alertAdmission{Activation: r.Activation, Destination: d, Message: m, State: state, NextAt: next})
		}
	}
	return out, nil
}
