package controller

import (
	"context"
	"errors"
	"time"

	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

// PathIncidentScope pins an opt-in receiver policy to a connection.
// Selection.Node is the initiator. This does not assert reverse traffic.
type PathIncidentScope struct {
	Kind     string `json:"kind"`
	ID       string `json:"id"`
	Revision int64  `json:"revision"`
}

func (p PathIncidentScope) valid() bool {
	return validConnectionKind(p.Kind) && protocol.ValidID(p.ID) && p.Revision > 0
}

type incidentConnection struct {
	row     ConnectionSummary
	members []CreationPairMember
}

func (s *Store) incidentConnection(ctx context.Context, tx pgx.Tx, p PathIncidentScope) (incidentConnection, error) {
	d, m, err := s.connectionFrom(ctx, tx, ConnectionSelection{Kind: p.Kind, ID: p.ID})
	if errors.Is(err, pgx.ErrNoRows) {
		return incidentConnection{}, nil
	}
	if err != nil {
		return incidentConnection{}, err
	}
	if d.CurrentRevision != p.Revision || d.Retired {
		return incidentConnection{}, nil
	}
	return incidentConnection{d.ConnectionSummary, m}, nil
}

func (c incidentConnection) qualify(m *ProbeHealthMember) {
	if m.State == "unknown" {
		return
	}
	spec := m.Health.Configuration.Effective.Spec
	reason := "connection_scope_changed"
	if spec.Layer == "application" && matchesConnectionCheck(c.row, c.members, m.Selection.Node, spec) {
		check := projectCheck(m.Health, c.members)
		switch checkSignal(check) {
		case "observed", "issue", "unconfirmed":
			return
		}
		reason = check.Reason
	}
	m.State, m.Reason = "unknown", reason
	m.Finding.Code, m.Finding.NextCheck = "probe_scope_unqualified", "reconcile_selected_scope"
}

// Recheck membership under the same lock as edits before committing a
// positive decision. Unknown remains an observation of the earlier snapshot.
func (s *Store) fenceIncidentPath(ctx context.Context, tx pgx.Tx, p PathIncidentScope) error {
	if p.Kind == connectionWorkflow {
		if err := lockCreationWorkflow(ctx, tx, p.ID); err != nil {
			return err
		}
	} else if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock_shared(hashtextextended($1,0))", "nodrix:connection:"+p.ID); err != nil {
		return err
	}
	current, err := s.incidentConnection(ctx, tx, p)
	if err != nil {
		return err
	}
	if current.row.ID == "" {
		return catalogConflict("connection")
	}
	return nil
}

func samePathEvidence(a, b *PathIncidentEvidence) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

// Only selected measurement facts go to delivery. No address, URL,
// configuration, secret or arbitrary provider text is copied.
type PathIncidentEvidence struct {
	Connection      PathIncidentScope
	ServiceSHA256   string `json:",omitempty"`
	Method, Outcome string
	HTTPStatus      int       `json:",omitempty"`
	MeasuredAt      time.Time `json:",omitzero"`
	Samples         int64
}

func pathEvidence(p *PathIncidentScope, m ProbeHealthMember, v IncidentTransition) *PathIncidentEvidence {
	if p == nil {
		return nil
	}
	e := &PathIncidentEvidence{Connection: *p}
	if v.Probe != nil {
		o := m.Health.RetainedProbe.Observation
		e.Method, e.Outcome, e.HTTPStatus, e.MeasuredAt, e.Samples = o.Spec.Kind, o.Outcome, o.HTTPStatus, o.ObservedAt, v.Probe.Samples
		if o.Spec.Service != nil {
			e.ServiceSHA256 = alertDigest(o.Spec.Service)
		}
	}
	return e
}

func validPathEvidence(v IncidentTransition, p *PathIncidentScope) bool {
	e := v.Path
	if p == nil {
		return e == nil
	}
	if e == nil || e.Connection != *p {
		return false
	}
	if v.Probe == nil {
		return *e == (PathIncidentEvidence{Connection: *p})
	}
	if (e.ServiceSHA256 != "" && !protocol.ValidDigest(e.ServiceSHA256)) || e.Samples != v.Probe.Samples || e.MeasuredAt.IsZero() {
		return false
	}
	switch e.Method {
	case "http", "https", "dns", "udp_echo":
	default:
		return false
	}
	switch e.Outcome {
	case "success":
		return v.State == "resolved"
	case "refused", "unexpected_response", "timeout", "no_reply":
		return v.State == "open"
	}
	return false
}
