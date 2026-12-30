package controller

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// FRPRegistrationQuery selects two existing exact records and one configured
// client proxy. An optional exact historical publication replaces (never
// silently falls back to) causal selection from the retained server history.
type FRPRegistrationQuery struct {
	Server, Client InspectSelection
	Proxy          string
	Observation    *SourceObservationQuery
	Policy         *DiscoveryPolicy
}

type FRPRegistrationEnd struct {
	Selection               InspectSelection
	Expectation             evidence.RuntimeExpectation
	Present, LocalAuthority bool
}

type FRPRegistrationReport struct {
	Server, Client      FRPRegistrationEnd
	Proxy               string
	Policy              DiscoveryPolicy
	SnapshotAt          time.Time
	Mode, State, Reason string
	Retained            *RetainedSelection
	Observation         *SourceObservationAssessment
	Assessment          *evidence.FRPProxyRegistrationAssessment
}

// ReadFRPRegistration is the internal read-only composition for selected
// managed intent and native registration. It adds no registry, active probe,
// credential retrieval, effect authorization or public route. The database
// snapshot does not establish simultaneity with the original acquisition.
// Even a match is advisory; age, node state, recorded/current fences and
// presence are separate evidence, not admission rules.
func (s *Store) ReadFRPRegistration(ctx context.Context, q FRPRegistrationQuery) (FRPRegistrationReport, error) {
	var out FRPRegistrationReport
	p := DefaultDiscoveryPolicy()
	if q.Policy != nil {
		p = *q.Policy
	}
	for _, sel := range []InspectSelection{q.Server, q.Client} {
		if sel.Epoch != s.epoch || sel.Epoch == "" || sel.WriterGeneration != s.writerGeneration {
			return out, diagnostic.Known("frp_registration.selection", "conflict", ErrConflict)
		}
		if protocol.TelemetryKind(sel.Resource) != protocol.TelemetryFRP {
			return out, diagnostic.Known("frp_registration.selection", "validation", errors.New("select exact FRP server and client records"))
		}
	}
	if !validDiscoveryPolicy(p) || q.Proxy == "" {
		return out, diagnostic.Known("frp_registration.query", "validation", errors.New("selected proxy and positive advisory age policies required"))
	}
	if ref := q.Observation; ref != nil {
		if ref.Node != q.Server.Node || ref.Epoch != q.Server.Epoch || ref.Resource != q.Server.Resource ||
			!protocol.ValidID(ref.Stream) || ref.Sequence <= 0 || !protocol.ValidDigest(ref.PayloadSHA256) {
			return out, diagnostic.Known("frp_registration.observation", "validation", errors.New("exact observation within selected server scope required"))
		}
	}
	tx, at, err := beginBrowse(ctx, s)
	if err != nil {
		return out, err
	}
	defer tx.Rollback(ctx)
	server, _, err := s.readFRPRegistrationEnd(ctx, tx, q.Server, "server")
	if err != nil {
		return out, err
	}
	client, intent, err := s.readFRPRegistrationEnd(ctx, tx, q.Client, "client")
	if err != nil {
		return out, err
	}
	// Use the same intent validator even when no observations are retained.
	// Its empty-sample result is never published as evidence.
	if _, err = evidence.AssessFRPProxyRegistration(evidence.ManagedFRPEvidence{}, server.Expectation, client.Expectation, intent, q.Proxy); err != nil {
		return out, diagnostic.Known("frp_registration.intent", "validation", err)
	}
	out = FRPRegistrationReport{Server: server, Client: client, Proxy: q.Proxy, Policy: p, SnapshotAt: at, Mode: "retained", State: "unavailable", Reason: "registration_observation_unavailable"}
	if q.Observation != nil {
		v, err := readSourceObservationFrom[evidence.ManagedFRPEvidence](ctx, s, tx, *q.Observation, p.SourceMaxAge, p.ReceiptMaxAge)
		if err != nil {
			return FRPRegistrationReport{}, err
		}
		out.Mode, out.Observation = "exact", &v
	} else {
		e := server.Expectation
		results, err := readRetainedSelections[evidence.ManagedFRPEvidence](ctx, s, tx, at, []retainedScope{{e.Node, e.Epoch, e.Resource}}, p.SourceMaxAge, p.ReceiptMaxAge)
		if err != nil {
			return FRPRegistrationReport{}, err
		}
		selected := results[0]
		out.Retained = &selected.selection
		// A partial candidate remains independently addressable in
		// history, but must not be promoted to a selected registration.
		if selected.selection.State == "unique_retained" {
			out.Observation = selected.candidate
		} else {
			out.Reason = selected.selection.Reason
		}
	}
	if out.Observation != nil {
		sample, ok := out.Observation.Observation.(evidence.ManagedFRPEvidence)
		if !ok {
			return FRPRegistrationReport{}, diagnostic.Known("frp_registration.observation", "integrity", errors.New("retained FRP observation required"))
		}
		a, err := evidence.AssessFRPProxyRegistration(sample, server.Expectation, client.Expectation, intent, q.Proxy)
		if err != nil {
			return FRPRegistrationReport{}, diagnostic.Known("frp_registration.assess", "integrity", err)
		}
		out.Assessment = &a
		out.State, out.Reason = a.State, a.Reason
	}
	if err = tx.Commit(ctx); err != nil {
		return FRPRegistrationReport{}, diagnostic.Wrap("frp_registration.commit_snapshot", err)
	}
	return out, ctx.Err()
}

// FRPRegistrationIntent is the safe selection projection used by the panel.
// No configuration material or reference values are needed for correlation selection.
type FRPRegistrationIntent struct {
	FRPRegistrationEnd
	ProxyNames []string
}

func (s *Store) ReadFRPRegistrationIntent(ctx context.Context, sel InspectSelection) (FRPRegistrationIntent, error) {
	var out FRPRegistrationIntent
	if sel.Epoch != s.epoch || sel.Epoch == "" || sel.WriterGeneration != s.writerGeneration {
		return out, diagnostic.Known("frp_registration.selection", "conflict", ErrConflict)
	}
	end, spec, err := s.readFRPRegistrationEnd(ctx, s.db, sel, "")
	if err != nil {
		return out, err
	}
	out.FRPRegistrationEnd = end
	if spec.FRP.Client != nil {
		for _, p := range spec.FRP.Client.Proxies {
			if p.IsEnabled() {
				out.ProxyNames = append(out.ProxyNames, p.Name)
			}
		}
	}
	return out, nil
}

func (s *Store) readFRPRegistrationEnd(ctx context.Context, reader rowReader, sel InspectSelection, role string) (FRPRegistrationEnd, protocol.Resource, error) {
	sel.ID = "" // a read never creates an operation identity
	r, err := s.readInspectionRecordFrom(ctx, reader, sel)
	if err != nil {
		return FRPRegistrationEnd{}, protocol.Resource{}, err
	}
	if r.Spec.FRP == nil || (role == "server" && r.Spec.FRP.Server == nil) || (role == "client" && r.Spec.FRP.Client == nil) || r.Spec.Validate() != nil {
		return FRPRegistrationEnd{}, protocol.Resource{}, diagnostic.Known("frp_registration.intent", "validation", errors.New("selected record does not match FRP role"))
	}
	if role == "" {
		role = "client"
		if r.Spec.FRP.Server != nil {
			role = "server"
		}
	}
	raw, err := json.Marshal(r.Spec)
	if err != nil {
		return FRPRegistrationEnd{}, protocol.Resource{}, err
	}
	e := evidence.RuntimeExpectation{Node: sel.Node, Epoch: sel.Epoch, Resource: sel.Resource, Fence: r.RecordedFence, SpecSHA256: protocol.Digest(raw), FRPRole: role}
	if err = e.Validate(); err != nil {
		return FRPRegistrationEnd{}, protocol.Resource{}, diagnostic.Known("frp_registration.expectation", "integrity", err)
	}
	return FRPRegistrationEnd{Selection: sel, Expectation: e, Present: r.Present, LocalAuthority: r.LocalAuthority}, r.Spec, nil
}
