package main

import (
	"context"
	"strconv"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// Findings are local to the selected revision and the displayed page of
// retained probes. Positive observations and verification guidance are
// not problems. The original report remains available for inspection.
type doctorFindingRow struct {
	Code, Next, Tone, Target string
	Probe                    bool
	Node, Resource           string
	Observed                 time.Time
}

type doctorPresentation struct {
	Rows        []doctorFindingRow
	Connections []controller.MonitoringInstanceConnection
	Peer        *controller.InspectSelection
	Unavailable bool
}

func doctorPresentationFor(d controller.DoctorReport) doctorPresentation {
	var view doctorPresentation
	var observed time.Time
	if d.Runtime != nil && d.Runtime.Candidate != nil {
		if id, err := evidence.TelemetrySampleIdentity(d.Runtime.Candidate.Observation); err == nil {
			observed = id.ObservedAt
		}
	}
	for _, step := range d.Findings {
		row := doctorFindingRow{Code: step.Code, Next: step.NextCheck, Node: d.Selection.Node, Resource: d.Selection.Resource, Tone: "uncertain", Target: "doctor-record"}
		switch step.Code {
		case "doctor_verification_required", "doctor_local_observed", "doctor_intentionally_stopped", "doctor_detached":
			continue
		case "doctor_contact_unqualified":
			row.Resource, row.Target = "", "doctor-contact"
			if d.Management.LastContact != nil {
				row.Observed = *d.Management.LastContact
			}
		case "doctor_local_fault", "doctor_runtime_unqualified":
			row.Observed, row.Target = observed, "doctor-runtime"
			if step.Code == "doctor_local_fault" {
				row.Tone = "failed"
			}
		case "doctor_probe_coverage_unknown", "doctor_current_probe_coverage_unqualified":
			row.Target = "doctor-probes"
		}
		view.Rows = append(view.Rows, row)
	}
	anyExact := false
	for i, probe := range d.Probes.Items {
		if probe.Correlation != "declared_exact" || probe.Observation == nil {
			continue
		}
		anyExact = true
		if probe.Qualified && probe.Observation.Outcome == "success" {
			continue
		}
		// A stale attempt retains its timestamp, but not a current outcome.
		// Even a qualified failure is evidence for just that attempt.
		view.Rows = append(view.Rows, doctorFindingRow{
			Code: probe.Finding.Code, Next: probe.Finding.NextCheck, Tone: "uncertain",
			Probe: true, Target: "doctor-probe-" + strconv.Itoa(i),
			Node: probe.Node, Resource: probe.Resource, Observed: probe.Observation.ObservedAt,
		})
	}
	if len(d.Probes.Items) > 0 && !anyExact {
		view.Rows = append(view.Rows, doctorFindingRow{
			Code: "dr_no_exact", Next: "check_probe_dependency", Tone: "uncertain", Target: "doctor-probes",
			Node: d.Selection.Node, Resource: d.Selection.Resource,
		})
	}
	return view
}

// Only the Owner route supplements the report. The delegated route has
// separate connection and resource grants. Never substitute a newer
// selection when browsing a retained record.
func (p *panel) doctorImpact(ctx context.Context, ops *panelOperations) {
	d := ops.Doctor
	if !d.Present || d.RecordFence != d.Selection.Fence {
		return
	}
	sel := d.Selection
	links, err := p.backup.store.ReadDoctorConnections(ctx, sel)
	if err != nil {
		ops.Diagnosis.Unavailable = true
		return
	}
	ops.Diagnosis.Connections = links
	if len(links) != 1 || !links[0].CanDetail || links[0].Kind != "workflow" {
		return
	}
	detail, err := p.backup.store.ReadConnectionDetail(ctx, controller.ConnectionSelection{Kind: links[0].Kind, ID: links[0].ID})
	if err == nil {
		ops.Diagnosis.Peer = doctorPeer(sel, detail)
	}
}

// A paired workflow identifies the other selected node, not proof of
// peer connectivity. Arbitrary groups and dependencies are not pairs.
func doctorPeer(sel controller.InspectSelection, detail controller.ConnectionDetail) *controller.InspectSelection {
	members, pair := detail.Evidence.Members, detail.Evidence.Pair
	if detail.Kind != "workflow" || detail.Retired || pair == nil || len(members) != 2 {
		return nil
	}
	for _, m := range members {
		if m.RecordState != "retained_match" || m.Relation != "operation" {
			return nil
		}
	}
	for i, m := range members {
		other := members[1-i].Selection
		if m.Selection != sel || other.Node == sel.Node || other.Epoch != sel.Epoch || other.WriterGeneration != sel.WriterGeneration ||
			protocol.TelemetryKind(other.Resource) != protocol.TelemetryKind(sel.Resource) {
			continue
		}
		if (sel.Node == pair.NodeA && other.Node == pair.NodeB) || (sel.Node == pair.NodeB && other.Node == pair.NodeA) {
			return &other
		}
	}
	return nil
}
